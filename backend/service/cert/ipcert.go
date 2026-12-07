package cert

// IP 证书申请（规划 #72）：Let's Encrypt IP 地址证书（RFC 8738）
//
// 与域名证书（DNS-01 四步异步流程）不同，IP 证书只能用 http-01/tls-alpn-01 验证
// 且必须使用 shortlived profile（约 6 天有效期），因此走同步申请流程：
// 内置 HTTP-01 挑战服务（监听 80 端口）+ lego 高层 Obtain（自动生成不带 CN 的
// IP SAN CSR——LE 拒绝 CommonName 含 IP 的 CSR）。
//
// ACME 账号密钥复用 acmeFlowData 存储：首次申请注册并保存，续期时直接恢复，
// 避免每次续期新建账号。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"

	"github.com/netpanel/netpanel/model"
)

// ipShortlivedProfile Let's Encrypt IP 证书强制使用的 profile
const ipShortlivedProfile = "shortlived"

// ipCertRenewDays IP 证书有效期仅约 6 天，续期阈值固定按 2 天算
const ipCertRenewDays = 2

// http01ListenPort HTTP-01 挑战监听端口，ACME 规范要求 80；
// 可用 NETPANEL_HTTP01_PORT 覆盖（仅测试/反代场景）。
func http01ListenPort() string {
	if p := os.Getenv("NETPANEL_HTTP01_PORT"); p != "" {
		return p
	}
	return "80"
}

// applyIPCertTimeout 整段 ACME 网络流程的硬超时；防止续期循环被单张证书卡住
const applyIPCertTimeout = 5 * time.Minute

// applyingTimeout IP 证书 "applying" 状态回收阈值：超过此时间视为进程中断，允许重试
const applyingTimeout = 15 * time.Minute

// ApplyIPCert 同步申请/续期一张 IP 证书。证书记录的 Domains 字段保存 IP 列表
// （JSON 数组），CertType 为 "acme-ip"，ChallengeType 为 "http"。
//
// P1 修复：将 m.mu 锁收缩到"读记录/改状态"两小段；整段 ACME 网络流程放在锁外，
// 并通过 context 包一层硬超时，避免续期循环串行被单张证书卡住。
func (m *Manager) ApplyIPCert(id uint) error {
	// ---- 锁段 1：读记录 + 标记 applying ----
	m.mu.Lock()
	var cert model.DomainCert
	if err := m.db.Preload("CertAccount").First(&cert, id).Error; err != nil {
		m.mu.Unlock()
		return fmt.Errorf("证书配置不存在: %w", err)
	}
	if cert.CertType != "acme-ip" {
		m.mu.Unlock()
		return fmt.Errorf("证书 %s 不是 IP 证书类型", cert.Name)
	}
	// applying 超时回收（P2）：进程中断后允许重试
	if cert.Status == "applying" {
		lastUpdate := cert.UpdatedAt
		if lastUpdate.IsZero() {
			lastUpdate = cert.CreatedAt
		}
		if !lastUpdate.IsZero() && time.Since(lastUpdate) < applyingTimeout {
			m.mu.Unlock()
			return fmt.Errorf("证书正在申请中（上次更新 %s，%d 分钟内不允许重试）",
				lastUpdate.Format("15:04:05"), int(applyingTimeout.Minutes()))
		}
		m.log.Warnf("[证书][%s] applying 状态超过 %s，强制回收允许重试", cert.Name, applyingTimeout)
	}

	var ips []string
	if err := json.Unmarshal([]byte(cert.Domains), &ips); err != nil || len(ips) == 0 {
		m.mu.Unlock()
		msg := "IP 列表为空"
		if err != nil {
			msg = fmt.Sprintf("IP 列表解析失败: %v", err)
		}
		return m.setError(id, fmt.Errorf("%s", msg))
	}
	for _, ip := range ips {
		if net.ParseIP(ip) == nil {
			m.mu.Unlock()
			return m.setError(id, fmt.Errorf("%s 不是合法的 IP 地址", ip))
		}
	}

	// 端口 80 前置探测（P1）：80 被占用时立即失败并给出可操作提示
	if err := checkPortAvailable(http01ListenPort()); err != nil {
		m.mu.Unlock()
		return m.setError(id, fmt.Errorf(
			"HTTP-01 挑战需要本机 %s 端口可绑定，当前不可用: %v。请先停掉占用 80 端口的服务（如面板自带 Caddy/反代），或设置 NETPANEL_HTTP01_PORT 覆盖端口",
			http01ListenPort(), err))
	}

	m.updateCert(id, map[string]interface{}{"status": "applying", "last_error": ""})
	m.mu.Unlock()
	// ---- 锁段 1 结束 ----

	m.log.Infof("[证书][%s] 开始申请 IP 证书: %v", cert.Name, ips)

	// ---- ACME 网络流程（锁外 + context 超时）----
	ctx, cancel := context.WithTimeout(context.Background(), applyIPCertTimeout)
	defer cancel()

	if err := m.applyIPCertNetwork(ctx, id, &cert, ips); err != nil {
		return m.setError(id, err)
	}
	return nil
}

// applyIPCertNetwork 执行 ACME 网络流程（不在 m.mu 锁内），返回 error 或 nil。
func (m *Manager) applyIPCertNetwork(ctx context.Context, id uint, cert *model.DomainCert, ips []string) error {
	email, eabKid, eabHmacKey := m.getAccountInfo(cert)
	var flow acmeFlowData
	_ = json.Unmarshal([]byte(cert.AcmeData), &flow)

	var user *acmeUser
	if flow.PrivateKeyPEM != "" && flow.RegistrationURI != "" {
		key, err := decodeECPrivateKey(flow.PrivateKeyPEM)
		if err == nil {
			user = &acmeUser{Email: email, key: key, Registration: &registration.Resource{URI: flow.RegistrationURI}}
			m.log.Infof("[证书][%s] 复用已注册的 ACME 账号", cert.Name)
		}
	}
	if user == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return fmt.Errorf("生成账号密钥失败: %w", err)
		}
		user = &acmeUser{Email: email, key: key}
	}

	config := lego.NewConfig(user)
	config.Certificate.KeyType = certcrypto.RSA2048
	config.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	config.CADirURL = m.getCADirURL(cert.CA)

	// 首次申请：注册账号（EAB CA 需要 EAB 凭据）
	if user.Registration == nil || user.Registration.URI == "" {
		core, err := api.New(config.HTTPClient, config.UserAgent, config.CADirURL, "", user.key)
		if err != nil {
			return fmt.Errorf("创建 ACME 客户端失败: %w", err)
		}
		reg, err := m.registerAccount(core, user, cert.CA, eabKid, eabHmacKey)
		if err != nil {
			return err
		}
		user.Registration = reg
	}

	client, err := lego.NewClient(config)
	if err != nil {
		return fmt.Errorf("创建 ACME 客户端失败: %w", err)
	}

	// HTTP-01 挑战：standalone 服务监听 80 端口，Present 启动、CleanUp 关闭
	provider := http01.NewProviderServer("", http01ListenPort())
	if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
		return fmt.Errorf("配置 HTTP-01 挑战失败: %w", err)
	}

	req := certificate.ObtainRequest{
		Domains: ips,
		Profile: ipShortlivedProfile,
		Bundle:  true,
	}
	// lego Obtain 不接受 context；通过 goroutine + select 实现 ctx 超时兜底
	type obtainResult struct {
		cert *certificate.Resource
		err  error
	}
	ch := make(chan obtainResult, 1)
	go func() {
		res, err := client.Certificate.Obtain(req)
		ch <- obtainResult{cert: res, err: err}
	}()
	var res *certificate.Resource
	select {
	case r := <-ch:
		if r.err != nil {
			return fmt.Errorf("IP 证书申请失败: %w", r.err)
		}
		res = r.cert
	case <-ctx.Done():
		return fmt.Errorf("IP 证书申请超时（%s）", applyIPCertTimeout)
	}

	// ---- 锁段 2：保存结果 ----
	m.mu.Lock()
	defer m.mu.Unlock()

	certDir := filepath.Join(m.dataDir, "certs", strconv.FormatUint(uint64(id), 10))
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return fmt.Errorf("创建证书目录失败: %w", err)
	}
	certFile := filepath.Join(certDir, "cert.pem")
	keyFile := filepath.Join(certDir, "key.pem")
	if err := os.WriteFile(certFile, res.Certificate, 0600); err != nil {
		return fmt.Errorf("保存证书文件失败: %w", err)
	}
	if err := os.WriteFile(keyFile, res.PrivateKey, 0600); err != nil {
		return fmt.Errorf("保存私钥文件失败: %w", err)
	}

	// expireAt 解析失败时兜底为 now+6d（P2），避免续期循环因 NULL expire_at 跳过续期
	expireAt, err := parseCertExpiry(res.Certificate)
	if err != nil || expireAt == nil {
		m.log.Warnf("[证书][%s] expire_at 解析失败，兜底为 now+6d: %v", cert.Name, err)
		fallback := time.Now().Add(6 * 24 * time.Hour)
		expireAt = &fallback
	}

	// 账号密钥与注册 URI 落盘，续期复用
	userKey, _ := user.key.(*ecdsa.PrivateKey)
	keyPEM := ""
	if userKey != nil {
		keyPEM = encodeECPrivateKey(userKey)
	}
	if keyPEM != "" {
		flow.PrivateKeyPEM = keyPEM
		flow.RegistrationURI = user.Registration.URI
		flowDataJSON, _ := json.Marshal(flow)
		m.updateCert(id, map[string]interface{}{"acme_data": string(flowDataJSON)})
	}

	m.updateCert(id, map[string]interface{}{
		"cert_file":        certFile,
		"key_file":         keyFile,
		"status":           "valid",
		"acme_step":        4,
		"acme_next_action": nil,
		"last_error":       "",
		"expire_at":        expireAt,
	})

	m.log.Infof("[证书][%s] IP 证书申请成功，到期时间: %v（shortlived，约 6 天后自动续期）", cert.Name, expireAt)
	return nil
}

// checkPortAvailable 探测本机 port 是否可绑定（TCP listen 立即关闭）。
func checkPortAvailable(port string) error {
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return err
	}
	return ln.Close()
}
