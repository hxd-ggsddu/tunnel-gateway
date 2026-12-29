// Tunnel Gateway is a Linux-only, single administrator SSH forwarding service.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

//go:embed web/*
var assets embed.FS

const version = "1.2.0"

func main() {
	if err := start(); err != nil {
		log.Fatal(err)
	}
}
func start() error {
	web := flag.String("listen", "127.0.0.1:18080", "管理界面地址")
	publicIP := flag.String("public-ip", os.Getenv("TG_PUBLIC_IP"), "云服务器映射到管理端口的公网 IPv4")
	checkAddr := flag.Bool("check-listen", false, "仅检查管理地址参数")
	dir := flag.String("data-dir", "/var/lib/tunnel-gateway", "数据目录")
	info := flag.Bool("info", false, "验证管理地址并输出访问方式")
	reset := flag.Bool("reset-password", false, "在终端重置唯一账号的密码")
	showVersion := flag.Bool("version", false, "显示版本")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ap, err := netip.ParseAddrPort(*web)
	if err != nil || !ap.Addr().Is4() || !(ap.Addr().IsPrivate() || ap.Addr().IsLoopback()) || ap.Port() == 0 || ap.Port() == 22 {
		return errors.New("管理入口须为指定的内网 IPv4:端口，22 为 SSH 保留端口")
	}
	publicWeb, err := publicAddress(ap, *publicIP)
	if err != nil || *checkAddr {
		return err
	}
	if *info {
		return printInfo(*web, publicWeb, *dir)
	}
	if err = os.MkdirAll(*dir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(*dir, "gateway.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("该数据目录正被使用，请先停止服务")
	}
	store, err := newStore(*dir)
	if err != nil {
		return err
	}
	if *reset {
		return resetPassword(store)
	}
	tokenFile := filepath.Join(*dir, "bootstrap.token")
	if store.snapshot().Admin == nil {
		if err = ensureToken(tokenFile); err != nil {
			return err
		}
	} else {
		_ = os.Remove(tokenFile)
	}
	host := ap.Addr().String()
	if !slices.Contains(localHosts(), host) {
		return errors.New("找不到指定管理地址，请检查网卡配置")
	}
	cert, err := loadCert(*dir, host, *publicIP)
	if err != nil {
		return err
	}
	if sshTransport.Control != nil {
		log.Printf("已启用 WSL SSH 连接兼容设置，TCP MSS 上限 %d 字节", wslSSHMaxSegment)
	}
	a := newApp(store, *web, tokenFile)
	a.publicWeb = publicWeb
	server := &http.Server{
		Addr: *web, Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
	}
	ln, err := net.Listen("tcp4", *web)
	if err != nil {
		return err
	}
	defer ln.Close()
	a.manager.reconcile(false)
	defer a.manager.reconcile(true)
	log.Printf("隧道网关 v%s 已启动，管理入口 https://%s/", version, *web)
	errCh := make(chan error, 1)
	go func() { errCh <- server.ServeTLS(ln, "", "") }()
	select {
	case e := <-errCh:
		return e
	case <-ctx.Done():
		end, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if e := server.Shutdown(end); e != nil {
			_ = server.Close()
			return e
		}
	}
	return nil
}

func ensureToken(file string) error {
	raw, err := os.ReadFile(file)
	if err == nil && len(strings.TrimSpace(string(raw))) >= 32 {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return writeFile(file, []byte(randomToken(32)+"\n"))
}

// One explicitly configured NAT address may share the listener's port.
// It is never used for binding sockets, dialing, or choosing a business IP.
func publicAddress(listen netip.AddrPort, raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.As4()[0] == 0 || ip.As4()[0] >= 240 {
		return "", errors.New("公网管理地址须为单个公网 IPv4，不含端口或协议")
	}
	if !listen.Addr().IsPrivate() {
		return "", errors.New("公网管理地址只能与内网网卡地址配合使用")
	}
	return netip.AddrPortFrom(ip, listen.Port()).String(), nil
}

func loadCert(dir, host, publicIP string) (tls.Certificate, error) {
	ips := []net.IP{net.ParseIP(host)}
	if publicIP != "" {
		ips = append(ips, net.ParseIP(publicIP))
	}
	certPath := filepath.Join(dir, "gateway.crt")
	keyPath := filepath.Join(dir, "gateway.key")
	if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if cert, e := x509.ParseCertificate(pair.Certificate[0]); e == nil && len(cert.IPAddresses) == len(ips) &&
			cert.VerifyHostname(host) == nil && (publicIP == "" || cert.VerifyHostname(publicIP) == nil) &&
			time.Until(cert.NotAfter) > 30*24*time.Hour {
			return pair, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Tunnel Gateway " + host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0),
		IPAddresses: ips, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	data, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err = writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data})); err != nil {
		return tls.Certificate{}, err
	}
	if err = writeFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(certPath, keyPath)
}
func printInfo(web, publicWeb, dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "gateway.crt"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return errors.New("管理证书无效")
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}}
	url := "https://" + web + "/"
	r, err := client.Get(url + "healthz")
	if err != nil {
		return err
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		return errors.New("健康检查失败")
	}
	if publicWeb != "" {
		fmt.Printf("内网地址    %s\n", url)
		url = "https://" + publicWeb + "/"
	}
	fmt.Printf("管理地址    %s\n证书 SHA256 %X\n", url, sha256.Sum256(r.TLS.PeerCertificates[0].Raw))
	if token, e := os.ReadFile(filepath.Join(dir, "bootstrap.token")); e == nil {
		fmt.Printf("首次设置    %s#setup=%s\n", url, strings.TrimSpace(string(token)))
		fmt.Println("请核对证书指纹，首次设置链接仅供管理员使用，初始化后自动失效。")
	}
	return nil
}
func resetPassword(s *Store) error {
	admin := s.snapshot().Admin
	if admin == nil {
		return errors.New("尚未初始化，请使用首次设置链接")
	}
	fmt.Printf("管理员 %s · 新密码（至少 10 个字符）", admin.Username)
	p, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return err
	}
	fmt.Print("再次输入新密码 ")
	q, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return err
	}
	if string(p) != string(q) || !validPassword(string(p)) {
		return errors.New("两次输入不一致或密码不符合要求，原密码未变更")
	}
	hash, err := bcrypt.GenerateFromPassword(p, bcryptCost)
	if err != nil {
		return err
	}
	err = s.update(func(c *Config) error { c.Admin.Hash = string(hash); return nil })
	if err == nil {
		fmt.Println("管理员密码已更新")
	}
	return err
}
