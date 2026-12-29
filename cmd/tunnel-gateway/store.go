package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

type Admin struct {
	Username string `json:"username"`
	Hash     string `json:"hash"`
}
type Endpoint struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	AuthType    string `json:"authType"`
	Fingerprint string `json:"fingerprint"`
	// ServerView is authenticated along with the credentials. Keep the exact
	// pre-1.2 encoding when there is no jump server.
	JumpServerID string `json:"jumpServerId,omitempty"`
}
type ServerView struct {
	Endpoint
	ID      string `json:"id"`
	Updated string `json:"updated"`
}
type Server struct {
	ServerView
	Sealed string `json:"sealed"`
}
type Credentials struct {
	Password   string `json:"password"`
	PrivateKey string `json:"privateKey"`
	Passphrase string `json:"passphrase"`
}
type Rule struct {
	Name       string `json:"name"`
	ServerID   string `json:"serverId"`
	ListenHost string `json:"listenHost"`
	ListenPort int    `json:"listenPort"`
	TargetHost string `json:"targetHost"`
	TargetPort int    `json:"targetPort"`
	Mode       string `json:"mode"`
	Sources    string `json:"sources"`
	Enabled    bool   `json:"enabled"`
}
type Tunnel struct {
	Rule
	ID      string `json:"id"`
	Updated string `json:"updated"`
}
type Config struct {
	Version int               `json:"version"`
	Admin   *Admin            `json:"admin,omitempty"`
	Servers map[string]Server `json:"servers"`
	Tunnels map[string]Tunnel `json:"tunnels"`
}

// sshRoute follows saved IDs back to the gateway, then returns an immutable
// snapshot in dial order. A broken reference must never fall back to direct TCP.
func (c Config) sshRoute(id string) ([]Server, error) {
	seen := make(map[string]bool)
	var route []Server
	for {
		if seen[id] {
			return nil, errors.New("跳板机不能指向自身或形成循环，请重新选择上级跳板机")
		}
		v, found := c.Servers[id]
		if id == "" || !found {
			return nil, errors.New("SSH 服务器或上级跳板机不存在，请刷新后重新选择")
		}
		seen[id] = true
		route = append(route, v)
		if v.JumpServerID == "" {
			slices.Reverse(route)
			return route, nil
		}
		id = v.JumpServerID
	}
}

type Store struct {
	mu     sync.RWMutex
	path   string
	cfg    Config
	cipher cipher.AEAD
}

func writeFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tg-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if d, e := os.Open(dir); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
func newStore(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "config.json"), cfg: Config{Version: 1, Servers: map[string]Server{}, Tunnels: map[string]Tunnel{}}}
	b, err := os.ReadFile(s.path)
	fresh := os.IsNotExist(err)
	if !fresh {
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &s.cfg); err != nil {
			return nil, err
		}
		if s.cfg.Version != 1 || s.cfg.Admin == nil || s.cfg.Admin.Hash == "" || s.cfg.Servers == nil || s.cfg.Tunnels == nil {
			return nil, errors.New("配置不完整，请从备份恢复")
		}
	}
	keyFile := filepath.Join(dir, "master.key")
	key, err := os.ReadFile(keyFile)
	if fresh && os.IsNotExist(err) {
		key = make([]byte, 32)
		rand.Read(key)
		err = writeFile(keyFile, key)
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("master.key 不存在或长度不正确，请恢复原密钥")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	s.cipher, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	for id, v := range s.cfg.Servers {
		if id != v.ID {
			return nil, errors.New("服务器 ID 不匹配")
		}
		if _, e := s.open(v); e != nil {
			return nil, fmt.Errorf("无法读取服务器 %s 的凭据，请核对主密钥", id)
		}
		if _, e := s.cfg.sshRoute(id); e != nil {
			return nil, e
		}
	}
	// An old catch-all rule has no explicit endpoints. Preserve the original
	// file for rollback and never turn such a rule into a listening socket.
	retired := 0
	for id, t := range s.cfg.Tunnels {
		if t.Mode == "host" {
			delete(s.cfg.Tunnels, id)
			retired++
		}
	}
	if retired > 0 {
		backup := s.path + ".before-" + version + "-" + randomToken(8) + ".bak"
		if err := writeFile(backup, b); err != nil {
			return nil, err
		}
		data, err := json.MarshalIndent(s.cfg, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := writeFile(s.path, data); err != nil {
			return nil, err
		}
		log.Printf("已移除 %d 条旧版非单端口规则，原配置已备份至 %s", retired, backup)
	}
	return s, nil
}
func (s *Store) seal(v ServerView, c Credentials) string {
	data, _ := json.Marshal(c)
	info, _ := json.Marshal(v)
	return base64.RawStdEncoding.EncodeToString(s.cipher.Seal(nil, nil, data, info))
}
func (s *Store) open(v Server) (Credentials, error) {
	var c Credentials
	data, err := base64.RawStdEncoding.DecodeString(v.Sealed)
	if err != nil {
		return c, err
	}
	info, _ := json.Marshal(v.ServerView)
	plain, err := s.cipher.Open(nil, nil, data, info)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(plain, &c)
	return c, err
}

// Everything returned is immutable. Commits use copy-on-write.
func (s *Store) snapshot() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}
func (s *Store) update(fn func(*Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg
	next.Servers = maps.Clone(next.Servers)
	next.Tunnels = maps.Clone(next.Tunnels)
	if next.Admin != nil {
		a := *next.Admin
		next.Admin = &a
	}
	if err := fn(&next); err != nil {
		return err
	}
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err = writeFile(s.path, b); err != nil {
		return fmt.Errorf("保存失败，请检查磁盘和目录权限")
	}
	s.cfg = next
	return nil
}
func randomToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
func validPort(v int) bool { return v >= 1 && v <= 65535 }
func validName(s string) bool {
	return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= 64 && strings.IndexFunc(s, unicode.IsControl) < 0
}

var labelRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if addr, e := netip.ParseAddr(host); e == nil {
		addr = addr.Unmap()
		return addr.Zone() == "" && (addr.IsLoopback() || addr.IsGlobalUnicast())
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !labelRE.MatchString(label) {
			return false
		}
	}
	return true
}
func address(h string, p int) string { return net.JoinHostPort(h, strconv.Itoa(p)) }
func (e Endpoint) validate() error {
	if !validName(e.Name) || !validName(e.Username) || !validHost(e.Host) || !validPort(e.Port) {
		return errors.New("请检查服务器名称、用户名、地址和 SSH 端口")
	}
	if e.AuthType != "password" && e.AuthType != "privateKey" {
		return errors.New("请选择密码或私钥认证")
	}
	if !strings.HasPrefix(e.Fingerprint, "SHA256:") {
		return errors.New("请先核对 SSH 主机指纹")
	}
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(e.Fingerprint, "SHA256:"))
	if err != nil || len(b) != 32 {
		return errors.New("SHA256 主机指纹格式不正确")
	}
	return nil
}
func localHosts() []string {
	out := []string{}
	addrs, _ := net.InterfaceAddrs()
	for _, v := range addrs {
		p, e := netip.ParsePrefix(v.String())
		if e != nil {
			continue
		}
		a := p.Addr()
		if a.Is4() && (a.IsPrivate() || a.IsLoopback()) {
			out = append(out, a.String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
func sourceList(raw string) ([]netip.Prefix, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '，' || unicode.IsSpace(r) })
	if len(parts) == 0 || len(parts) > 32 {
		return nil, errors.New("请指定 1 至 32 个内网来源 IP 或 CIDR 网段")
	}
	var out []netip.Prefix
	for _, p := range parts {
		if !strings.Contains(p, "/") {
			p += "/32"
		}
		v, err := netip.ParsePrefix(p)
		if err != nil || !v.Addr().Is4() || v != v.Masked() {
			return nil, fmt.Errorf("来源地址格式不正确，请用单个 IPv4 或标准网段，例如 10.80.0.0/24")
		}
		a := v.Addr().As4()
		if !(a[0] == 10 && v.Bits() >= 8 || a[0] == 172 && a[1] >= 16 && a[1] <= 31 && v.Bits() >= 12 || a[0] == 192 && a[1] == 168 && v.Bits() >= 16 || a[0] == 127 && v.Bits() >= 8) {
			return nil, errors.New("来源仅限私有 IPv4 网段或回环地址，不支持公网来源")
		}
		covered := false
		for _, old := range out {
			if old.Bits() <= v.Bits() && old.Contains(v.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = slices.DeleteFunc(out, func(old netip.Prefix) bool { return v.Bits() < old.Bits() && v.Contains(old.Addr()) })
			out = append(out, v)
		}
	}
	return out, nil
}
func sourceAllowed(sources []netip.Prefix, ip netip.Addr) bool {
	for _, p := range sources {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
func (t Tunnel) validate(cfg Config, web string) error {
	if !validName(t.Name) || !validHost(t.TargetHost) {
		return errors.New("请填写隧道名称和有效的目标主机")
	}
	if _, ok := cfg.Servers[t.ServerID]; !ok {
		return errors.New("请选择已有 SSH 服务器")
	}
	if !slices.Contains(localHosts(), t.ListenHost) {
		return errors.New("请选择 Linux 上已配置的内网 IPv4 地址")
	}
	if len(t.Sources) > 1024 {
		return errors.New("来源字段过长")
	}
	if _, err := sourceList(t.Sources); err != nil {
		return err
	}
	if t.Mode != "single" {
		return errors.New("仅支持指定端口映射")
	}
	if !validPort(t.TargetPort) || !validPort(t.ListenPort) {
		return errors.New("请填写 1 到 65535 之间的端口")
	}
	if t.ListenPort == 22 || address(t.ListenHost, t.ListenPort) == web {
		return errors.New("网关 SSH 或管理端口已保留")
	}
	for _, o := range cfg.Tunnels {
		if o.ID == t.ID || o.ListenHost != t.ListenHost {
			continue
		}
		if o.ListenPort == t.ListenPort {
			return fmt.Errorf("该入口已分配给「%s」", o.Name)
		}
	}
	return nil
}
