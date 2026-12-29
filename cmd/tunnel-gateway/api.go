package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"mime"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const bcryptCost = 12

type failedLogin struct {
	count int
	until time.Time
}
type App struct {
	store                     *Store
	web, publicWeb, tokenPath string
	manager                   *Manager
	changes                   sync.Mutex
	auth                      sync.Mutex
	sessions                  map[string]time.Time
	failures                  map[string]failedLogin
	authLimit                 chan struct{}
	probes                    chan struct{}
}

func newApp(s *Store, web, token string) *App {
	return &App{store: s, web: web, tokenPath: token, manager: newManager(s, web), sessions: map[string]time.Time{}, failures: map[string]failedLogin{}, authLimit: make(chan struct{}, 3), probes: make(chan struct{}, 4)}
}
func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, n int, msg string) { jsonOut(w, n, map[string]string{"error": msg}) }
func ok(w http.ResponseWriter)                      { jsonOut(w, 200, map[string]bool{"ok": true}) }
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		fail(w, 400, "请求格式不正确或内容过长")
		return false
	}
	return true
}
func audit(r *http.Request, action, id string) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	log.Printf("管理操作 %s %s 来源 %s", action, id, host)
}
func bearer(r *http.Request) string {
	if v, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); found {
		return v
	}
	return ""
}
func (a *App) authenticated(r *http.Request) bool {
	a.auth.Lock()
	defer a.auth.Unlock()
	token := bearer(r)
	if !time.Now().Before(a.sessions[token]) {
		delete(a.sessions, token)
		return false
	}
	return true
}
func (a *App) protect(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authenticated(r) {
			fail(w, 401, "请重新登录")
			return
		}
		next(w, r)
	}
}
func (a *App) handler() http.Handler {
	mux := http.NewServeMux()
	for url, filename := range map[string]string{"/{$}": "index.html", "/app.css": "app.css", "/app.js": "app.js", "/logo.svg": "logo.svg", "/network.svg": "network.svg"} {
		mux.HandleFunc("GET "+url, func(w http.ResponseWriter, r *http.Request) {
			data, err := assets.ReadFile("web/" + filename)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			typ := map[string]string{"html": "text/html; charset=utf-8", "css": "text/css; charset=utf-8", "js": "text/javascript; charset=utf-8", "svg": "image/svg+xml"}
			w.Header().Set("Content-Type", typ[strings.Split(filename, ".")[1]])
			_, _ = w.Write(data)
		})
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, 200, map[string]any{"initialized": a.store.snapshot().Admin != nil, "authenticated": a.authenticated(r), "version": version})
	})
	mux.HandleFunc("POST /api/setup", a.account)
	mux.HandleFunc("POST /api/login", a.account)
	mux.HandleFunc("POST /api/logout", a.protect(func(w http.ResponseWriter, r *http.Request) {
		a.auth.Lock()
		delete(a.sessions, bearer(r))
		a.auth.Unlock()
		audit(r, "退出", "")
		ok(w)
	}))
	mux.HandleFunc("GET /api/state", a.protect(a.state))
	mux.HandleFunc("POST /api/fingerprint", a.protect(a.probe))
	mux.HandleFunc("POST /api/servers/{id}/test", a.protect(a.probe))
	mux.HandleFunc("POST /api/tunnels/batch", a.protect(a.batch))
	for _, pattern := range []string{"POST /api/servers", "PUT /api/servers/{id}", "DELETE /api/servers/{id}", "POST /api/tunnels", "PUT /api/tunnels/{id}", "DELETE /api/tunnels/{id}", "POST /api/tunnels/{id}/{action}"} {
		mux.HandleFunc(pattern, a.protect(a.mutate))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if r.Host != a.web && (a.publicWeb == "" || r.Host != a.publicWeb) {
			fail(w, 421, "请使用安装脚本给出的管理 IP 和端口")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || origins[0] != "https://"+r.Host) {
				fail(w, 403, "拒绝跨站请求")
				return
			}
			typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if typ != "application/json" || r.Header.Get("X-TG-Request") != "1" {
				fail(w, 415, "仅接受管理页面发出的 JSON 请求")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
		}
		mux.ServeHTTP(w, r)
	})
}
func validPassword(s string) bool { return utf8.RuneCountInString(s) >= 10 && len(s) <= 72 }
func (a *App) account(w http.ResponseWriter, r *http.Request) {
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	setup := r.URL.Path == "/api/setup"
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Token    string `json:"token"`
	}
	if !decode(w, r, &input) {
		return
	}
	input.Username = strings.TrimSpace(input.Username)
	select {
	case a.authLimit <- struct{}{}:
		defer func() { <-a.authLimit }()
	default:
		fail(w, 429, "登录繁忙，请稍后重试")
		return
	}
	a.auth.Lock()
	now := time.Now()
	for ip, x := range a.failures {
		if now.After(x.until) {
			delete(a.failures, ip)
		}
	}
	limited := a.failures[remote].count >= 6 || len(a.failures) >= 4096
	a.auth.Unlock()
	if limited {
		fail(w, 429, "尝试次数过多，请稍后再试")
		return
	}
	bad := func(code int, msg string) {
		a.auth.Lock()
		x := a.failures[remote]
		x.count++
		x.until = time.Now().Add(2 * time.Minute)
		a.failures[remote] = x
		a.auth.Unlock()
		audit(r, "认证失败", "")
		fail(w, code, msg)
	}
	if setup {
		a.changes.Lock()
		defer a.changes.Unlock()
		if a.store.snapshot().Admin != nil {
			fail(w, 409, "已经完成初始化，请直接登录")
			return
		}
		b, err := os.ReadFile(a.tokenPath)
		token := strings.TrimSpace(string(b))
		if err != nil || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(input.Token)) != 1 {
			bad(403, "请使用安装脚本提供的首次设置链接或初始化码")
			return
		}
		size := utf8.RuneCountInString(input.Username)
		if size < 3 || size > 32 || !validName(input.Username) || !validPassword(input.Password) {
			fail(w, 400, "账号为 3 至 32 个字符，密码至少 10 个字符且不超过 72 字节")
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcryptCost)
		if err != nil {
			fail(w, 500, "密码处理失败")
			return
		}
		if err = a.store.update(func(c *Config) error { c.Admin = &Admin{input.Username, string(hash)}; return nil }); err != nil {
			fail(w, 500, err.Error())
			return
		}
		_ = os.Remove(a.tokenPath)
		audit(r, "初始化", "")
	} else {
		admin := a.store.snapshot().Admin
		if admin == nil {
			fail(w, 409, "请先完成初始化")
			return
		}
		if len(input.Password) > 72 || bcrypt.CompareHashAndPassword([]byte(admin.Hash), []byte(input.Password)) != nil || admin.Username != input.Username {
			bad(401, "账号或密码错误")
			return
		}
		audit(r, "登录", "")
	}
	a.auth.Lock()
	defer a.auth.Unlock()
	delete(a.failures, remote)
	for k, v := range a.sessions {
		if now.After(v) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) >= 20 {
		for k := range a.sessions {
			delete(a.sessions, k)
			break
		}
	}
	token := randomToken(32)
	a.sessions[token] = time.Now().Add(12 * time.Hour)
	jsonOut(w, 200, map[string]string{"token": token})
}
func (a *App) state(w http.ResponseWriter, r *http.Request) {
	cfg := a.store.snapshot()
	servers := make([]ServerView, 0, len(cfg.Servers))
	tunnels := make([]LiveTunnel, 0, len(cfg.Tunnels))
	for _, v := range cfg.Servers {
		servers = append(servers, v.ServerView)
	}
	for _, v := range cfg.Tunnels {
		tunnels = append(tunnels, a.manager.live(v))
	}
	slices.SortFunc(servers, func(v, u ServerView) int { return strings.Compare(u.Updated, v.Updated) })
	slices.SortFunc(tunnels, func(v, u LiveTunnel) int { return strings.Compare(u.Updated, v.Updated) })
	host, _, _ := net.SplitHostPort(a.web)
	source, _, _ := net.SplitHostPort(r.RemoteAddr)
	// A public management client is not an eligible business source.
	if _, err := sourceList(source); err != nil {
		source = ""
	}
	jsonOut(w, 200, map[string]any{"username": cfg.Admin.Username, "servers": servers, "tunnels": tunnels, "hosts": localHosts(), "gateway": host, "source": source, "version": version})
}
func (a *App) probe(w http.ResponseWriter, r *http.Request) {
	select {
	case a.probes <- struct{}{}:
		defer func() { <-a.probes }()
	default:
		fail(w, 429, "同时测试数量过多，请稍后重试")
		return
	}
	id := r.PathValue("id")
	cfg := a.store.snapshot()
	if id != "" {
		if _, found := cfg.Servers[id]; !found {
			fail(w, 404, "服务器不存在")
			return
		}
		route, err := cfg.sshRoute(id)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		client, err := connectRoute(r.Context(), a.store, route, nil)
		if err != nil {
			fail(w, 502, err.Error())
			return
		}
		client.Close()
		audit(r, "测试 SSH", id)
		ok(w)
		return
	}
	var input struct {
		Host         string `json:"host"`
		Port         int    `json:"port"`
		JumpServerID string `json:"jumpServerId"`
	}
	if !decode(w, r, &input) {
		return
	}
	if !validHost(input.Host) || !validPort(input.Port) {
		fail(w, 400, "请先填写 SSH 地址和端口")
		return
	}
	var route []Server
	if input.JumpServerID != "" {
		var err error
		route, err = cfg.sshRoute(input.JumpServerID)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
	}
	endpoint := Endpoint{Host: input.Host, Port: input.Port}
	route = append(route, Server{ServerView: ServerView{Endpoint: endpoint}})
	var fp string
	_, err := connectRoute(r.Context(), a.store, route, &fp)
	if err != nil || fp == "" {
		detail := "SSH 服务没有返回主机密钥"
		if err != nil {
			detail = err.Error()
		}
		log.Printf("读取 SSH 主机指纹失败 %s %s", address(input.Host, input.Port), detail)
		fail(w, http.StatusBadGateway, "无法读取主机指纹。"+detail+"。向目标 SSH 服务器未发送账号或密码。")
		return
	}
	audit(r, "读取 SSH 主机指纹", address(input.Host, input.Port))
	jsonOut(w, 200, map[string]string{"fingerprint": fp})
}

// Check the local socket without making an SSH connection or opening a channel
// to a destination. Reuse the existing listener when editing its own rule.
func (a *App) validateEntry(t Tunnel, cfg Config) error {
	if err := t.validate(cfg, a.web); err != nil || !t.Enabled {
		return err
	}
	old, found := cfg.Tunnels[t.ID]
	if found && old.Enabled && old.ListenHost == t.ListenHost && old.ListenPort == t.ListenPort {
		return nil
	}
	test, err := net.Listen("tcp4", address(t.ListenHost, t.ListenPort))
	if err != nil {
		return fmt.Errorf("无法监听 %s，请检查端口占用或权限", address(t.ListenHost, t.ListenPort))
	}
	return test.Close()
}

func (a *App) mutate(w http.ResponseWriter, r *http.Request) {
	a.changes.Lock()
	defer a.changes.Unlock()
	id, act := r.PathValue("id"), r.PathValue("action")
	created := id == ""
	now := time.Now().UTC().Format(time.RFC3339Nano)
	cfg := a.store.snapshot()
	var change func(c *Config) error
	if strings.HasPrefix(r.URL.Path, "/api/servers") {
		old, found := cfg.Servers[id]
		if !created && !found {
			fail(w, 404, "服务器不存在")
			return
		}
		if r.Method == "DELETE" {
			for _, child := range cfg.Servers {
				if child.JumpServerID == id {
					fail(w, 409, fmt.Sprintf("「%s」正在使用这台跳板机，请先修改其上级跳板机", child.Name))
					return
				}
			}
			for _, t := range cfg.Tunnels {
				if t.ServerID == id {
					fail(w, 409, fmt.Sprintf("请先移除关联隧道「%s」", t.Name))
					return
				}
			}
			change = func(c *Config) error { delete(c.Servers, id); return nil }
		} else {
			var input struct {
				Endpoint
				Credentials
			}
			if !decode(w, r, &input) {
				return
			}
			e := input.Endpoint
			e.Name = strings.TrimSpace(e.Name)
			e.Host = strings.TrimSpace(e.Host)
			e.Username = strings.TrimSpace(e.Username)
			e.Fingerprint = strings.TrimSpace(e.Fingerprint)
			if err := e.validate(); err != nil {
				fail(w, 400, err.Error())
				return
			}
			if created {
				id = "s_" + randomToken(12)
			}
			view := ServerView{Endpoint: e, ID: id, Updated: now}
			cfg.Servers = maps.Clone(cfg.Servers)
			cfg.Servers[id] = Server{ServerView: view}
			if _, err := cfg.sshRoute(id); err != nil {
				fail(w, 400, err.Error())
				return
			}
			cred := input.Credentials
			if cred == (Credentials{}) && found {
				prev := old.Endpoint
				prev.Name = e.Name
				if prev != e {
					fail(w, 400, "连接信息已变更，请重新填写 SSH 凭据")
					return
				}
				var err error
				cred, err = a.store.open(old)
				if err != nil {
					fail(w, 400, errSecret.Error())
					return
				}
			}
			if e.AuthType == "password" {
				cred.PrivateKey = ""
				cred.Passphrase = ""
			} else {
				cred.Password = ""
			}
			if _, err := authMethod(e.AuthType, cred); err != nil {
				fail(w, 400, err.Error())
				return
			}
			encrypted := a.store.seal(view, cred)
			change = func(c *Config) error { c.Servers[id] = Server{view, encrypted}; return nil }
		}
	} else {
		old, found := cfg.Tunnels[id]
		if !created && !found {
			fail(w, 404, "隧道不存在")
			return
		}
		switch {
		case r.Method == "DELETE":
			change = func(c *Config) error { delete(c.Tunnels, id); return nil }
		case act == "stop":
			change = func(c *Config) error { old.Enabled = false; old.Updated = now; c.Tunnels[id] = old; return nil }
		default:
			var rule Rule
			if act != "" {
				if act != "start" && act != "restart" {
					fail(w, 404, "无效的操作")
					return
				}
				rule = old.Rule
				rule.Enabled = true
			} else if !decode(w, r, &rule) {
				return
			}
			if created {
				id = "t_" + randomToken(12)
			}
			rule.Name = strings.TrimSpace(rule.Name)
			rule.TargetHost = strings.TrimSpace(rule.TargetHost)
			if rule.Mode == "" {
				rule.Mode = "single"
			}
			t := Tunnel{rule, id, now}
			if err := a.validateEntry(t, cfg); err != nil {
				fail(w, 409, err.Error())
				return
			}
			change = func(c *Config) error { c.Tunnels[id] = t; return nil }
		}
	}
	if change == nil {
		fail(w, 400, "无效的请求")
		return
	}
	if err := a.store.update(change); err != nil {
		fail(w, 500, err.Error())
		return
	}
	a.manager.reconcile(false)
	audit(r, r.Method+" "+r.URL.Path, id)
	jsonOut(w, 200, map[string]string{"id": id})
}
