package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

var errKeyChange = errors.New("SSH 主机指纹不匹配，已停止连接，请重新核实服务器身份")
var errAuth = errors.New("SSH 认证失败，请检查用户名和凭据")
var errSecret = errors.New("无法读取 SSH 凭据，请重新保存")
var errPrivateKey = errors.New("无法解析私钥，请检查格式和私钥口令")

func authMethod(method string, c Credentials) (ssh.AuthMethod, error) {
	if method == "password" {
		if c.Password == "" {
			return nil, errors.New("请输入 SSH 密码")
		}
		return ssh.Password(c.Password), nil
	}
	if method != "privateKey" {
		return nil, errSecret
	}
	var signer ssh.Signer
	var err error
	if c.Passphrase == "" {
		signer, err = ssh.ParsePrivateKey([]byte(c.PrivateKey))
	} else {
		signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(c.PrivateKey), []byte(c.Passphrase))
	}
	if err != nil {
		return nil, errPrivateKey
	}
	return ssh.PublicKeys(signer), nil
}

// The outer TCP connection owns every nested SSH transport. Closing it also
// interrupts a stalled handshake inside a channel (which has no deadlines).
type sshPath struct {
	root   net.Conn
	client *ssh.Client
}

func (p *sshPath) Close() {
	if p.root != nil {
		_ = p.root.Close()
	}
}

// connectRoute is shared by the workers, the login test and fingerprint
// lookup. For a probe only the saved parents authenticate. The last hop
// aborts at HostKeyCallback, before its user authentication begins.
func connectRoute(ctx context.Context, store *Store, route []Server, probe *string) (*sshPath, error) {
	if len(route) == 0 {
		return nil, errors.New("缺少 SSH 服务器，请检查跳板机配置")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	p := new(sshPath)
	for i, srv := range route {
		last := i == len(route)-1
		var err error
		if last && probe != nil {
			*probe = ""
			err = p.dial(ctx, srv.Endpoint, nil, probe)
		} else {
			err = p.login(ctx, store, srv)
		}
		if err != nil {
			p.Close()
			if len(route) > 1 {
				if !last {
					return nil, fmt.Errorf("跳板机「%s」连接失败，%w", srv.Name, err)
				}
				return nil, fmt.Errorf("经「%s」连接 %s 失败，%w", route[i-1].Name, address(srv.Host, srv.Port), err)
			}
			return nil, err
		}
	}
	if probe != nil {
		p.Close()
		return nil, nil
	}
	return p, nil
}

func (p *sshPath) dial(ctx context.Context, e Endpoint, auth ssh.AuthMethod, probe *string) error {
	addr := address(e.Host, e.Port)
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	if p.client == nil {
		conn, err = sshTransport.DialContext(cctx, "tcp", addr)
		if err != nil {
			return sshDialError(addr, err)
		}
		p.root = conn
	} else {
		// The previous SSH server resolves this address. Do not resolve a
		// private host locally or open an intermediate listening socket.
		conn, err = p.client.DialContext(cctx, "tcp", addr)
		if err != nil {
			var oe *ssh.OpenChannelError
			switch {
			case errors.As(err, &oe) && oe.Reason == ssh.Prohibited:
				return errors.New("上级跳板机禁止转发到该 SSH 地址，请检查转发权限")
			case errors.Is(err, context.DeadlineExceeded):
				return errors.New("从上级跳板机连接超时，请检查网络和端口")
			case errors.Is(err, context.Canceled):
				return errors.New("连接请求已取消")
			default:
				return errors.New("上级跳板机无法连接该 SSH 端口，使用反向隧道时请检查跳板机上的监听")
			}
		}
	}
	stop := context.AfterFunc(cctx, p.Close)
	cfg := &ssh.ClientConfig{User: e.Username, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		actual := ssh.FingerprintSHA256(k)
		if probe != nil {
			*probe = actual
			return errors.New("结束指纹读取")
		}
		if e.Fingerprint == "" || actual != e.Fingerprint {
			return errKeyChange
		}
		return nil
	}}
	if auth != nil {
		cfg.Auth = []ssh.AuthMethod{auth}
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stopped := stop()
	if err != nil || !stopped {
		if probe != nil && *probe != "" {
			return nil
		}
		return sshHandshakeError(addr, cctx.Err(), err)
	}
	if probe != nil {
		return errors.New("未读到 SSH 指纹")
	}
	p.client = ssh.NewClient(cc, chans, reqs)
	return nil
}
func (p *sshPath) login(ctx context.Context, store *Store, v Server) error {
	cred, err := store.open(v)
	if err != nil {
		return errSecret
	}
	method, err := authMethod(v.AuthType, cred)
	if err != nil {
		return err
	}
	return p.dial(ctx, v.Endpoint, method, nil)
}

type Health struct {
	State       string `json:"state"`
	Message     string `json:"message"`
	Connections int64  `json:"connections"`
	Retries     int    `json:"retries"`
	Uploaded    int64  `json:"uploaded"`
	Downloaded  int64  `json:"downloaded"`

	Since string `json:"since,omitempty"`
}
type LiveTunnel struct {
	Tunnel
	Health
}
type worker struct {
	rule             Tunnel
	route            []Server
	cancel           context.CancelFunc
	done             chan struct{}
	mu               sync.Mutex
	health           Health
	active, up, down atomic.Int64
}

func (w *worker) status(state, msg string) {
	w.mu.Lock()
	if w.health.State != state {
		if state == "retry" {
			w.health.Retries++
		}
		w.health.Since = time.Now().UTC().Format(time.RFC3339)
		log.Printf("隧道 %s %s %s", w.rule.ID, state, msg)
	}
	w.health.State = state
	w.health.Message = msg
	w.mu.Unlock()
}
func (w *worker) channelMsg(msg string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.health.State == "ready" {
		w.health.Message = msg
	}
}
func (w *worker) view() Health {
	w.mu.Lock()
	v := w.health
	w.mu.Unlock()
	v.Connections = w.active.Load()
	v.Uploaded = w.up.Load()
	v.Downloaded = w.down.Load()
	return v
}

type Manager struct {
	store *Store
	web   string

	mu      sync.Mutex
	running map[string]*worker
	slots   chan struct{}
}

func newManager(s *Store, web string) *Manager {
	return &Manager{store: s, web: web, running: make(map[string]*worker), slots: make(chan struct{}, 1024)}
}
func (m *Manager) live(t Tunnel) LiveTunnel {
	m.mu.Lock()
	w := m.running[t.ID]
	m.mu.Unlock()
	h := Health{State: "stopped"}
	if w != nil {
		h = w.view()
	}
	return LiveTunnel{t, h}
}

// Config writes are serialized by App. Wait for old sockets to close before
// replacing a rule, so an edited rule can bind the same IP immediately.
func (m *Manager) reconcile(shutdown bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.store.snapshot()
	for id, w := range m.running {
		t, ok := cfg.Tunnels[id]
		route, _ := cfg.sshRoute(t.ServerID)
		if shutdown || !ok || !t.Enabled || t != w.rule || !slices.Equal(route, w.route) {
			w.cancel()
			<-w.done
			delete(m.running, id)
		}
	}
	if shutdown {
		return
	}
	for id, t := range cfg.Tunnels {
		if !t.Enabled || m.running[id] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		route, err := cfg.sshRoute(t.ServerID)
		w := &worker{rule: t, route: route, cancel: cancel, done: make(chan struct{}), health: Health{State: "connecting"}}
		m.running[id] = w
		if err != nil {
			w.status("error", err.Error())
			cancel()
			close(w.done)
			continue
		}
		go m.run(ctx, w)
	}
}
func (m *Manager) run(ctx context.Context, w *worker) {
	defer close(w.done)
	delay := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		w.status("connecting", "")
		err := m.serveOnce(ctx, w)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errAuth) || errors.Is(err, errSecret) || errors.Is(err, errPrivateKey) || errors.Is(err, errKeyChange) {
			w.status("error", err.Error())
			return
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		w.status("retry", fmt.Sprintf("%s，%d 秒后重试", err, int(delay.Seconds())))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(60*time.Second, delay*2)
	}
}
func (m *Manager) serveOnce(ctx context.Context, w *worker) error {
	t := w.rule
	if err := t.validate(m.store.snapshot(), m.web); err != nil {
		return err
	}
	sources, err := sourceList(t.Sources)
	if err != nil {
		return err
	}
	path, err := connectRoute(ctx, m.store, w.route, nil)
	if err != nil {
		return err
	}
	defer path.Close()
	client := path.client
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(t.ListenHost), Port: t.ListenPort})
	if err != nil {
		return fmt.Errorf("无法监听 %s，请检查端口占用和地址", address(t.ListenHost, t.ListenPort))
	}
	defer ln.Close()
	child, end := context.WithCancel(ctx)
	defer end()
	closed := make(chan error, 4)
	go func() { _ = client.Wait(); closed <- errors.New("SSH 连接已断开") }()
	go keepAlive(child, client, closed)
	w.status("ready", "")
	var copies sync.WaitGroup
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		for {
			c, e := ln.AcceptTCP()
			if e != nil {
				closed <- errors.New("入口监听已断开")
				return
			}
			if !sourceAllowed(sources, c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()) || w.active.Load() >= 128 {
				c.Close()
				continue
			}
			select {
			case m.slots <- struct{}{}:
			default:
				c.Close()
				continue
			}
			copies.Add(1)
			w.active.Add(1)
			go func() {
				defer copies.Done()
				defer func() { w.active.Add(-1); <-m.slots }()
				proxy(child, w, client, c)
			}()
		}
	}()
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-closed:
	}
	end()
	ln.Close()
	path.Close()
	<-exited
	copies.Wait()
	return err
}
func keepAlive(ctx context.Context, c *ssh.Client, closed chan<- error) {
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		done := make(chan error, 1)
		go func() { _, _, e := c.SendRequest("keepalive@openssh.com", true, nil); done <- e }()
		select {
		case <-ctx.Done():
			return
		case e := <-done:
			if e != nil {
				closed <- errors.New("SSH 心跳失败")
				return
			}
		case <-time.After(10 * time.Second):
			closed <- errors.New("SSH 心跳超时")
			return
		}
	}
}

type counter struct {
	dest net.Conn
	n    *atomic.Int64
}

func (c counter) Write(p []byte) (int, error) {
	n, e := c.dest.Write(p)
	c.n.Add(int64(n))
	return n, e
}
func proxy(ctx context.Context, w *worker, client *ssh.Client, local net.Conn) {
	port := w.rule.TargetPort
	defer local.Close()
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	remote, err := client.DialContext(dialCtx, "tcp", net.JoinHostPort(w.rule.TargetHost, strconv.Itoa(port)))
	cancel()
	if err != nil {
		var oe *ssh.OpenChannelError
		msg := fmt.Sprintf("最近一次连接失败 · 目标端口 %d 不可达或未开放", port)
		if errors.As(err, &oe) && oe.Reason == ssh.Prohibited {
			msg = "SSH 服务器不允许转发到此目标"
		}
		w.channelMsg(msg)
		return
	}
	w.channelMsg("")
	defer remote.Close()
	done := make(chan error, 2)
	copyStream := func(dst, src net.Conn, n *atomic.Int64) {
		_, e := io.Copy(counter{dst, n}, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- e
	}
	go copyStream(remote, local, &w.up)
	go copyStream(local, remote, &w.down)
	for range 2 {
		select {
		case <-ctx.Done():
			return
		case err = <-done:
			if err != nil {
				return
			}
		}
	}
}
