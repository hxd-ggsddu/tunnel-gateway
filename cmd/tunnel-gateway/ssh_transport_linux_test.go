//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

func TestSSHSocketMSS(t *testing.T) {
	if newSSHDialer(false).Control != nil {
		t.Fatal("non-WSL must use system TCP defaults")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := newSSHDialer(true).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	for _, conn := range []net.Conn{c, peer} {
		raw, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var n int
		var socketErr error
		err = raw.Control(func(fd uintptr) {
			n, socketErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG)
		})
		if err != nil || socketErr != nil || n < 1 || n > wslSSHMaxSegment {
			t.Fatalf("effective MSS %d, control=%v, socket=%v", n, err, socketErr)
		}
	}
}

func TestSSHSafeErrorMessages(t *testing.T) {
	const addr = "host.invalid:22"
	for _, tc := range []struct {
		err   error
		label string
	}{
		{&net.DNSError{Err: "secret-from-dns"}, "DNS"},
		{unix.ECONNREFUSED, "拒绝"},
		{unix.EHOSTUNREACH, "不可达"},
		{context.DeadlineExceeded, "TCP 请求超时"},
		{context.Canceled, "已取消"},
		{errSSHMSS, "WSL"},
		{errors.New("secret-from-transport"), "无法连接"},
	} {
		got := sshDialError(addr, &net.OpError{Op: "dial", Net: "tcp", Err: tc.err})
		if !strings.Contains(got.Error(), tc.label) || strings.Contains(got.Error(), "secret") {
			t.Errorf("%v: %v", tc.err, got)
		}
	}
	for _, tc := range []struct {
		ctx, err error
		label    string
	}{
		{context.DeadlineExceeded, net.ErrClosed, "SSH 握手超时"},
		{context.Canceled, net.ErrClosed, "已取消"},
		{nil, io.EOF, "连接被关闭"},
		{nil, &ssh.AlgorithmNegotiationError{What: "secret-from-peer"}, "算法协商失败"},
		{nil, errors.New("secret-from-banner"), "SSH 握手失败"},
		{nil, errKeyChange, "指纹不匹配"},
		{nil, errors.New("unable to authenticate"), "认证失败"},
	} {
		got := sshHandshakeError(addr, tc.ctx, fmt.Errorf("context: %w", tc.err))
		if !strings.Contains(got.Error(), tc.label) || strings.Contains(got.Error(), "secret") {
			t.Errorf("%v: %v", tc.err, got)
		}
	}
}

func TestFingerprintAPIStages(t *testing.T) {
	store, err := newStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const admin = "127.0.0.1:18443"
	a := newApp(store, admin, "", "")
	a.sessions["fixture"] = time.Now().Add(time.Minute)
	h := a.handler()
	request := func(ctx context.Context, port int, want int) map[string]string {
		t.Helper()
		body := fmt.Sprintf(`{"host":"127.0.0.1","port":%d}`, port)
		r := httptest.NewRequestWithContext(ctx, "POST", "https://"+admin+"/api/fingerprint", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-TG-Request", "1")
		r.Header.Set("Authorization", "Bearer fixture")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("code %d, want %d: %s", w.Code, want, w.Body.String())
		}
		var v map[string]string
		if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil {
			t.Fatal(e)
		}
		return v
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var authenticated atomic.Bool
	cfg := &ssh.ServerConfig{NoClientAuth: true, NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
		authenticated.Store(true)
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		s, _, _, e := ssh.NewServerConn(c, cfg)
		if e == nil {
			s.Close()
		}
	}()
	got := request(t.Context(), port, http.StatusOK)
	<-done
	if got["fingerprint"] != ssh.FingerprintSHA256(signer.PublicKey()) || authenticated.Load() {
		t.Fatalf("fingerprint mismatch or auth attempted: %v", got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Millisecond)
	defer cancel()
	waiting := make(chan struct{})
	go func() {
		defer close(waiting)
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	}()
	got = request(ctx, port, http.StatusBadGateway)
	if !strings.Contains(got["error"], "SSH 握手超时") || !strings.Contains(got["error"], "未发送账号或密码") {
		t.Fatal(got)
	}
	ln.Close()
	<-waiting
	got = request(t.Context(), port, http.StatusBadGateway)
	if !strings.Contains(got["error"], "拒绝了 TCP 连接") {
		t.Fatal(got)
	}
}
