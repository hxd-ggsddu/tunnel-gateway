//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestNetworks(t *testing.T) {
	for _, input := range []string{"", "0.0.0.0/0", "172.16.0.0/11", "10.1.2.3/16", "::1", "127.0.0.0/7", "192.168.1.1;", "192.168.1.1/24", "172.32.0.1", "192.168.1.0/24,8.8.8.8"} {
		if _, err := sourceList(input); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	ps, e := sourceList("10.1.0.3,10.1.0.0/24,10.1.0.12,192.168.2.4，172.16.0.0/12")
	if e != nil || len(ps) != 3 {
		t.Fatal(e, ps)
	}
	for addr, want := range map[string]bool{"10.1.0.5": true, "10.1.1.5": false, "172.31.0.1": true, "192.168.2.4": true, "192.168.2.5": false} {
		if sourceAllowed(ps, netip.MustParseAddr(addr)) != want {
			t.Error(addr)
		}
	}
	for _, s := range []string{"-1", "0", "65536", "443-444", "443;", "invalid"} {
		if _, e := ports(s); e == nil {
			t.Error(s)
		}
	}
	pp, err := ports("3306,80, 80，443")
	if err != nil || !slices.Equal(pp, []int{80, 443, 3306}) {
		t.Fatal(pp, err)
	}
}
func TestListenerOwnership(t *testing.T) {
	host := netip.MustParseAddr("10.71.0.10")
	for raw, want := range map[string]bool{
		"0100007F": false, "0A00470A": true, "00000000": true, "0B00470A": false,
		"00000000000000000000000000000000": true, "0000000000000000FFFF00000A00470A": true,
		"00000000000000000000000001000000": false,
	} {
		if ownsPort(raw, host) != want {
			t.Error(raw)
		}
	}
}
func TestStoreAtomicAndSealed(t *testing.T) {
	dir := t.TempDir()
	s, e := newStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	a := &Admin{"sample", "dummy"}
	v := ServerView{ID: "test", Endpoint: Endpoint{Name: "node", Host: "localhost", Port: 22, AuthType: "password"}}
	c := Credentials{Password: rand.Text()}
	v1 := Server{v, s.seal(v, c)}
	if err := s.update(func(cfg *Config) error { cfg.Admin = a; cfg.Servers[v.ID] = v1; return nil }); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(s.path)
	if bytes.Contains(b, []byte(c.Password)) {
		t.Fatal("plaintext in config")
	}
	s2, e := newStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	plain, e := s2.open(s2.snapshot().Servers[v.ID])
	if e != nil || plain != c {
		t.Fatal(e)
	}
	v1.Host = "other.invalid"
	if _, e = s.open(v1); e == nil {
		t.Fatal("endpoint binding lost")
	}
	oldPath := s.path
	s.path = filepath.Join(dir, "nonexistent", "config.json")
	if s.update(func(c *Config) error { delete(c.Servers, v.ID); c.Admin.Username = "other"; return nil }) == nil {
		t.Fatal("write error hidden")
	}
	if len(s.snapshot().Servers) != 1 || s.snapshot().Admin.Username != "sample" {
		t.Fatal("failed write changed live config")
	}
	s.path = oldPath
	if e = os.Remove(filepath.Join(dir, "master.key")); e != nil {
		t.Fatal(e)
	}
	if _, e = newStore(dir); e == nil {
		t.Fatal("silently changed key")
	}
}

func TestAuthAndMethods(t *testing.T) {
	dir := t.TempDir()
	s, e := newStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "bootstrap.token")
	if err := ensureToken(file); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	app := newApp(s, "127.0.0.1:18080", "", file)
	h := app.handler()
	call := func(method, path, body, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://127.0.0.1:18080/api/"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-TG-Request", "1")
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	if call("GET", "state", "", "").Code != 401 {
		t.Fatal("missing auth check")
	}
	if call("POST", "setup", "{}", "").Code != 403 {
		t.Fatal("missing initialization token")
	}
	payload := `{"username":"owner","password":"` + rand.Text() + `","token":"` + strings.TrimSpace(string(raw)) + `"}`
	done := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { done <- call("POST", "setup", payload, "") }()
	}
	first, second := <-done, <-done
	if first.Code != 200 {
		first, second = second, first
	}
	if first.Code != 200 || second.Code != 409 {
		t.Fatal(first.Code, second.Code)
	}
	var v map[string]string
	if err := json.Unmarshal(first.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	token := v["token"]
	if len(token) < 32 || call("GET", "state", "", token).Code != 200 {
		t.Fatal("session")
	}
	if call("GET", "tunnels/fake/stop", "", token).Code != 405 {
		t.Fatal("state-changing GET")
	}
	if call("POST", "logout", "{}", token).Code != 200 || call("GET", "state", "", token).Code != 401 {
		t.Fatal("logout")
	}
	for i := 0; i < 6; i++ {
		if call("POST", "login", `{"username":"wrong","password":"`+strings.Repeat("a", 80)+`"}`, "").Code != 401 {
			t.Fatal(i)
		}
	}
	if call("POST", "login", "{}", "").Code != 429 {
		t.Fatal("rate limit")
	}
}

func TestSSHPassword(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	config := &ssh.ServerConfig{PasswordCallback: func(cm ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if cm.User() == "lab" && string(p) == password {
			return nil, nil
		}
		return nil, errors.New("invalid")
	}}
	config.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 2 {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			conn, channels, requests, e := ssh.NewServerConn(c, config)
			if e == nil {
				go ssh.DiscardRequests(requests)
				go func() {
					for ch := range channels {
						ch.Reject(ssh.Prohibited, "disabled")
					}
				}()
				_ = conn.Wait()
			}
			c.Close()
		}
	}()
	e := Endpoint{Host: "127.0.0.1", Username: "lab", Port: ln.Addr().(*net.TCPAddr).Port, Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	method, _ := authMethod("password", Credentials{Password: password})
	client, err := dialSSH(ctx, e, method, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	_, err = dialSSH(ctx, e, ssh.Password("different"), nil)
	if !errors.Is(err, errAuth) {
		t.Fatal(err)
	}
	wg.Wait()
}
func TestSSHTimeoutCancellation(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err = dialSSH(ctx, Endpoint{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}, nil, nil)
	if err == nil {
		t.Fatal("SSH handshake should time out")
	}
}
