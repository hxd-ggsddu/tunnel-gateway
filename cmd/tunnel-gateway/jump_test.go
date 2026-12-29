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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A channel does not implement deadlines. Cancellation must close the
// underlying TCP socket, even if the next SSH server never sends its banner.
func TestJumpHandshakeCancellation(t *testing.T) {
	store, err := newStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	secret := rand.Text()
	opts := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if meta.User() != "lab" || string(pass) != secret {
			return nil, errors.New("unknown test login")
		}
		return nil, nil
	}}
	opts.AddHostKey(hostKey)
	done := make(chan struct{})
	started := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		server, channels, requests, err := ssh.NewServerConn(conn, opts)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		ch, ok := <-channels
		if !ok || ch.ChannelType() != "direct-tcpip" {
			return
		}
		stream, reqs, err := ch.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		first := make([]byte, 4)
		if _, err := io.ReadFull(stream, first); err != nil || string(first) != "SSH-" {
			return
		}
		close(started)
		_ = server.Wait()
	}()
	parent := ServerView{ID: "s", Endpoint: Endpoint{Name: "jump", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
		Username: "lab", AuthType: "password", Fingerprint: ssh.FingerprintSHA256(hostKey.PublicKey())}}
	route := []Server{
		{parent, store.seal(parent, Credentials{Password: secret})},
		{ServerView: ServerView{Endpoint: Endpoint{Host: "inside.invalid", Port: 42222, JumpServerID: "s"}}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		var fp string
		_, err := connectRoute(ctx, store, route, &fp)
		result <- err
	}()
	select {
	case <-started:
		cancel()
	case <-time.After(3 * time.Second):
		t.Fatal("inner handshake was never started")
	}
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "握手已取消") {
			t.Fatalf("unexpected probe result: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not interrupt nested handshake")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("parent transport was not closed")
	}
}

func TestJumpCompatibilityAndMigration(t *testing.T) {
	dir := t.TempDir()
	s, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := ServerView{Endpoint: Endpoint{Name: "lab", Host: "127.0.0.1", Port: 22, Username: "user", AuthType: "password", Fingerprint: "SHA256:example"}, ID: "s", Updated: "time"}
	// This is the exact authenticated JSON used by 1.1.x for a direct login.
	raw, err := json.Marshal(v)
	if err != nil || string(raw) != `{"name":"lab","host":"127.0.0.1","port":22,"username":"user","authType":"password","fingerprint":"SHA256:example","id":"s","updated":"time"}` {
		t.Fatal("changed direct credential binding")
	}
	creds := Credentials{Password: rand.Text()}
	server := Server{v, s.seal(v, creds)}
	if err := s.update(func(c *Config) error {
		c.Admin = &Admin{"test", "test"}
		c.Servers["s"] = server
		c.Tunnels["legacy"] = Tunnel{ID: "legacy", Rule: Rule{Mode: "host", ServerID: "s", Enabled: true}}
		c.Tunnels["single"] = Tunnel{ID: "single", Rule: Rule{Mode: "single", ListenPort: 63305, ServerID: "s"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	s, err = newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.snapshot()
	if c, err := s.open(cfg.Servers["s"]); err != nil || c != creds || len(cfg.Tunnels) != 1 || cfg.Tunnels["single"].ListenPort != 63305 {
		t.Fatal("migration lost credentials or changed the single-port rule")
	}
	backups, err := filepath.Glob(s.path + ".before-*.bak")
	if err != nil || len(backups) != 1 {
		t.Fatal("missing migration backup")
	}
	if content, err := os.ReadFile(backups[0]); err != nil || !bytes.Equal(content, original) {
		t.Fatal("backup must contain original config")
	}
	server.JumpServerID = "other"
	if _, err := s.open(server); err == nil {
		t.Fatal("modified parent did not invalidate the saved login")
	}
}

func TestJumpConfiguration(t *testing.T) {
	dir := t.TempDir()
	s, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.update(func(c *Config) error { c.Admin = &Admin{"admin", "hash"}; return nil }); err != nil {
		t.Fatal(err)
	}
	app := newApp(s, "127.0.0.1:18443", "")
	app.sessions["fixture"] = time.Now().Add(time.Minute)
	handler := app.handler()
	call := func(method, path string, input any, code int) string {
		t.Helper()
		body, _ := json.Marshal(input)
		req := httptest.NewRequest(method, "https://"+app.web+"/api/"+path, bytes.NewReader(body))
		req.Header.Set("X-TG-Request", "1")
		req.Header.Set("Authorization", "Bearer fixture")
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		if out.Code != code {
			t.Fatalf("%s %s expected %d, got %d", method, path, code, out.Code)
		}
		return out.Body.String()
	}
	password := rand.Text()
	profile := func(name, parent string) map[string]any {
		return map[string]any{"name": name, "host": "127.0.0.1", "port": 42222, "username": "user",
			"fingerprint": "SHA256:" + strings.Repeat("A", 43), "authType": "password", "password": password, "jumpServerId": parent}
	}
	save := func(name, parent string) string {
		var res map[string]string
		if err := json.Unmarshal([]byte(call("POST", "servers", profile(name, parent), 200)), &res); err != nil || res["id"] == "" {
			t.Fatal("missing server id")
		}
		return res["id"]
	}
	root := save("first", "")
	middle := save("second", root)
	leaf := save("third", middle)
	call("POST", "servers", profile("orphan", "deleted"), 400)
	call("POST", "fingerprint", map[string]any{"host": "localhost", "port": 22, "jumpServerId": "deleted"}, 400)
	call("PUT", "servers/"+root, profile("first", root), 400)
	call("PUT", "servers/"+root, profile("first", leaf), 400)
	call("DELETE", "servers/"+root, nil, 409)
	call("DELETE", "servers/"+middle, nil, 409)
	edit := profile("renamed", root)
	delete(edit, "password")
	call("PUT", "servers/"+leaf, edit, 400)
	edit["jumpServerId"] = middle
	call("PUT", "servers/"+leaf, edit, 200)
	state := call("GET", "state", nil, 200)
	if strings.Contains(state, password) || strings.Contains(state, "sealed") || !strings.Contains(state, `"jumpServerId":"`+middle+`"`) {
		t.Fatal("unexpected state for child SSH server")
	}
	reloaded, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	route, err := reloaded.snapshot().sshRoute(leaf)
	if err != nil || len(route) != 3 || route[0].ID != root || route[1].ID != middle || route[2].ID != leaf || route[2].Name != "renamed" {
		t.Fatal("wrong route after reload")
	}
	for _, server := range route {
		if c, err := reloaded.open(server); err != nil || c.Password != password {
			t.Fatal("credential not preserved")
		}
	}
	for _, id := range []string{leaf, middle, root} {
		call("DELETE", "servers/"+id, nil, 200)
	}
}
