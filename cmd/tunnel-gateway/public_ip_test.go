//go:build linux

package main

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNATManagement(t *testing.T) {
	const private = "10.80.0.20:18443"
	const public = "203.0.113.10:18443"
	ap := netip.MustParseAddrPort(private)
	for _, raw := range []string{"*", "10.0.0.8", "::1", "127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.0.1", "example.org", "203.0.113.10:18443", "203.0.113.10\nTG_LISTEN=x"} {
		if _, err := publicAddress(ap, raw); err == nil {
			t.Errorf("allowed invalid NAT address %q", raw)
		}
	}
	if _, err := publicAddress(netip.MustParseAddrPort("127.0.0.1:18443"), "203.0.113.10"); err == nil {
		t.Fatal("loopback with public IP")
	}
	dir := t.TempDir()
	store, err := newStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "bootstrap.token")
	if err = ensureToken(file); err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	app := newApp(store, private, file)
	h := app.handler()
	call := func(method, host, path, origin, body string) int {
		r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-TG-Request", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if call("GET", public, "/", "", "") != 421 {
		t.Fatal("public address enabled by default")
	}
	app.publicWeb, err = publicAddress(ap, "203.0.113.10")
	if err != nil || app.publicWeb != public {
		t.Fatal(app.publicWeb, err)
	}
	for host, want := range map[string]int{private: 200, public: 200, "203.0.113.11:18443": 421, "203.0.113.10:18444": 421} {
		if got := call("GET", host, "/healthz", "", ""); got != want {
			t.Errorf("host %s: got %d, want %d", host, got, want)
		}
	}
	body, _ := json.Marshal(map[string]string{"username": "owner", "password": rand.Text(), "token": strings.TrimSpace(string(token))})
	for _, origin := range []string{"https://" + private, "http://" + public, "https://other.example"} {
		if got := call("POST", public, "/api/setup", origin, string(body)); got != 403 {
			t.Fatal("cross-origin setup", got)
		}
	}
	if got := call("POST", public, "/api/setup", "https://"+public, string(body)); got != 200 {
		t.Fatal("public setup", got)
	}
	if got := call("POST", public, "/api/setup", "https://"+public, string(body)); got != 409 {
		t.Fatal("setup replay", got)
	}
}

func TestNATCertificate(t *testing.T) {
	dir := t.TempDir()
	const host = "10.80.0.20"
	const external = "203.0.113.10"
	var previous string
	for i, alias := range []string{"", external, external, "203.0.113.11", ""} {
		pair, err := loadCert(dir, host, alias)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if cert.VerifyHostname(host) != nil || (alias != "" && cert.VerifyHostname(alias) != nil) {
			t.Fatal("SAN", i)
		}
		if (cert.VerifyHostname(external) == nil) != (alias == external) {
			t.Fatal("unexpected external name", i)
		}
		if (previous == string(cert.Raw)) != (i == 2) {
			t.Fatal("wrong certificate renewal", i)
		}
		previous = string(cert.Raw)
	}
}
