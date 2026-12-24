//go:build linux

package main

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExplicitPairs(t *testing.T) {
	b := mappingBatch{ServerID: "fixture", ListenHost: "10.80.0.10", Sources: "10.80.0.31", Enabled: true}
	for _, s := range []string{
		"23306 10.81.0.12:3306",
		"10.80.0.10:23306\t10.81.0.12:3306",
		"10.80.0.10:23306,10.81.0.12:3306",
		"23306 → 10.81.0.12:3306",
		"23306 -> 10.81.0.12:3306",
		"| `10.80.0.10:2330`6 | `10.81.0.12:3306` |",
	} {
		r, err := b.parsePair(s)
		if err != nil || r.Mode != "single" || r.ListenHost != b.ListenHost || r.ListenPort != 23306 || r.TargetHost != "10.81.0.12" || r.TargetPort != 3306 || r.ServerID != b.ServerID || r.Sources != b.Sources || !r.Enabled {
			t.Errorf("%q => %#v, %v", s, r, err)
		}
	}
	for _, s := range []string{"3306", "0 10.81.0.11:3306", "23306 10.81.0.12:65536", "23306 -", "23306 10.81.0.12:3306 1234", "127.0.0.1:23306 10.81.0.12:3306", "23306 10.81.0.12:+3306", "23306 10.81.0.12:33-36"} {
		if _, err := b.parsePair(s); err == nil {
			t.Errorf("unexpected valid pair: %s", s)
		}
	}
	b.ListenHost = ""
	if _, err := b.parsePair("23306 10.81.0.12:3306"); err == nil {
		t.Fatal("no explicit gateway address")
	}
}

func TestBatchCommitAtomic(t *testing.T) {
	store, e := newStore(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = store.update(func(c *Config) error {
		c.Admin = &Admin{"test", "hash"}
		c.Servers["s"] = Server{ServerView: ServerView{ID: "s"}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	app := newApp(store, "127.0.0.1:18443", "", "")
	app.sessions["test"] = time.Now().Add(time.Hour)
	h := app.handler()
	post := func(b mappingBatch, auth bool) *httptest.ResponseRecorder {
		input, _ := json.Marshal(b)
		req := httptest.NewRequest("POST", "https://127.0.0.1:18443/api/tunnels/batch", strings.NewReader(string(input)))
		if auth {
			req.Header.Set("Authorization", "Bearer test")
		}
		req.Header.Set("X-TG-Request", "1")
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	base := mappingBatch{ServerID: "s", ListenHost: "127.0.0.1", Sources: "127.0.0.1", Rows: "| 23306 | 10.81.0.12:3306 |\r\n|----|----|\r\n| 26379 | 10.81.0.12:6379 |\n"}
	if r := post(base, false); r.Code != 401 {
		t.Fatal(r.Code)
	}
	if r := post(base, true); r.Code != 200 || !strings.Contains(r.Body.String(), `"saved":false`) {
		t.Fatal(r.Code, r.Body)
	}
	for _, suffix := range []string{"23306 db:5555", "18443 db:1234", "22 db:3306", "18081 db:3306", "6377 /bad:6379", "0.0.0.0:3333 db:1234", "not a valid mapping"} {
		b := base
		b.Rows += suffix
		b.Commit = true
		if r := post(b, true); r.Code != 409 || !strings.Contains(r.Body.String(), "第 4 行") {
			t.Fatalf("bad suffix %s: %d %s", suffix, r.Code, r.Body)
		}
	}
	for _, field := range []string{"bad source", "no rows", "too many", "unknown server"} {
		b := base
		b.Commit = true
		switch field {
		case "bad source":
			b.Sources = "0.0.0.0/0"
		case "no rows":
			b.Rows = "  \n"
		case "too many":
			b.Rows = strings.Repeat("3000 db:3000\n", maxBatch+1)
		case "unknown server":
			b.ServerID = "missing"
		}
		if r := post(b, true); r.Code < 400 {
			t.Fatal(field, r.Code)
		}
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	bad := base
	bad.Enabled = true
	bad.Commit = true
	bad.Rows += ln.Addr().String() + " db:3306"
	if r := post(bad, true); r.Code != 409 || !strings.Contains(r.Body.String(), "无法监听") {
		t.Fatal(r.Code, r.Body)
	}
	if len(store.snapshot().Tunnels) != 0 {
		t.Fatal("partial write during validation")
	}
	base.Commit = true
	done := make(chan int, 2)
	for range 2 {
		go func() { done <- post(base, true).Code }()
	}
	x, y := <-done, <-done
	if !((x == 200 && y == 409) || (y == 200 && x == 409)) || len(store.snapshot().Tunnels) != 2 {
		t.Fatal("concurrent commit", x, y)
	}
	for _, rule := range store.snapshot().Tunnels {
		if rule.Mode != "single" || rule.Enabled {
			t.Fatal("unexpected tunnel", rule)
		}
	}
}
