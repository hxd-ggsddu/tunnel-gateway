package main

import (
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxBatch = 64

type mappingBatch struct {
	ServerID   string `json:"serverId"`
	ListenHost string `json:"listenHost"`
	Sources    string `json:"sources"`
	Rows       string `json:"rows"`
	Enabled    bool   `json:"enabled"`
	Commit     bool   `json:"commit"`
}

var separatorRow = regexp.MustCompile(`^\|?\s*:?-{3,}:?\s*\|\s*:?-{3,}:?\s*\|?$`)
var columnSep = regexp.MustCompile(`\s*(?:->|→|\||,|，)\s*|\s+`)

func endpointParts(s string) (string, int, error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" || p == "" || len(p) > 5 || strings.Trim(p, "0123456789") != "" {
		return "", 0, fmt.Errorf("请使用“地址:端口”格式")
	}
	v, err := strconv.Atoi(p)
	if err != nil || !validPort(v) {
		return "", 0, fmt.Errorf("端口必须在 1 到 65535 之间")
	}
	return h, v, nil
}

// Only explicit pairs are accepted. A pasted address is never silently
// replaced by the selected interface, even when it is a loopback address.
func (b mappingBatch) parsePair(row string) (Rule, error) {
	row = strings.ReplaceAll(row, "`", "")
	row = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(row, "|"), "|"))
	cols := columnSep.Split(row, -1)
	if len(cols) != 2 {
		return Rule{}, fmt.Errorf("请填写两列，例如 13306 10.81.0.11:3306")
	}
	in := cols[0]
	if !strings.Contains(in, ":") {
		if b.ListenHost == "" {
			return Rule{}, fmt.Errorf("请先选择网关 IP，或在左列填写完整入口地址")
		}
		in = net.JoinHostPort(b.ListenHost, in)
	}
	host, port, err := endpointParts(in)
	if err != nil {
		return Rule{}, fmt.Errorf("网关入口有误，%w", err)
	}
	if b.ListenHost != "" && host != b.ListenHost {
		return Rule{}, fmt.Errorf("入口 %s 与所选网关 IP %s 不一致", host, b.ListenHost)
	}
	target, dest, err := endpointParts(cols[1])
	if err != nil {
		return Rule{}, fmt.Errorf("目标地址有误，%w", err)
	}
	name := address(target, dest)
	if !validName(name) {
		name = fmt.Sprintf("TCP %d → %d", port, dest)
	}
	return Rule{Name: name, ServerID: b.ServerID, ListenHost: host, ListenPort: port,
		TargetHost: target, TargetPort: dest, Mode: "single", Sources: b.Sources, Enabled: b.Enabled}, nil
}

// Preview and commit both run the complete validation under the configuration
// lock. A concurrent edit or a port taken since preview cannot overwrite rules.
func (a *App) batch(w http.ResponseWriter, r *http.Request) {
	var b mappingBatch
	if !decode(w, r, &b) {
		return
	}
	b.Sources = strings.TrimSpace(b.Sources)
	if _, err := sourceList(b.Sources); err != nil || len(b.Sources) > 1024 {
		msg := "来源地址过长"
		if err != nil {
			msg = err.Error()
		}
		jsonOut(w, 400, map[string]string{"error": msg, "field": "sources"})
		return
	}
	if len(b.Rows) > 65536 {
		fail(w, 400, "映射列表太长，请分批粘贴")
		return
	}
	a.changes.Lock()
	defer a.changes.Unlock()
	cfg := a.store.snapshot()
	if _, ok := cfg.Servers[b.ServerID]; !ok {
		fail(w, 409, "请刷新列表并选择已有的 SSH 服务器")
		return
	}
	cfg.Tunnels = maps.Clone(cfg.Tunnels)
	pending := make([]Tunnel, 0)
	var issues []string
	now := time.Now().UTC()
	count := 0
	for i, row := range strings.Split(b.Rows, "\n") {
		row = strings.TrimSpace(row)
		if row == "" || separatorRow.MatchString(row) {
			continue
		}
		count++
		if count > maxBatch {
			fail(w, 400, fmt.Sprintf("每批最多 %d 条映射，请分批保存", maxBatch))
			return
		}
		rule, err := b.parsePair(row)
		t := Tunnel{rule, "t_" + randomToken(12), now.Add(-time.Duration(i) * time.Nanosecond).Format(time.RFC3339Nano)}
		if err == nil {
			err = a.validateEntry(t, cfg)
		}
		if err != nil {
			issues = append(issues, fmt.Sprintf("第 %d 行 · %s", i+1, err))
			continue
		}
		cfg.Tunnels[t.ID] = t
		pending = append(pending, t)
	}
	if count == 0 {
		fail(w, 400, "请至少填写一条映射")
		return
	}
	if len(issues) > 0 {
		jsonOut(w, 409, map[string]string{"error": strings.Join(issues, "\n") + "\n本批未保存，请修改后重新检查。", "field": "rows"})
		return
	}
	if b.Commit {
		if err := a.store.update(func(c *Config) error { c.Tunnels = cfg.Tunnels; return nil }); err != nil {
			fail(w, 500, err.Error())
			return
		}
		a.manager.reconcile(false)
		for _, t := range pending {
			audit(r, "批量新增隧道", t.ID)
		}
	}
	rules := make([]Rule, len(pending))
	for i, t := range pending {
		rules[i] = t.Rule
	}
	jsonOut(w, 200, map[string]any{"saved": b.Commit, "rules": rules})
}
