//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const relayPort = 18081
const defaultRouter = "/run/tunnel-gateway-route/control.sock"

// Reject traffic addressed directly to the relay. Only a DNAT from the same
// local IPv4, with a different original port, belongs to this tunnel.
func originalPort(conn *net.TCPConn, host string) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var sa unix.RawSockaddrInet4
	size := uint32(unsafe.Sizeof(sa))
	var errno unix.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_IP, unix.SO_ORIGINAL_DST, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), 0)
	})
	port := int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:]))
	if err != nil || errno != 0 || sa.Family != unix.AF_INET || netip.AddrFrom4(sa.Addr).String() != host || !validPort(port) || port == relayPort || port == 22 {
		return 0, errors.New("连接未经过整机入口")
	}
	return port, nil
}

type routeRequest struct {
	Host    string
	Sources string
	Exclude string
}
type routeReply struct {
	Error    string
	Reserved []int
}
type lease struct {
	net.Conn
	dec      *json.Decoder
	reserved []int
}

func acquireRoute(ctx context.Context, path string, t Tunnel, port int) (*lease, error) {
	if port != relayPort {
		return nil, errors.New("整机中继端口不匹配")
	}
	sock, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, errors.New("整机转发组件离线，请检查 nftables 和 tunnel-gateway-route 服务")
	}
	l := &lease{sock, json.NewDecoder(sock), nil}
	_ = sock.SetDeadline(time.Now().Add(7 * time.Second))
	req := routeRequest{t.ListenHost, t.Sources, t.Exclude}
	var r routeReply
	if json.NewEncoder(sock).Encode(req) != nil || l.dec.Decode(&r) != nil {
		sock.Close()
		return nil, errors.New("无法申请整机转发规则")
	}
	if r.Error != "" {
		sock.Close()
		return nil, errors.New(r.Error)
	}
	_ = sock.SetDeadline(time.Time{})
	l.reserved = r.Reserved
	return l, nil
}
func (l *lease) Monitor(ctx context.Context, w *worker, closed chan<- error) {
	for {
		w.mu.Lock()
		w.health.Reserved = l.reserved
		w.mu.Unlock()
		_ = l.SetReadDeadline(time.Now().Add(25 * time.Second))
		var r routeReply
		if l.dec.Decode(&r) != nil || r.Error != "" {
			if ctx.Err() == nil {
				closed <- errors.New("整机转发组件已断开")
			}
			return
		}
		l.reserved = r.Reserved
	}
}

// The route helper runs under a separate system account. The API process
// cannot supply shell commands, file paths, DNAT targets or relay ports.
type router struct {
	mu        sync.Mutex
	active    map[string]bool
	nft       string
	protected []int
}

func (r *router) nftCall(script string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, r.nft, args...)
	c.Stdin = strings.NewReader(script)
	b, err := c.CombinedOutput()
	return string(b), err
}
func (r *router) discard(table string) {
	_, err := r.nftCall("add table ip "+table+"\ndelete table ip "+table+"\n", "-f", "-")
	if err != nil {
		log.Printf("未能移除整机入口表 %s，请检查 nftables", table)
	}
}
func (r *router) cleanup() error {
	out, err := r.nftCall("", "list", "tables")
	if err != nil {
		return fmt.Errorf("无法访问 nftables，请确认 Linux 内核支持并授予路由组件 CAP_NET_ADMIN")
	}
	re := regexp.MustCompile(`(?m)^table ip (tgw_v1_[a-f0-9]{8})$`)
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		r.discard(m[1])
	}
	return nil
}

// /proc/net/tcp uses native-endian 32-bit words. Other local addresses
// may safely reuse a port as long as there is no wildcard listener.
func ownsPort(hexIP string, host netip.Addr) bool {
	if len(hexIP) != 8 && len(hexIP) != 32 {
		return true
	}
	var b [16]byte
	for i := 0; i < len(hexIP); i += 8 {
		n, err := strconv.ParseUint(hexIP[i:i+8], 16, 32)
		if err != nil {
			return true
		}
		binary.NativeEndian.PutUint32(b[i/2:i/2+4], uint32(n))
	}
	a, ok := netip.AddrFromSlice(b[:len(hexIP)/2])
	return !ok || a.Unmap().IsUnspecified() || a.Unmap() == host
}
func listeningPorts(host netip.Addr) ([]int, error) {
	var out []int
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(path)
		if path == "/proc/net/tcp6" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "0A" {
				continue
			}
			ip, s, ok := strings.Cut(f[1], ":")
			if !ok || !ownsPort(ip, host) {
				continue
			}
			port, e := strconv.ParseUint(s, 16, 16)
			if e != nil {
				return nil, e
			}
			out = append(out, int(port))
		}
	}
	return out, nil
}
func (r *router) reserve(host netip.Addr, extra []int) ([]int, error) {
	list, err := listeningPorts(host)
	if err != nil {
		return nil, err
	}
	list = append(list, 22, relayPort)
	list = append(list, r.protected...)
	list = append(list, extra...)
	slices.Sort(list)
	return slices.Compact(list), nil
}
func nftScript(table, host string, sources []netip.Prefix, excluded []int) string {
	var ips, nums []string
	for _, p := range sources {
		ips = append(ips, p.String())
	}
	for _, p := range excluded {
		nums = append(nums, strconv.Itoa(p))
	}
	return fmt.Sprintf(`add table ip %[1]s
flush table ip %[1]s
add chain ip %[1]s ingress { type nat hook prerouting priority -90; policy accept; }
add rule ip %[1]s ingress ct status dnat return
add rule ip %[1]s ingress ip daddr %[2]s ip saddr { %[3]s } tcp dport != { %[4]s } dnat to %[2]s:%[5]d
`, table, host, strings.Join(ips, ", "), strings.Join(nums, ", "), relayPort)
}
func (r *router) serve(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	enc := json.NewEncoder(c)
	fail := func(msg string) { _ = enc.Encode(routeReply{Error: msg}) }
	var req routeRequest
	if json.NewDecoder(io.LimitReader(c, 8192)).Decode(&req) != nil {
		fail("规则格式错误")
		return
	}
	addr, e := netip.ParseAddr(req.Host)
	if e != nil || !addr.Is4() || !addr.IsPrivate() || !slices.Contains(localHosts(), addr.String()) {
		fail("需要本机已分配的私有 IPv4 地址")
		return
	}
	sources, e := sourceList(req.Sources)
	if e != nil {
		fail(e.Error())
		return
	}
	extra, e := ports(req.Exclude)
	if e != nil {
		fail(e.Error())
		return
	}
	table := fmt.Sprintf("tgw_v1_%x", addr.As4())
	r.mu.Lock()
	if r.active[table] {
		r.mu.Unlock()
		fail("该 IP 的整机规则正在释放或已占用")
		return
	}
	r.active[table] = true
	r.mu.Unlock()
	defer func() {
		r.discard(table)
		r.mu.Lock()
		delete(r.active, table)
		r.mu.Unlock()
	}()
	disconnected := make(chan struct{})
	_ = c.SetReadDeadline(time.Time{})
	go func() { _, _ = bufio.NewReader(c).ReadByte(); close(disconnected) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var prev []int
	for {
		reserved, err := r.reserve(addr, extra)
		if err != nil || !slices.Contains(localHosts(), addr.String()) {
			fail("无法读取本机监听状态，请检查网卡")
			return
		}
		if slices.Equal(reserved, prev) {
			var active string
			active, err = r.nftCall("", "-n", "list", "chain", "ip", table, "ingress")
			if err == nil && !strings.Contains(active, "dnat to "+address(addr.String(), relayPort)) {
				err = errors.New("规则未加载")
			}
		}
		if !slices.Equal(reserved, prev) || err != nil {
			text, err := r.nftCall(nftScript(table, addr.String(), sources, reserved), "-f", "-")
			if err != nil {
				log.Printf("nftables 加载出错 %s", strings.TrimSpace(text))
				fail("无法启用整机模式，请检查内核 NAT 支持和路由组件日志")
				return
			}
			prev = reserved
		}
		_ = c.SetWriteDeadline(time.Now().Add(4 * time.Second))
		if enc.Encode(routeReply{Reserved: reserved}) != nil {
			return
		}
		select {
		case <-disconnected:
			return
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func runRouter(ctx context.Context, path, keep string, clean bool) error {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return errors.New("请先安装 nftables")
	}
	reserved, err := ports(keep)
	if err != nil {
		return err
	}
	r := router{active: map[string]bool{}, nft: nft, protected: reserved}
	if clean {
		return r.cleanup()
	}
	if err = os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	if s, err := os.Lstat(path); err == nil && s.Mode()&os.ModeSocket != 0 {
		if c, e := net.DialTimeout("unix", path, time.Second); e == nil {
			c.Close()
			return errors.New("已有运行中的路由组件")
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	}
	if err = r.cleanup(); err != nil {
		return err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err = os.Chmod(path, 0660); err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	var wg sync.WaitGroup
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			return err
		}
		wg.Add(1)
		go func() { defer wg.Done(); r.serve(ctx, c) }()
	}
	wg.Wait()
	return nil
}
