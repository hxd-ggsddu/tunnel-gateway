//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// WSL mirrored networking can advertise a large MTU on a Windows tunnel
// interface while dropping larger SSH handshake segments. Advertise a smaller
// MSS on the gateway's outbound SSH sockets before connect(2), leaving other
// applications, incoming business sockets and system routes untouched.
const wslSSHMaxSegment = 1200

func onWSL() bool {
	var uts unix.Utsname
	if unix.Uname(&uts) != nil {
		return false
	}
	return strings.Contains(strings.ToLower(unix.ByteSliceToString(uts.Release[:])), "wsl")
}

func newSSHDialer(wsl bool) *net.Dialer {
	d := &net.Dialer{KeepAlive: 20 * time.Second}
	if wsl {
		d.Control = func(_, _ string, raw syscall.RawConn) error {
			var sockErr error
			err := raw.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, wslSSHMaxSegment)
			})
			if err != nil {
				return err
			}
			if sockErr != nil {
				return errSSHMSS
			}
			return nil
		}
	}
	return d
}

var (
	errSSHMSS    = errors.New("无法为 WSL 的 SSH 连接设置 TCP 分段大小，请检查内核及服务权限")
	sshTransport = newSSHDialer(onWSL())
)

// Map transport errors to actionable, bounded messages. Never return or log
// raw server-supplied banners, disconnect strings or authentication details.
func sshDialError(addr string, err error) error {
	var dns *net.DNSError
	var network net.Error
	switch {
	case errors.Is(err, errSSHMSS):
		return errSSHMSS
	case errors.Is(err, context.Canceled):
		return errors.New("连接请求已取消")
	case errors.As(err, &dns):
		return fmt.Errorf("无法解析 %s，请检查域名和网关 DNS", addr)
	case errors.Is(err, unix.ECONNREFUSED):
		return fmt.Errorf("%s 拒绝了 TCP 连接，请核对 SSH 端口和监听状态", addr)
	case errors.Is(err, unix.ENETUNREACH), errors.Is(err, unix.EHOSTUNREACH):
		return fmt.Errorf("网关到 %s 的网络不可达，请检查路由", addr)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return fmt.Errorf("连接 %s 的 TCP 请求超时，请检查路由和防火墙", addr)
	default:
		return fmt.Errorf("无法连接 %s，请检查 SSH 地址、端口和路由", addr)
	}
}

func sshHandshakeError(addr string, ctxErr, err error) error {
	var noMatch *ssh.AlgorithmNegotiationError
	switch {
	case errors.Is(err, errKeyChange):
		return errKeyChange
	case errors.Is(ctxErr, context.Canceled):
		return errors.New("SSH 握手已取消")
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return fmt.Errorf("已连接 %s，但 SSH 握手超时，请检查 SSH 服务、代理和网络 MTU", addr)
	case errors.As(err, &noMatch):
		return fmt.Errorf("与 %s 的 SSH 算法协商失败，请核对服务端兼容性", addr)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, unix.ECONNRESET), errors.Is(err, unix.EPIPE):
		return fmt.Errorf("SSH 握手期间连接被关闭，请核对 %s 的 SSH 服务和访问限制", addr)
	case err != nil && strings.Contains(err.Error(), "unable to authenticate"):
		return errAuth
	default:
		return fmt.Errorf("已连接 %s，但 SSH 握手失败，请确认该端口提供 SSH 服务", addr)
	}
}
