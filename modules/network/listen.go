package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

type netListen struct {
	listener net.Listener
}

func (n *netListen) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "net_listen",
		EventTypes:  []string{"tcp_listen", "tcp_connect", "tcp_accept"},
		Description: "Opens a local TCP listener and simulates an inbound connection",
		Category:    module.CategoryNetwork,
		Tags:        []string{"tcp", "listen", "inbound"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1571", Name: "Non-Standard Port"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (n *netListen) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "port", Description: "Local port to bind", Type: module.ParamInteger, Default: 8080, Example: 9999, Range: &module.IntegerRange{Min: 1, Max: 65535}},
		{Name: "bind_addr", Description: "Address to bind", Type: module.ParamString, Default: "127.0.0.1", Example: "0.0.0.0"},
	}
}

func (n *netListen) CheckPrereqs(ctx context.Context, params module.Params) error { return nil }

func (n *netListen) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	port := strconv.Itoa(params.Int("port", 8080))
	bindAddr := params.String("bind_addr", "127.0.0.1")
	address := net.JoinHostPort(bindAddr, port)
	info := n.Info()

	l, err := net.Listen("tcp", address)
	if err != nil {
		ev := output.NewEvent(info, "tcp_listen", module.OutcomeError, module.Network(address, "", ""), fmt.Sprintf("failed to bind %s", address))
		ev = output.WithError(ev, err)
		return errors.Join(err, emit(ev))
	}
	n.listener = l
	target := selfDialAddress(l.Addr().(*net.TCPAddr))
	boundAddress := l.Addr().String()

	ev := output.NewEvent(info, "tcp_listen", module.OutcomeExecuted, module.Network(boundAddress, "", ""), fmt.Sprintf("listening on %s", boundAddress))
	ev = output.WithDetails(ev, map[string]any{"address": boundAddress})
	if err := emit(ev); err != nil {
		return err
	}

	payload := "TELEMETRY_PING"
	if runID := module.RunIDFromContext(ctx); runID != "" {
		payload += " mn:" + runID
	}

	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errors.Join(ctx.Err(), n.closeListener())
	case <-timer.C:
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), n.closeListener())
		}
		failed := output.NewEvent(info, "tcp_connect", module.OutcomeError, module.Network(target, "", ""), fmt.Sprintf("failed to create inbound connection to %s", target))
		return errors.Join(err, n.closeListener(), emit(output.WithError(failed, err)))
	}
	conn.Write([]byte(payload)) //nolint:errcheck
	_ = conn.Close()

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan acceptResult, 1)
	go func() {
		conn, err := l.Accept()
		acceptCh <- acceptResult{conn, err}
	}()

	select {
	case <-ctx.Done():
		closeErr := n.closeListener()
		if closeErr == nil {
			res := <-acceptCh
			if res.conn != nil {
				_ = res.conn.Close()
			}
		}
		return errors.Join(ctx.Err(), closeErr)
	case res := <-acceptCh:
		if res.err != nil {
			failed := output.NewEvent(info, "tcp_accept", module.OutcomeError, module.Network(boundAddress, "", ""), fmt.Sprintf("failed to accept on %s", boundAddress))
			return errors.Join(res.err, n.closeListener(), emit(output.WithError(failed, res.err)))
		}
		defer func() { _ = res.conn.Close() }()

		accepted := output.NewEvent(info, "tcp_accept", module.OutcomeExecuted, module.Network(res.conn.RemoteAddr().String(), "", ""), fmt.Sprintf("accepted connection from %s", res.conn.RemoteAddr()))
		accepted = output.WithDetails(accepted, map[string]any{"remote_addr": res.conn.RemoteAddr().String()})
		return emit(accepted)
	}
}

func selfDialAddress(addr *net.TCPAddr) string {
	ip := addr.IP
	if len(ip) == 0 || ip.IsUnspecified() {
		if ip.To4() != nil {
			ip = net.IPv4(127, 0, 0, 1)
		} else {
			ip = net.IPv6loopback
		}
	}
	host := ip.String()
	if addr.Zone != "" {
		host += "%" + addr.Zone
	}
	return net.JoinHostPort(host, strconv.Itoa(addr.Port))
}

func (n *netListen) DryRun(params module.Params) []string {
	port := strconv.Itoa(params.Int("port", 8080))
	bindAddr := params.String("bind_addr", "127.0.0.1")
	return []string{
		fmt.Sprintf("bind TCP %s:%s", bindAddr, port),
		"accept one connection from self through the bound address",
	}
}

func (n *netListen) Cleanup(ctx context.Context) error {
	return n.closeListener()
}

func (n *netListen) closeListener() error {
	listener := n.listener
	n.listener = nil
	if listener == nil {
		return nil
	}
	if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func init() {
	module.Register(func() module.Generator { return &netListen{} })
}
