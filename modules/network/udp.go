package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/0xv1n/macnoise/internal/output"
	"github.com/0xv1n/macnoise/pkg/module"
)

type netUDP struct{}

func (n *netUDP) Info() module.ModuleInfo {
	return module.ModuleInfo{
		Name:        "net_udp",
		EventTypes:  []string{"udp_send", "udp_receive"},
		Description: "Sends a UDP datagram and, by default, receives it on a local socket",
		Category:    module.CategoryNetwork,
		Tags:        []string{"udp", "datagram", "network"},
		Privileges:  module.PrivilegeNone,
		MITRE: []module.MITRE{
			{Technique: "T1095", Name: "Non-Application Layer Protocol"},
		},
		Author:   "0xv1n",
		MinMacOS: "12.0",
	}
}

func (n *netUDP) ParamSpecs() []module.ParamSpec {
	return []module.ParamSpec{
		{Name: "target", Description: "Remote host; empty sends to a local receiver", Type: module.ParamString, Default: "", Example: "10.0.0.1"},
		{Name: "port", Description: "Remote UDP port, or local bind port when target is empty (0 chooses a free port)", Type: module.ParamInteger, Default: 0, Example: 5353, Range: &module.IntegerRange{Min: 0, Max: 65535}},
		{Name: "payload", Description: "Datagram contents", Type: module.ParamString, Default: "MACNOISE_UDP", Example: "telemetry probe"},
	}
}

func (n *netUDP) ValidateParams(params module.Params) error {
	if params.String("target", "") != "" && params.Int("port", 0) == 0 {
		return errors.New("port must be set when target is set")
	}
	if params.String("payload", "MACNOISE_UDP") == "" {
		return errors.New("payload must not be empty")
	}
	return nil
}

func (n *netUDP) CheckPrereqs(ctx context.Context, params module.Params) error {
	return n.ValidateParams(params)
}

func (n *netUDP) Generate(ctx context.Context, params module.Params, emit module.EventEmitter) error {
	if err := n.ValidateParams(params); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	info := n.Info()
	payload := []byte(params.String("payload", "MACNOISE_UDP"))
	target := params.String("target", "")
	port := params.Int("port", 0)
	local := target == ""
	var receiver net.PacketConn
	if local {
		var err error
		receiver, err = net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return fmt.Errorf("bind local UDP receiver: %w", err)
		}
		defer func() { _ = receiver.Close() }()
		target = receiver.LocalAddr().String()
	} else {
		target = net.JoinHostPort(target, strconv.Itoa(port))
	}

	localTraffic := local
	if host, _, err := net.SplitHostPort(target); err == nil {
		if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost") {
			localTraffic = true
		}
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", target)
	if err != nil {
		return n.sendFailure(ctx, info, target, local, localTraffic, err, emit)
	}
	defer func() { _ = conn.Close() }()
	if remote, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		localTraffic = remote.IP.IsLoopback()
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	}
	written, err := conn.Write(payload)
	if err == nil && written != len(payload) {
		err = fmt.Errorf("short UDP write: %d of %d bytes", written, len(payload))
	}
	if err != nil {
		return n.sendFailure(ctx, info, target, local, localTraffic, err, emit)
	}

	sent := output.NewEvent(info, "udp_send", module.OutcomeExecuted, module.Network(target, "", ""),
		fmt.Sprintf("OS accepted %d UDP bytes for %s", written, target))
	sent = output.WithDetails(sent, map[string]any{"source_addr": conn.LocalAddr().String(), "target": target, "bytes": written, "protocol": "udp", "local": localTraffic})
	if err := emit(sent); err != nil {
		return err
	}
	if !local {
		return nil
	}

	deadline := time.Now().Add(3 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := receiver.SetReadDeadline(deadline); err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = receiver.Close()
		case <-done:
		}
	}()
	buf := make([]byte, len(payload)+1)
	read, peer, err := receiver.ReadFrom(buf)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && (read != len(payload) || string(buf[:read]) != string(payload) || peer.String() != conn.LocalAddr().String()) {
		err = errors.New("received UDP datagram did not match the sent datagram")
	}
	if err != nil {
		failed := output.NewEvent(info, "udp_receive", module.OutcomeError, module.Network(target, "", ""),
			fmt.Sprintf("failed to receive local UDP datagram on %s", target))
		return errors.Join(err, emit(output.WithError(failed, err)))
	}
	received := output.NewEvent(info, "udp_receive", module.OutcomeExecuted, module.Network(peer.String(), "", ""),
		fmt.Sprintf("received %d UDP bytes from %s", read, peer))
	received = output.WithDetails(received, map[string]any{"source_addr": peer.String(), "local_addr": target, "bytes": read, "protocol": "udp"})
	return emit(received)
}

func (n *netUDP) sendFailure(ctx context.Context, info module.ModuleInfo, target string, local, localTraffic bool, sendErr error, emit module.EventEmitter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	failed := output.NewEvent(info, "udp_send", module.OutcomeDenied, module.Network(target, "", ""),
		fmt.Sprintf("UDP send to %s failed", target))
	failed = output.WithOutcome(failed, module.OutcomeDenied, sendErr)
	failed = output.WithDetails(failed, map[string]any{"target": target, "protocol": "udp", "local": localTraffic})
	if local {
		failed = output.WithError(failed, sendErr)
		return errors.Join(sendErr, emit(failed))
	}
	return emit(failed)
}

func (n *netUDP) DryRun(params module.Params) []string {
	target := params.String("target", "")
	if target == "" {
		return []string{"bind a local UDP socket and send one datagram to it", "receive that datagram"}
	}
	return []string{fmt.Sprintf("send one UDP datagram to %s", net.JoinHostPort(target, strconv.Itoa(params.Int("port", 0))))}
}

func (n *netUDP) Cleanup(ctx context.Context) error { return nil }

func init() {
	module.Register(func() module.Generator { return &netUDP{} })
}
