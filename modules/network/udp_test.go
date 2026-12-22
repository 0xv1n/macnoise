package network

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestNetUDPLoopbackRoundTrip(t *testing.T) {
	var events []module.TelemetryEvent
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := (&netUDP{}).Generate(ctx, module.Params{}, captureNetworkEvents(&events))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].EventType != "udp_send" || events[1].EventType != "udp_receive" {
		t.Fatalf("events = %+v, want udp_send then udp_receive", events)
	}
	for _, event := range events {
		if event.Outcome != module.OutcomeExecuted || event.Subject.Network == nil {
			t.Fatalf("event = %+v, want executed network event", event)
		}
	}
	if events[0].Details["bytes"] != len("MACNOISE_UDP") || events[1].Details["bytes"] != len("MACNOISE_UDP") {
		t.Fatalf("event byte counts = %v/%v", events[0].Details["bytes"], events[1].Details["bytes"])
	}
}

func TestNetUDPRemoteSendDoesNotClaimReceipt(t *testing.T) {
	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	port := receiver.LocalAddr().(*net.UDPAddr).Port
	var events []module.TelemetryEvent
	err = (&netUDP{}).Generate(context.Background(), module.Params{
		"target": "127.0.0.1", "port": port, "payload": "probe",
	}, captureNetworkEvents(&events))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "udp_send" || events[0].Outcome != module.OutcomeExecuted {
		t.Fatalf("events = %+v, want one executed send", events)
	}
	if events[0].Details["local"] != true {
		t.Fatalf("explicit loopback target marked non-local: %v", events[0].Details)
	}
	if strings.Contains(strings.ToLower(events[0].Message), "delivered") || strings.Contains(strings.ToLower(events[0].Message), "received") {
		t.Fatalf("send message claims delivery: %q", events[0].Message)
	}
	if events[0].Subject.Network.Address != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
		t.Fatalf("send target = %q", events[0].Subject.Network.Address)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	read, _, err := receiver.ReadFrom(buf)
	if err != nil || string(buf[:read]) != "probe" {
		t.Fatalf("received %q, %v, want probe", buf[:read], err)
	}
}

func TestNetUDPAlreadyCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := (&netUDP{}).Generate(ctx, nil, func(event module.TelemetryEvent) error {
		t.Fatalf("canceled call emitted %+v", event)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Generate = %v, want context.Canceled", err)
	}
}

func TestNetUDPFailedExplicitLoopbackSendKeepsDirection(t *testing.T) {
	var events []module.TelemetryEvent
	err := (&netUDP{}).Generate(context.Background(), module.Params{
		"target": "127.0.0.1", "port": 5353, "payload": strings.Repeat("x", 70000),
	}, captureNetworkEvents(&events))
	if err != nil {
		t.Fatalf("environment refused send: %v", err)
	}
	if len(events) != 1 || events[0].EventType != "udp_send" || events[0].Outcome != module.OutcomeDenied {
		t.Fatalf("events = %+v, want denied UDP send", events)
	}
	if events[0].Details["local"] != true {
		t.Fatalf("failed loopback send marked non-local: %v", events[0].Details)
	}
}

func TestNetUDPRequiresRemotePort(t *testing.T) {
	err := (&netUDP{}).ValidateParams(module.Params{"target": "example.com"})
	if err == nil {
		t.Fatal("remote target without port passed validation")
	}
}
