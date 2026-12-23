package network

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/0xv1n/macnoise/pkg/module"
)

func TestEncodeExfilPayload_DNSSafe(t *testing.T) {
	encoded := encodeExfilPayload("macnoise-exfil-test")
	for _, c := range encoded {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			t.Fatalf("encoded payload contains non-DNS-safe char %q: %s", c, encoded)
		}
	}
}

func TestDNSExfilPayloadIsSensitive(t *testing.T) {
	for _, spec := range (&netDNSExfil{}).ParamSpecs() {
		if spec.Name == "payload" {
			if !spec.Sensitive {
				t.Fatal("payload parameter is not marked sensitive")
			}
			return
		}
	}
	t.Fatal("payload parameter spec not found")
}

func TestEncodeExfilPayload_NoPadding(t *testing.T) {
	encoded := encodeExfilPayload("test")
	if strings.Contains(encoded, "=") {
		t.Fatalf("encoded payload contains padding: %s", encoded)
	}
}

func TestChunkExfilLabels_RespectMax(t *testing.T) {
	input := strings.Repeat("a", 200)
	chunks := chunkExfilLabels(input, 63)
	for i, chunk := range chunks {
		if len(chunk) > 63 {
			t.Errorf("chunk %d has %d chars, max is 63", i, len(chunk))
		}
	}
	joined := strings.Join(chunks, "")
	if joined != input {
		t.Error("chunks do not reassemble to original")
	}
}

func TestChunkExfilLabels_ShortInput(t *testing.T) {
	chunks := chunkExfilLabels("abc", 63)
	if len(chunks) != 1 || chunks[0] != "abc" {
		t.Errorf("short input produced %v, want [abc]", chunks)
	}
}

func TestExfilQueries_DefaultPayload(t *testing.T) {
	queries := requireExfilQueries(t, "macnoise-exfil-test", defaultExfilDomain, "")
	if len(queries) == 0 {
		t.Fatal("expected at least one query")
	}
	for i, q := range queries {
		if !strings.HasSuffix(q, "."+defaultExfilDomain) {
			t.Errorf("query %d missing base domain suffix: %s", i, q)
		}
		if len(q) > dnsNameMax {
			t.Errorf("query %d exceeds DNS name max (%d): %s", i, len(q), q)
		}
		parts := strings.SplitN(q, ".", 2)
		if len(parts[0]) > dnsLabelMax {
			t.Errorf("query %d label exceeds 63 chars (%d): %s", i, len(parts[0]), q)
		}
	}
}

func TestExfilQueries_ContainsSequenceNumber(t *testing.T) {
	queries := requireExfilQueries(t, "macnoise-exfil-test", defaultExfilDomain, "")
	for i, q := range queries {
		seq := strings.SplitN(q, ".", 3)[1]
		want := fmt.Sprintf("%d", i)
		if seq != want {
			t.Errorf("query %d has seq %q, want %q", i, seq, want)
		}
	}
}

func TestExfilQueries_NameTooLong(t *testing.T) {
	longDomain := strings.Repeat("x", 240) + ".invalid"
	if _, err := exfilQueries("test", longDomain, ""); err == nil {
		t.Fatal("exfilQueries accepted a query exceeding the DNS name maximum")
	}
}

func TestExfilQueries_EmptyPayload(t *testing.T) {
	if _, err := exfilQueries("", defaultExfilDomain, ""); err == nil {
		t.Fatal("exfilQueries accepted an empty payload")
	}
}

func TestExfilQueries_RejectsPartialPayload(t *testing.T) {
	baseDomain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 51) + ".invalid"
	if _, err := exfilQueries(strings.Repeat("payload", 100), baseDomain, ""); err == nil {
		t.Fatal("exfilQueries silently dropped an unrepresentable payload chunk")
	}
}

func TestDNSExfilRejectsUnrepresentableQuery(t *testing.T) {
	longDomain := strings.Repeat("x", 240) + ".invalid"
	emitted := 0
	err := (&netDNSExfil{}).Generate(context.Background(), module.Params{
		"payload":     "test",
		"base_domain": longDomain,
	}, func(module.TelemetryEvent) error {
		emitted++
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds DNS name max") {
		t.Fatalf("Generate error = %v, want DNS name length error", err)
	}
	if emitted != 0 {
		t.Fatalf("emitted %d events for an incomplete payload", emitted)
	}
}

func TestDNSExfilPrereqsIncludeRunIDInNameLimit(t *testing.T) {
	baseDomain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 40)
	params := module.Params{"payload": "test", "base_domain": baseDomain}
	mod := &netDNSExfil{}
	if err := mod.ValidateParams(params); err != nil {
		t.Fatalf("params without run ID should fit: %v", err)
	}
	ctx := module.ContextWithRunID(context.Background(), "deadbeef01234567")
	if err := mod.CheckPrereqs(ctx, params); err == nil || !strings.Contains(err.Error(), "exceeds DNS name max") {
		t.Fatalf("CheckPrereqs error = %v, want name length error with run ID", err)
	}
}

func TestExfilQueries_RunIDLabel(t *testing.T) {
	runID := "deadbeef01234567"
	queries := requireExfilQueries(t, "macnoise-exfil-test", defaultExfilDomain, runID)
	if len(queries) == 0 {
		t.Fatal("expected at least one query")
	}
	for i, q := range queries {
		if !strings.Contains(q, "."+runID+".") {
			t.Errorf("query %d missing cleartext run ID label: %s", i, q)
		}
		if !strings.HasSuffix(q, "."+runID+"."+defaultExfilDomain) {
			t.Errorf("query %d: run ID label not positioned before base domain: %s", i, q)
		}
	}
}

func TestDNSExfilDryRunMatchesQueries(t *testing.T) {
	mod := &netDNSExfil{}
	steps := mod.DryRun(module.Params{})
	queries := requireExfilQueries(t, "macnoise-exfil-test", defaultExfilDomain, "")
	if len(steps) != len(queries) {
		t.Errorf("dry run listed %d steps, want %d", len(steps), len(queries))
	}
}

func requireExfilQueries(t *testing.T, payload, baseDomain, runID string) []string {
	t.Helper()
	queries, err := exfilQueries(payload, baseDomain, runID)
	if err != nil {
		t.Fatal(err)
	}
	return queries
}
