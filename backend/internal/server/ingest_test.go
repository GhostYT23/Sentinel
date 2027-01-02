package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestAgentIdentity(t *testing.T) {
	s := testState(t)
	rpc := ingest{state: s, slots: make(chan struct{}, 1)}
	b := telemetry("one")
	if _, err := rpc.Publish(t.Context(), b); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "node"}, DNSNames: []string{"db"}, NotAfter: time.Now().Add(time.Hour)}
	ctx := peer.NewContext(t.Context(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}}})
	if r, err := rpc.Publish(ctx, b); err != nil || r.Accepted != 1 {
		t.Fatal(r, err)
	}
	b.Host = "other"
	if _, err := rpc.Publish(ctx, b); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	b.Host, b.Agent = "db", "other"
	if _, err := rpc.Publish(ctx, b); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	b.Agent = "node"
	b.Events[0].SchemaVersion = 123
	if _, err := rpc.Publish(ctx, b); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	cert.NotAfter = time.Now().Add(-time.Hour)
	if _, err := rpc.Publish(ctx, b); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
}

func TestRejectedAgentIsLoggedOncePerMinute(t *testing.T) {
	logs := captureLogs(t)
	rpc := ingest{state: testState(t), slots: make(chan struct{}, 1)}
	call := func(name string) {
		t.Helper()
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{"db"}, NotAfter: time.Now().Add(time.Hour)}
		ctx := peer.NewContext(t.Context(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}}})
		b := telemetry("one")
		b.Agent = "claimed-by-client"
		if _, err := rpc.Publish(ctx, b); status.Code(err) != codes.PermissionDenied {
			t.Fatal(err)
		}
	}
	call("node-7")
	call("node-7")
	call("node-8")
	out := logs.String()
	if strings.Count(out, "agent rejected") != 2 || strings.Count(out, `"certificate":"node-7"`) != 1 || !strings.Contains(out, `"certificate":"node-8"`) {
		t.Fatalf("unexpected records: %q", out)
	}
	if strings.Contains(out, "claimed-by-client") {
		t.Fatal("unverified identity reached the log")
	}
}
