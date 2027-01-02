package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"slices"
	"sync"
	"time"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type ingest struct {
	v1.UnimplementedIngestServer
	state *monitor.State
	slots chan struct{}
	// Last logged rejection per certificate name. Retrying sensors must not flood the log.
	rejected struct {
		sync.Mutex
		at map[string]time.Time
	}
}

func GRPC(state *monitor.State, config *tls.Config) *grpc.Server {
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(config)),
		grpc.MaxRecvMsgSize(monitor.MaxMessage),
		grpc.MaxConcurrentStreams(8),
		grpc.ConnectionTimeout(5*time.Second),
	)
	v1.RegisterIngestServer(srv, &ingest{state: state, slots: make(chan struct{}, 8)})
	return srv
}

// certificate returns the verified client leaf, or nil without a client identity.
func certificate(ctx context.Context) *x509.Certificate {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return nil
	}
	return info.State.VerifiedChains[0][0]
}

func authorized(cert *x509.Certificate, b *v1.Batch) bool {
	return cert != nil && b != nil && cert.Subject.CommonName == b.Agent &&
		slices.Contains(cert.DNSNames, b.Host) && time.Now().Before(cert.NotAfter)
}

// logRejection records the CA-verified name only. Batch fields are claims made by the client.
func (i *ingest) logRejection(cert *x509.Certificate) {
	if cert == nil {
		return
	}
	name, now := cert.Subject.CommonName, time.Now()
	i.rejected.Lock()
	defer i.rejected.Unlock()
	if last, ok := i.rejected.at[name]; ok && now.Sub(last) < time.Minute {
		return
	}
	if i.rejected.at == nil || len(i.rejected.at) >= monitor.MaxAgents {
		i.rejected.at = make(map[string]time.Time)
	}
	i.rejected.at[name] = now
	slog.Warn("agent rejected", "certificate", name, "expires", cert.NotAfter)
}

func (i *ingest) Publish(ctx context.Context, b *v1.Batch) (*v1.Receipt, error) {
	if cert := certificate(ctx); !authorized(cert, b) {
		i.logRejection(cert)
		return nil, status.Error(codes.PermissionDenied, "identity mismatch")
	}
	select {
	case i.slots <- struct{}{}:
		defer func() { <-i.slots }()
	default:
		return nil, status.Error(codes.ResourceExhausted, "busy")
	}
	accepted, err := i.state.Publish(ctx, b, time.Now())
	switch err {
	case nil:
		return &v1.Receipt{Accepted: accepted}, nil
	case monitor.ErrInvalid:
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case monitor.ErrQuota:
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	default:
		return nil, status.Error(codes.Unavailable, "storage unavailable")
	}
}
