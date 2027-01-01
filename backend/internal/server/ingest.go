package server

import (
	"context"
	"crypto/tls"
	"slices"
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
}

func GRPC(state *monitor.State, config *tls.Config) *grpc.Server {
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(config)), grpc.MaxRecvMsgSize(monitor.MaxMessage), grpc.MaxConcurrentStreams(8), grpc.ConnectionTimeout(5*time.Second))
	v1.RegisterIngestServer(srv, &ingest{state: state, slots: make(chan struct{}, 8)})
	return srv
}

func authorized(ctx context.Context, b *v1.Batch) bool {
	p, ok := peer.FromContext(ctx)
	if !ok || b == nil {
		return false
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return false
	}
	cert := info.State.VerifiedChains[0][0]
	return cert.Subject.CommonName == b.Agent && slices.Contains(cert.DNSNames, b.Host) && time.Now().Before(cert.NotAfter)
}

func (i *ingest) Publish(ctx context.Context, b *v1.Batch) (*v1.Receipt, error) {
	if !authorized(ctx, b) {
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
