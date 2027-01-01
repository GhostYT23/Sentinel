// Disposable loopback-only mTLS sink for the isolated guest. It requires the
// agent to report the same process executing, connecting and exiting.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"os"
	"sync"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

type sink struct {
	v1.UnimplementedIngestServer
	mu    sync.Mutex
	ready sync.Once
	seen  map[uint32]int
}

func (s *sink) Publish(ctx context.Context, b *v1.Batch) (*v1.Receipt, error) {
	p, _ := peer.FromContext(ctx)
	leaf := p.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0]
	if b.Agent != "node-1" || b.Host != "lab.local" || leaf.Subject.CommonName != b.Agent || leaf.VerifyHostname(b.Host) != nil {
		log.Fatal("unexpected agent")
	}
	s.ready.Do(func() {
		if err := os.WriteFile("/ready", nil, 0600); err != nil {
			log.Fatal(err)
		}
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range b.Events {
		if e.Process != "wget" {
			continue
		}
		fmt.Println("observed", e.Type, e.Pid, e.Process, e.Dst, e.Dport)
		switch e.Type {
		case "exec":
			if e.GetPpid() == 1 {
				s.seen[e.Pid] |= 1
			}
		case "connect":
			if e.Dst == "127.0.0.1" && e.Dport == 18765 && e.Protocol == "tcp" {
				s.seen[e.Pid] |= 2
			}
		case "exit":
			s.seen[e.Pid] |= 4
		}
		if s.seen[e.Pid] == 7 {
			s.seen[e.Pid] = 8
			fmt.Println("KERNEL_TEST_OK", e.Pid)
		}
	}
	return &v1.Receipt{Accepted: uint32(len(b.Events))}, nil
}

func main() {
	crt, err := tls.LoadX509KeyPair("/server.crt", "/server.key")
	if err != nil {
		log.Fatal(err)
	}
	ca, err := os.ReadFile("/ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		log.Fatal("invalid CA")
	}
	l, err := net.Listen("tcp", "127.0.0.1:9443")
	if err != nil {
		log.Fatal(err)
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{crt}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13})))
	v1.RegisterIngestServer(g, &sink{seen: make(map[uint32]int)})
	log.Fatal(g.Serve(l))
}
