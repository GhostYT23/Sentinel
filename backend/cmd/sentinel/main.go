// Command sentinel runs a single-writer service. Demo mode never opens an
// ingestion listener, connects to a database or reads production credentials.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/GhostYT23/Sentinel/backend/internal/demo"
	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
	"github.com/GhostYT23/Sentinel/backend/internal/server"
	"github.com/GhostYT23/Sentinel/backend/migrations"
	"google.golang.org/grpc"
)

type config struct {
	allowHTTPDB                                   bool
	simulated                                     bool
	http, grpc, static, secrets, clickhouse, user string
	days                                          int
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	var c config
	flag.BoolVar(&c.simulated, "demo", false, "local simulation with anonymous administration and no persistence")
	flag.StringVar(&c.http, "http", "127.0.0.1:8090", "dashboard listener (HTTPS unless -demo)")
	flag.StringVar(&c.grpc, "grpc", "127.0.0.1:9443", "mTLS agent listener")
	flag.StringVar(&c.static, "static", "../frontend/dist", "dashboard build directory")
	flag.StringVar(&c.secrets, "secrets", ".local", "server credential directory")
	flag.StringVar(&c.clickhouse, "clickhouse", "http://127.0.0.1:8123", "private ClickHouse HTTP(S) endpoint")
	flag.StringVar(&c.user, "db-user", "sentinel", "ClickHouse user")
	flag.IntVar(&c.days, "retention", 30, "telemetry retention in days (1–365)")
	flag.BoolVar(&c.allowHTTPDB, "allow-http-db", false, "allow unencrypted ClickHouse on an isolated development network")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, c); err != nil {
		slog.Error("service stopped", "reason", err)
		os.Exit(1)
	}
}

type credentials struct {
	web, transport          *tls.Config
	admin, viewer, password string
}

func readCredentials(dir string) (credentials, error) {
	var c credentials
	for name, dst := range map[string]*string{"admin.token": &c.admin, "viewer.token": &c.viewer, "db.password": &c.password} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return c, fmt.Errorf("read %s: %w", name, err)
		}
		*dst = strings.TrimSpace(string(b))
		if len(*dst) < 32 || len(*dst) > 1024 {
			return c, fmt.Errorf("%s must be 32–1024 bytes", name)
		}
	}
	if c.admin == c.viewer || c.admin == c.password || c.viewer == c.password {
		return c, errors.New("use distinct credentials")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	if err != nil {
		return c, err
	}
	c.web = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}
	c.transport = c.web.Clone()
	c.transport.ClientAuth = tls.RequireAndVerifyClientCert
	c.transport.ClientCAs = x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil || !c.transport.ClientCAs.AppendCertsFromPEM(pem) {
		return c, errors.New("a trusted client CA is required in ca.crt")
	}
	return c, nil
}

func simulate(ctx context.Context, s *monitor.State) error {
	now := time.Now()
	for _, batch := range demo.Batches(now) {
		if _, err := s.Publish(ctx, batch, now); err != nil {
			return err
		}
	}
	go func() {
		ticks := time.NewTicker(2 * time.Second)
		defer ticks.Stop()
		for i := 0; ; i++ {
			select {
			case <-ctx.Done():
				return
			case t := <-ticks.C:
				if _, err := s.Publish(ctx, demo.Next(t, i), t); err != nil {
					slog.Warn("simulation skipped batch", "reason", err)
				}
			}
		}
	}()
	return nil
}

func validEndpoint(endpoint string, allowHTTP bool) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && (allowHTTP || net.ParseIP(u.Hostname()).IsLoopback() || u.Hostname() == "localhost")
}

func run(ctx context.Context, c config) error {
	if c.days < 1 || c.days > 365 {
		return errors.New("retention must be 1–365 days")
	}
	lifetime := 24 * time.Hour * time.Duration(c.days)
	var certs credentials
	var db monitor.Journal
	var err error
	if !c.simulated {
		if !validEndpoint(c.clickhouse, c.allowHTTPDB) {
			return errors.New("invalid ClickHouse endpoint: use HTTPS outside loopback and supply credentials separately")
		}
		if certs, err = readCredentials(c.secrets); err != nil {
			return err
		}
		if db, err = migrations.Connect(ctx, c.clickhouse, c.user, certs.password, lifetime); err != nil {
			return err
		}
	}
	s, err := monitor.Open(ctx, db, lifetime)
	if err != nil {
		return fmt.Errorf("restore journal: %w", err)
	}
	if c.simulated {
		slog.Warn("simulated data only; anyone with access has demo admin rights")
		if err := simulate(ctx, s); err != nil {
			return err
		}
	}
	static, err := os.OpenRoot(c.static)
	if err != nil {
		return err
	}
	defer static.Close()
	if i, err := static.Stat("index.html"); err != nil || !i.Mode().IsRegular() {
		return errors.New("missing index.html in dashboard build directory")
	}
	h := &http.Server{
		Handler:           server.Dashboard(s, c.simulated, certs.admin, certs.viewer, static.FS()),
		TLSConfig:         certs.web,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16384,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	web, err := net.Listen("tcp", c.http)
	if err != nil {
		return err
	}
	defer web.Close()
	errs := make(chan error, 2)
	var g *grpc.Server
	if !c.simulated {
		rpc, err := net.Listen("tcp", c.grpc)
		if err != nil {
			return err
		}
		defer rpc.Close()
		g = server.GRPC(s, certs.transport)
		go func() { errs <- g.Serve(rpc) }()
	}
	go func() {
		if c.simulated {
			errs <- h.Serve(web)
		} else {
			errs <- h.ServeTLS(web, "", "")
		}
	}()
	slog.Info("dashboard listening", "address", web.Addr().String(), "demo", c.simulated)
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	deadline, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if g != nil {
		done := make(chan struct{})
		go func() { g.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-deadline.Done():
			g.Stop()
		}
	}
	return h.Shutdown(deadline)
}
