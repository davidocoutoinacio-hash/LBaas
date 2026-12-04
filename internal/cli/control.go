package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/davidocoutoinacio-hash/LBaas/internal/control"
	"github.com/davidocoutoinacio-hash/LBaas/internal/pki"
	"github.com/davidocoutoinacio-hash/LBaas/internal/sockhttp"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

func init() { commands["control"] = runControl }

func runControl(ctx context.Context, args []string, _, errOut io.Writer) error {
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		state    = fs.String("state", env("OCTOHORSE_STATE", "/var/lib/octohorse"), "state directory")
		apiAddr  = fs.String("listen", env("OCTOHORSE_LISTEN", "127.0.0.1:7443"), "management API and dashboard address")
		nodeAddr = fs.String("node-listen", env("OCTOHORSE_NODE_LISTEN", "0.0.0.0:7444"), "node API address")
		names    = fs.String("names", env("OCTOHORSE_NAMES", "localhost,127.0.0.1"), "host names and addresses in the server certificate")
		database = fs.String("database", os.Getenv("OCTOHORSE_DATABASE_URL"), "PostgreSQL URL; empty stores state in a file")
		loopback = fs.Bool("allow-loopback", false, "allow loopback backends")
		private  = fs.Bool("allow-private-webhooks", false, "allow webhooks to private addresses")
		currency = fs.String("currency", env("OCTOHORSE_CURRENCY", "usd"), "currency of invoices")
		public   = fs.String("public-url", env("OCTOHORSE_PUBLIC_URL", "https://localhost:7443"), "address of the dashboard, for payment return links")
	)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(errOut, nil))
	ca, err := pki.LoadOrCreate(filepath.Join(*state, "pki"))
	if err != nil {
		return err
	}
	var db store.Store
	if *database != "" {
		db, err = store.OpenPostgres(ctx, *database)
	} else {
		db, err = store.OpenFile(filepath.Join(*state, "control.json"))
	}
	if err != nil {
		return err
	}
	defer db.Close()
	s := control.New(db, ca, log)
	s.AllowLoopback, s.AllowPrivateWebhooks, s.Currency = *loopback, *private, *currency
	// Gateway credentials come from the environment only.
	s.Payments = control.Payments{SecretKey: os.Getenv("OCTOHORSE_STRIPE_SECRET_KEY"), WebhookSecret: os.Getenv("OCTOHORSE_STRIPE_WEBHOOK_SECRET"), PublicURL: *public}

	secret, err := s.Bootstrap(ctx)
	if err != nil {
		return err
	}
	if secret != "" {
		// Written to a private file so that it never reaches log collectors.
		path := filepath.Join(*state, "admin.key")
		if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
			return err
		}
		log.Info("platform administrator key created; store it safely and delete the file", "file", path)
	}
	if err := os.WriteFile(filepath.Join(*state, "ca.pem"), ca.PEM, 0o644); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	serve := func(addr string, handler *controlHandler) error {
		cfg, err := s.TLSConfig(list(*names), handler.nodes)
		if err != nil {
			return err
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		srv := sockhttp.NewServer(handler.h)
		srv.TLSConfig = cfg
		go func() { errs <- sockhttp.Serve(ctx, srv, l) }()
		return nil
	}
	if err := serve(*apiAddr, &controlHandler{h: s.API()}); err != nil {
		return err
	}
	if err := serve(*nodeAddr, &controlHandler{h: s.Nodes(), nodes: true}); err != nil {
		return err
	}
	go s.Run(ctx)
	log.Info("control plane started", "api", *apiAddr, "nodes", *nodeAddr)
	err = <-errs
	cancel()
	return errors.Join(err, <-errs, flush(db))
}

type controlHandler struct {
	h     http.Handler
	nodes bool
}

func flush(s store.Store) error {
	if f, ok := s.(*store.File); ok {
		if err := f.Flush(); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}
	}
	return nil
}
