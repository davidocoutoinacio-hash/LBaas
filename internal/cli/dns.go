package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"

	"github.com/davidocoutoinacio-hash/LBaas/internal/dns"
)

func init() { commands["dns"] = runDNS }

func runDNS(ctx context.Context, args []string, _, errOut io.Writer) error {
	fs := flag.NewFlagSet("dns", flag.ContinueOnError)
	fs.SetOutput(errOut)
	file := fs.String("config", os.Getenv("OCTOHORSE_DNS_CONFIG"), "zone configuration file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("-config is required")
	}
	data, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	c, err := dns.Parse(data)
	if err != nil {
		return err
	}
	return dns.New(c, slog.New(slog.NewJSONHandler(errOut, nil))).Run(ctx)
}
