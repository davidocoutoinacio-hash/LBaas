package cli

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/davidocoutoinacio-hash/LBaas/internal/link"
)

var invalidName = regexp.MustCompile(`[^a-z0-9-]+`)

func hostname() string {
	h, _ := os.Hostname()
	h = strings.Trim(invalidName.ReplaceAllString(strings.ToLower(h), "-"), "-")
	if h == "" {
		return "node"
	}
	return strings.Trim(h[:min(len(h), 63)], "-")
}

// joinFlags registers the control plane options of the agent. A node enrolls
// once; afterwards the saved identity is used and the token is ignored.
func joinFlags(fs *flag.FlagSet) func(context.Context, string, *slog.Logger) (*link.Link, error) {
	var (
		url   = fs.String("control", os.Getenv("OCTOHORSE_CONTROL"), "control plane node URL, https://host:7444")
		token = fs.String("join-token", os.Getenv("OCTOHORSE_JOIN_TOKEN"), "single-use enrollment token")
		name  = fs.String("node-name", env("OCTOHORSE_NODE_NAME", hostname()), "node name")
	)
	return func(ctx context.Context, state string, log *slog.Logger) (*link.Link, error) {
		dir := filepath.Join(state, "link")
		if !link.Enrolled(dir) {
			if *token == "" {
				return nil, nil // standalone node
			}
			if err := link.Join(ctx, dir, *url, *token, *name); err != nil {
				return nil, err
			}
			log.Info("node enrolled", "control", *url)
		}
		l, err := link.Open(dir, log)
		if err != nil {
			return nil, err
		}
		return l, nil
	}
}
