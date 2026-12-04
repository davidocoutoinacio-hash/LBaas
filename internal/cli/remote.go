package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func init() { commands["remote"] = runRemote }

const remoteUsage = `usage: octohorse remote <command>

  org create NAME [--plan free|pro|enterprise]    (platform key)
  org list
  key create NAME --role viewer|operator|owner
  apply CLUSTER -f file
  get CLUSTER
  rollback CLUSTER REVISION
  token CLUSTER
  nodes
  node revoke ID
  usage
  audit

Environment: OCTOHORSE_URL, OCTOHORSE_KEY, OCTOHORSE_CA, OCTOHORSE_ORG`

// runRemote is a thin client of the management API.
func runRemote(ctx context.Context, args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("remote", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		base = fs.String("url", env("OCTOHORSE_URL", "https://127.0.0.1:7443"), "management API URL")
		ca   = fs.String("ca", os.Getenv("OCTOHORSE_CA"), "control plane CA file")
		org  = fs.String("org", os.Getenv("OCTOHORSE_ORG"), "organization id, for platform keys")
		file = fs.String("f", "", "configuration file")
		role = fs.String("role", "viewer", "key role")
		plan = fs.String("plan", "free", "organization plan")
	)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	key := os.Getenv("OCTOHORSE_KEY") // not a flag: arguments are visible to other users
	if key == "" {
		return errors.New("set OCTOHORSE_KEY")
	}
	if !strings.HasPrefix(*base, "https://") {
		return errors.New("the management API requires https")
	}
	client, err := httpClientWithCA(*ca)
	if err != nil {
		return err
	}
	if client == nil {
		client = http.DefaultClient
	}
	send := func(method, path string, body []byte) error {
		if *org != "" {
			path += "?org=" + url.QueryEscape(*org)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(*base, "/")+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
		if err != nil {
			return err
		}
		if res.StatusCode >= 300 {
			return fmt.Errorf("%s: %s", res.Status, strings.TrimSpace(string(data)))
		}
		var pretty bytes.Buffer
		if json.Indent(&pretty, data, "", "  ") == nil {
			data = pretty.Bytes()
		}
		_, err = out.Write(data)
		return err
	}
	object := func(v map[string]any) []byte {
		b, _ := json.Marshal(v) // strings and numbers only
		return b
	}
	word := func(i int) string {
		if i < len(pos) {
			return pos[i]
		}
		return ""
	}
	esc := url.PathEscape
	switch {
	case word(0) == "org" && word(1) == "create" && len(pos) == 3:
		return send(http.MethodPost, "/api/v1/orgs", object(map[string]any{"name": pos[2], "plan": *plan}))
	case word(0) == "org" && word(1) == "list" && len(pos) == 2:
		return send(http.MethodGet, "/api/v1/orgs", nil)
	case word(0) == "key" && word(1) == "create" && len(pos) == 3:
		return send(http.MethodPost, "/api/v1/keys", object(map[string]any{"name": pos[2], "role": *role}))
	case word(0) == "apply" && len(pos) == 2:
		if _, err := readConfig(*file); err != nil {
			return err
		}
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		return send(http.MethodPut, "/api/v1/clusters/"+esc(pos[1])+"/config", data)
	case word(0) == "get" && len(pos) == 2:
		return send(http.MethodGet, "/api/v1/clusters/"+esc(pos[1]), nil)
	case word(0) == "rollback" && len(pos) == 3:
		return send(http.MethodPost, "/api/v1/clusters/"+esc(pos[1])+"/rollback", object(map[string]any{"revision": pos[2]}))
	case word(0) == "token" && len(pos) == 2:
		return send(http.MethodPost, "/api/v1/clusters/"+esc(pos[1])+"/tokens", object(map[string]any{}))
	case word(0) == "nodes" && len(pos) == 1:
		return send(http.MethodGet, "/api/v1/nodes", nil)
	case word(0) == "node" && word(1) == "revoke" && len(pos) == 3:
		return send(http.MethodDelete, "/api/v1/nodes/"+esc(pos[2]), nil)
	case (word(0) == "usage" || word(0) == "audit") && len(pos) == 1:
		return send(http.MethodGet, "/api/v1/"+pos[0], nil)
	}
	return errors.New(remoteUsage)
}
