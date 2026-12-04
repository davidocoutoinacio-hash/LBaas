package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const schema = `
CREATE TABLE IF NOT EXISTS octohorse_state (
	id int PRIMARY KEY CHECK (id = 1), version bigint NOT NULL, data jsonb NOT NULL);
INSERT INTO octohorse_state VALUES (1, 0, '{}') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS octohorse_reports (node text PRIMARY KEY, data jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS octohorse_usage (
	org text NOT NULL, month text NOT NULL, requests numeric NOT NULL, PRIMARY KEY (org, month));
CREATE TABLE IF NOT EXISTS octohorse_samples (
	node text NOT NULL, minute bigint NOT NULL, data jsonb NOT NULL, PRIMARY KEY (node, minute));
`

// Postgres allows several control plane replicas to share state.
type Postgres struct {
	pool *pgxpool.Pool

	mu      sync.Mutex
	version int64
	view    *State
}

// OpenPostgres connects and creates the schema.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	// The advisory lock keeps replicas starting together from racing.
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7305771)"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("database schema: %w", err)
	}
	return &Postgres{pool: pool}, nil
}

// View implements Store, decoding the state only when its version changes.
func (p *Postgres) View(ctx context.Context) (*State, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var version int64
	if err := p.pool.QueryRow(ctx, "SELECT version FROM octohorse_state WHERE id = 1").Scan(&version); err != nil {
		return nil, err
	}
	if p.view != nil && p.version == version {
		return p.view, nil
	}
	var data []byte
	if err := p.pool.QueryRow(ctx, "SELECT version, data FROM octohorse_state WHERE id = 1").Scan(&version, &data); err != nil {
		return nil, err
	}
	s, err := decode(data)
	if err != nil {
		return nil, err
	}
	p.view, p.version = s, version
	return s, nil
}

// Update implements Store using a row lock.
func (p *Postgres) Update(ctx context.Context, change func(*State) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var data []byte
		if err := tx.QueryRow(ctx, "SELECT data FROM octohorse_state WHERE id = 1 FOR UPDATE").Scan(&data); err != nil {
			return err
		}
		s, err := decode(data)
		if err != nil {
			return err
		}
		if err := change(s); err != nil {
			return err
		}
		if data, err = json.Marshal(s); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE octohorse_state SET data = $1, version = version + 1 WHERE id = 1", data)
		return err
	})
}

// Report implements Store.
func (p *Postgres) Report(ctx context.Context, org, node string, r Report) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", node); err != nil {
			return err
		}
		var previous Report
		var raw []byte
		err := tx.QueryRow(ctx, "SELECT data FROM octohorse_reports WHERE node = $1", node).Scan(&raw)
		if err == nil {
			err = json.Unmarshal(raw, &previous)
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO octohorse_reports VALUES ($1, $2) ON CONFLICT (node) DO UPDATE SET data = $2", node, data); err != nil {
			return err
		}
		if err := saveSample(ctx, tx, sampleOf(node, previous, r)); err != nil {
			return err
		}
		n := served(previous.Status.Requests, r.Status.Requests)
		if n == 0 {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO octohorse_usage VALUES ($1, $2, $3)
			ON CONFLICT (org, month) DO UPDATE SET requests = octohorse_usage.requests + $3`,
			org, r.Seen.UTC().Format("2006-01"), int64(n))
		return err
	})
}

// Reports implements Store.
func (p *Postgres) Reports(ctx context.Context) (map[string]Report, error) {
	rows, err := p.pool.Query(ctx, "SELECT node, data FROM octohorse_reports")
	if err != nil {
		return nil, err
	}
	out := map[string]Report{}
	var node string
	var data []byte
	_, err = pgx.ForEachRow(rows, []any{&node, &data}, func() error {
		var r Report
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		out[node] = r
		return nil
	})
	return out, err
}

// Usage implements Store.
func (p *Postgres) Usage(ctx context.Context, org string) (map[string]uint64, error) {
	rows, err := p.pool.Query(ctx, "SELECT month, requests::bigint FROM octohorse_usage WHERE org = $1", org)
	if err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	var month string
	var n int64
	_, err = pgx.ForEachRow(rows, []any{&month, &n}, func() error {
		out[month] = uint64(n)
		return nil
	})
	return out, err
}

func saveSample(ctx context.Context, tx pgx.Tx, s Sample) error {
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT data FROM octohorse_samples WHERE node = $1 AND minute = $2", s.Node, s.Minute).Scan(&raw)
	switch {
	case err == nil:
		var old Sample
		if err := json.Unmarshal(raw, &old); err != nil {
			return err
		}
		old.Merge(s)
		s = old
	case errors.Is(err, pgx.ErrNoRows):
		// A new minute is a convenient moment to expire old ones.
		cut := s.Minute - int64(Retention/time.Second)
		if _, err := tx.Exec(ctx, "DELETE FROM octohorse_samples WHERE node = $1 AND minute < $2", s.Node, cut); err != nil {
			return err
		}
	default:
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO octohorse_samples VALUES ($1, $2, $3) ON CONFLICT (node, minute) DO UPDATE SET data = $3", s.Node, s.Minute, data)
	return err
}

// Samples implements Store.
func (p *Postgres) Samples(ctx context.Context, nodes []string, since time.Time) ([]Sample, error) {
	rows, err := p.pool.Query(ctx, "SELECT data FROM octohorse_samples WHERE node = ANY($1) AND minute >= $2 ORDER BY node, minute", nodes, since.Unix())
	if err != nil {
		return nil, err
	}
	var out []Sample
	var data []byte
	_, err = pgx.ForEachRow(rows, []any{&data}, func() error {
		var s Sample
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
	return out, err
}

// Close implements Store.
func (p *Postgres) Close() { p.pool.Close() }
