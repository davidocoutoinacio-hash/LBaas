package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// contract is the behaviour every implementation must provide.
func contract(t *testing.T, s Store) {
	ctx := context.Background()
	org := "org-" + time.Now().Format("150405.000000")
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Update(ctx, func(st *State) error {
				st.Record(Event{Org: org, Action: "add", Target: string(rune('a' + i))})
				return nil
			}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	boom := errors.New("boom")
	if err := s.Update(ctx, func(st *State) error { st.Record(Event{Org: org}); return boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	st, err := s.View(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range st.Audit {
		if e.Org == org {
			n++
		}
	}
	if n != 20 {
		t.Fatalf("lost or leaked updates: %d", n)
	}
	for _, total := range []uint64{100, 150, 30} { // 30 means a restart
		r := Report{Seen: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)}
		r.Status.Requests = total
		r.Status.Traffic.Status2xx = total
		if err := s.Report(ctx, org, org+"-node", r); err != nil {
			t.Fatal(err)
		}
	}
	usage, err := s.Usage(ctx, org)
	if err != nil || usage["2026-12"] != 180 {
		t.Fatalf("usage %v %v", usage, err)
	}
	samples, err := s.Samples(ctx, []string{org + "-node"}, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	if err != nil || len(samples) != 1 || samples[0].Requests() != 80 {
		t.Fatalf("samples %+v %v", samples, err)
	}
}

func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contract(t, s)
	s.Close()
	again, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := again.View(context.Background()); len(st.Audit) != 20 {
		t.Fatalf("not persisted: %d", len(st.Audit))
	}
}

func TestPostgres(t *testing.T) {
	url := os.Getenv("OCTOHORSE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("OCTOHORSE_TEST_DATABASE_URL not set")
	}
	s, err := OpenPostgres(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	contract(t, s)
}
