package updater

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/cdbstore"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
)

func list(n int, prefix string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%s%d.example\n", prefix, i)
	}
	return b.String()
}

type fixture struct {
	u    *Updater
	srv  *httptest.Server
	body atomic.Value // string
	code atomic.Int32
	hits atomic.Int32
	dir  string
}

func newFixture(t *testing.T, min int) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir()}
	f.code.Store(200)
	f.body.Store("")
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.WriteHeader(int(f.code.Load()))
		fmt.Fprint(w, f.body.Load().(string))
	}))
	t.Cleanup(f.srv.Close)
	cfg := &config.Config{}
	cfg.ISP.Name = "x"
	cfg.Block.IPv4 = "192.0.2.1"
	cfg.Paths.DataDir = f.dir
	cfg.Update.SourceURL = f.srv.URL
	cfg.Update.MinDomains = min
	cfg.Update.MaxDropPercent = 30
	st, err := state.Open(filepath.Join(f.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	f.u = &Updater{Cfg: cfg, State: st, HTTP: f.srv.Client(), Backoff: []time.Duration{time.Millisecond, time.Millisecond}}
	return f
}

func (f *fixture) active() string { return filepath.Join(f.dir, ActiveFile) }

func TestRunSuccess(t *testing.T) {
	f := newFixture(t, 100000)
	f.body.Store(list(150000, "d"))
	r, err := f.u.Run(context.Background(), false)
	if err != nil || r.Count != 150000 || r.Rejected {
		t.Fatalf("r=%+v err=%v", r, err)
	}
	if ok, _ := cdbstore.LookupSuffix(f.active(), "www.d149999.example"); !ok {
		t.Error("domain missing from CDB")
	}
	s := f.u.State.Get().Update
	if s.ActiveCount != 150000 || s.LastError != "" || s.LastSuccess.IsZero() || s.ETag != `"v1"` {
		t.Errorf("state %+v", s)
	}
}

func TestRunRejectsHTMLPage(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(200, "old"))
	if _, err := f.u.Run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	f.u.State.Mutate(func(s *state.State) { s.Update.ETag = "" })
	f.body.Store("<html><body>Maintenance</body></html>")
	r, err := f.u.Run(context.Background(), false)
	if err == nil || !r.Rejected {
		t.Fatalf("want rejection, r=%+v err=%v", r, err)
	}
	if ok, _ := cdbstore.LookupExact(f.active(), "old5.example"); !ok {
		t.Error("old list lost")
	}
	if s := f.u.State.Get().Update; !strings.Contains(s.LastError, "terlalu sedikit") || s.ActiveCount != 200 {
		t.Errorf("state %+v", s)
	}
}

func TestRunRejectsBigDropThenAccept(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(2000, "a"))
	if _, err := f.u.Run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	f.u.State.Mutate(func(s *state.State) { s.Update.ETag = "" })
	f.body.Store(list(1200, "b"))
	r, err := f.u.Run(context.Background(), false)
	if err == nil || !r.Rejected {
		t.Fatalf("want rejection, r=%+v err=%v", r, err)
	}
	s := f.u.State.Get().Update
	if s.PendingCount != 1200 || s.ActiveCount != 2000 || s.PendingReason == "" {
		t.Fatalf("state %+v", s)
	}
	if ok, _ := cdbstore.LookupExact(f.active(), "a1999.example"); !ok {
		t.Error("active replaced on rejection")
	}
	hits := f.hits.Load()
	r, err = f.u.AcceptPending(context.Background())
	if err != nil || r.Count != 1200 {
		t.Fatalf("accept r=%+v err=%v", r, err)
	}
	if f.hits.Load() != hits {
		t.Error("AcceptPending downloaded again")
	}
	s = f.u.State.Get().Update
	if s.ActiveCount != 1200 || s.PendingCount != 0 || s.PendingReason != "" {
		t.Errorf("after accept %+v", s)
	}
	if ok, _ := cdbstore.LookupExact(f.active(), "b5.example"); !ok {
		t.Error("pending not activated")
	}
	if _, err := f.u.AcceptPending(context.Background()); err == nil {
		t.Error("second accept should fail: no pending")
	}
}

func TestRunForce(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(2000, "a"))
	f.u.Run(context.Background(), false)
	f.u.State.Mutate(func(s *state.State) { s.Update.ETag = "" })
	f.body.Store(list(1200, "b"))
	r, err := f.u.Run(context.Background(), true)
	if err != nil || r.Rejected || r.Count != 1200 {
		t.Fatalf("r=%+v err=%v", r, err)
	}
}

func TestForceStillEnforcesMinimum(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store("a.com\n")
	if r, err := f.u.Run(context.Background(), true); err == nil || !r.Rejected {
		t.Fatalf("force bypassed minimum: r=%+v", r)
	}
}

func TestRunNotModified(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(200, "a"))
	f.u.Run(context.Background(), false)
	r, err := f.u.Run(context.Background(), false)
	if err != nil || !r.NotModified {
		t.Fatalf("r=%+v err=%v", r, err)
	}
	if f.u.State.Get().Update.ActiveCount != 200 {
		t.Error("count changed")
	}
}

func TestRunHTTPError(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(200, "a"))
	f.u.Run(context.Background(), false)
	f.u.State.Mutate(func(s *state.State) { s.Update.ETag = "" })
	f.code.Store(500)
	before := f.hits.Load()
	if _, err := f.u.Run(context.Background(), false); err == nil {
		t.Fatal("want error")
	}
	if got := f.hits.Load() - before; got != 3 {
		t.Errorf("attempts %d want 3", got)
	}
	s := f.u.State.Get().Update
	if s.LastError == "" || s.ActiveCount != 200 {
		t.Errorf("state %+v", s)
	}
	if ok, _ := cdbstore.LookupExact(f.active(), "a1.example"); !ok {
		t.Error("old list lost")
	}
}

func TestRunNoRetryOn404(t *testing.T) {
	f := newFixture(t, 100)
	f.code.Store(404)
	f.u.Run(context.Background(), false)
	if f.hits.Load() != 1 {
		t.Errorf("hits %d", f.hits.Load())
	}
}

func TestRunAsyncBusy(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(200, "a"))
	f.u.mu.Lock()
	if f.u.RunAsync(false) {
		t.Error("RunAsync started while busy")
	}
	if _, err := f.u.Run(context.Background(), false); err != ErrBusy {
		t.Errorf("Run while busy: %v", err)
	}
	f.u.mu.Unlock()
	if !f.u.RunAsync(false) {
		t.Fatal("RunAsync refused when idle")
	}
	for i := 0; i < 200 && f.u.State.Get().Update.ActiveCount == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if f.u.State.Get().Update.ActiveCount != 200 {
		t.Error("async run did not activate list")
	}
}

func TestRunBusyAcrossProcesses(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(200, "a"))
	other := &Updater{Cfg: f.u.Cfg, State: f.u.State}
	unlock, err := other.lockFile()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.u.Run(context.Background(), false); err != ErrBusy {
		t.Fatalf("Run with lock held elsewhere: %v", err)
	}
	if f.u.RunAsync(false) {
		t.Fatal("RunAsync with lock held elsewhere")
	}
	unlock()
	if _, err := f.u.Run(context.Background(), false); err != nil {
		t.Fatalf("Run after unlock: %v", err)
	}
}

func TestHistoryRecorded(t *testing.T) {
	f := newFixture(t, 100)
	ctx := context.Background()
	clearETag := func() { f.u.State.Mutate(func(s *state.State) { s.Update.ETag = "" }) }
	f.body.Store(list(200, "a"))
	if _, err := f.u.Run(ctx, false); err != nil {
		t.Fatal(err)
	}
	clearETag()
	f.body.Store(list(300, "b") + "co.id\n")
	if _, err := f.u.Run(ctx, false); err != nil {
		t.Fatal(err)
	}
	f.u.Run(ctx, false) // 304
	clearETag()
	f.code.Store(500)
	f.u.Run(ctx, false)
	clearETag()
	f.code.Store(200)
	f.body.Store(list(150, "c"))
	f.u.Run(ctx, false) // turun 50% -> tertahan
	up := f.u.State.Get().Update
	want := []string{"rejected", "failed", "unchanged", "ok", "ok"}
	if len(up.History) != len(want) {
		t.Fatalf("history %+v", up.History)
	}
	for i, w := range want {
		if up.History[i].Result != w {
			t.Errorf("history[%d]=%s want %s", i, up.History[i].Result, w)
		}
	}
	if up.History[3].Count != 300 || up.History[4].Count != 200 || up.History[0].Message == "" {
		t.Errorf("counts/message %+v", up.History)
	}
	if up.PrevCount != 200 || up.ActiveCount != 300 || up.PublicSuffixRejected != 1 {
		t.Errorf("prev %d active %d ps %d", up.PrevCount, up.ActiveCount, up.PublicSuffixRejected)
	}
}

func TestHistoryCapped(t *testing.T) {
	f := newFixture(t, 100)
	f.body.Store(list(200, "a"))
	for i := 0; i < 35; i++ {
		f.u.Run(context.Background(), false)
	}
	if n := len(f.u.State.Get().Update.History); n != 30 {
		t.Errorf("history len %d", n)
	}
}
