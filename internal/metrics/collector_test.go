package metrics

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/dnsdistapi"
	"github.com/bunrarukenzi/SaringDNS/internal/querylog"
)

type fakeDNS struct {
	s   dnsdistapi.Stats
	err error
}

func (f *fakeDNS) Stats(context.Context) (dnsdistapi.Stats, error) { return f.s, f.err }

func newCollector(t *testing.T) (*Collector, *fakeDNS, *time.Time) {
	t.Helper()
	proc := t.TempDir()
	os.WriteFile(filepath.Join(proc, "stat"), []byte("cpu  100 0 0 900 0 0 0 0\n"), 0o644)
	os.WriteFile(filepath.Join(proc, "meminfo"), []byte("MemTotal: 1000 kB\nMemAvailable: 600 kB\n"), 0o644)
	now := base
	dns := &fakeDNS{s: dnsdistapi.Stats{Queries: 1000, CacheHits: 500, CacheMisses: 500}}
	c := &Collector{Store: newStore(t, &now), DNS: dns, Log: querylog.New(10), SampleRate: 1, ProcRoot: proc, Now: func() time.Time { return now }}
	return c, dns, &now
}

func TestTickDeltas(t *testing.T) {
	c, dns, now := newCollector(t)
	if p := c.Tick(context.Background()); p.Valid {
		t.Error("first tick has no baseline, must be a gap")
	}
	*now = now.Add(10 * time.Second)
	dns.s = dnsdistapi.Stats{Queries: 1100, CacheHits: 560, CacheMisses: 540, LatencySumMs: 300, LatencyCount: 100,
		LatencyBuckets: [6]uint64{90, 8, 2, 0, 0, 0}}
	p := c.Tick(context.Background())
	if !p.Valid || p.QPS != 10 || p.CachePct != 60 || p.LatAvgMs != 3 || math.Abs(p.LatP95Ms-6.625) > 0.01 {
		t.Errorf("%+v", p)
	}
	if math.Abs(p.RAM-40) > 0.01 {
		t.Errorf("ram %v", p.RAM)
	}
}

func TestTickCounterResetIsGap(t *testing.T) {
	c, dns, now := newCollector(t)
	c.Tick(context.Background())
	*now = now.Add(10 * time.Second)
	dns.s = dnsdistapi.Stats{Queries: 5} // dnsdist restart
	p := c.Tick(context.Background())
	if p.Valid || !math.IsNaN(p.QPS) {
		t.Errorf("reset must be a gap: %+v", p)
	}
	*now = now.Add(10 * time.Second)
	dns.s = dnsdistapi.Stats{Queries: 105}
	if p := c.Tick(context.Background()); !p.Valid || p.QPS != 10 {
		t.Errorf("after reset: %+v", p)
	}
}

func TestTickDnsdistDown(t *testing.T) {
	c, dns, now := newCollector(t)
	c.Tick(context.Background())
	*now = now.Add(10 * time.Second)
	dns.err = errors.New("connection refused")
	p := c.Tick(context.Background())
	if p.Valid || !math.IsNaN(p.QPS) {
		t.Errorf("down must be a gap: %+v", p)
	}
}

func TestBlockedScaledBySampleRate(t *testing.T) {
	c, dns, now := newCollector(t)
	c.SampleRate = 10
	c.Tick(context.Background())
	for i := 0; i < 3; i++ {
		c.Log.Add(querylog.Entry{Name: "judi.example", List: "trustpositif"})
	}
	c.Log.Add(querylog.Entry{Name: "x.example", List: "custom"})
	*now = now.Add(10 * time.Second)
	dns.s.Queries += 100
	p := c.Tick(context.Background())
	if p.BlockedTP != 30 || p.BlockedCustom != 10 {
		t.Errorf("tp %v custom %v", p.BlockedTP, p.BlockedCustom)
	}
}

func TestLastReportsDnsdistState(t *testing.T) {
	c, dns, _ := newCollector(t)
	if _, err := c.Last(); err == nil {
		t.Error("before first tick: want error")
	}
	dns.s.BackendUp = true
	c.Tick(context.Background())
	if s, err := c.Last(); err != nil || !s.BackendUp {
		t.Errorf("%+v %v", s, err)
	}
	dns.err = errors.New("down")
	c.Tick(context.Background())
	if _, err := c.Last(); err == nil {
		t.Error("down: want error")
	}
}
