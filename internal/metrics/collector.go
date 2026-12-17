package metrics

import (
	"context"
	"errors"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/dnsdistapi"
	"github.com/bunrarukenzi/SaringDNS/internal/querylog"
)

// Source memberi statistik dnsdist (dipenuhi *dnsdistapi.Client).
type Source interface {
	Stats(ctx context.Context) (dnsdistapi.Stats, error)
}

// Collector mengambil sampel tiap 10 detik.
type Collector struct {
	Store      *Store
	DNS        Source
	Log        *querylog.Log
	SampleRate int    // log.sample_rate; hitungan diblokir dikali ini
	ProcRoot   string // default /proc
	Now        func() time.Time
	// Unbound membaca penghitung DNSSEC unbound; nil = field DNSSEC NaN.
	Unbound func(ctx context.Context) (UnboundStats, error)

	prev      dnsdistapi.Stats
	prevT     time.Time
	prevOK    bool
	prevBlk   map[string]int64
	prevIdle  uint64
	prevTotal uint64
	prevUB    UnboundStats
	prevUBOK  bool

	mu      sync.Mutex
	sampled bool
	last    dnsdistapi.Stats
	lastErr error
}

var errNoSample = errors.New("belum ada sampel")

// Last mengembalikan statistik dnsdist dari Tick terakhir.
func (c *Collector) Last() (dnsdistapi.Stats, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.sampled {
		return dnsdistapi.Stats{}, errNoSample
	}
	return c.last, c.lastErr
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Collector) proc(name string) string {
	root := c.ProcRoot
	if root == "" {
		root = "/proc"
	}
	return filepath.Join(root, name)
}

func sub(a, b uint64) (float64, bool) {
	if a < b {
		return 0, false
	}
	return float64(a - b), true
}

// Tick mengambil satu sampel, memasukkannya ke Store, dan mengembalikannya.
func (c *Collector) Tick(ctx context.Context) Point {
	now := c.now()
	nan := math.NaN()
	p := Point{T: now.Unix(), QPS: nan, CachePct: nan, LatAvgMs: nan, LatP95Ms: nan, CPU: nan, RAM: nan, BlockedTP: nan, BlockedCustom: nan, Secure: nan, Bogus: nan}

	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	st, err := c.DNS.Stats(tctx)
	cancel()
	if err == nil && c.prevOK {
		dt := now.Sub(c.prevT).Seconds()
		dq, okQ := sub(st.Queries, c.prev.Queries)
		dh, okH := sub(st.CacheHits, c.prev.CacheHits)
		dm, okM := sub(st.CacheMisses, c.prev.CacheMisses)
		if okQ && okH && okM && dt > 0 {
			p.Valid = true
			p.QPS = dq / dt
			if dh+dm > 0 {
				p.CachePct = dh / (dh + dm) * 100
			}
			ds, okS := sub(st.LatencySumMs, c.prev.LatencySumMs)
			dc, okC := sub(st.LatencyCount, c.prev.LatencyCount)
			if okS && okC && dc > 0 {
				p.LatAvgMs = ds / dc
			}
			var db [6]uint64
			okB := true
			for i := range db {
				if st.LatencyBuckets[i] < c.prev.LatencyBuckets[i] {
					okB = false
				}
				db[i] = st.LatencyBuckets[i] - c.prev.LatencyBuckets[i]
			}
			if okB {
				p.LatP95Ms = P95(db)
			}
		}
	}
	c.prev, c.prevT, c.prevOK = st, now, err == nil
	c.mu.Lock()
	c.sampled, c.last, c.lastErr = true, st, err
	c.mu.Unlock()

	if c.Log != nil {
		blk := c.Log.Totals().Blocked
		if c.prevBlk != nil {
			rate := float64(max(c.SampleRate, 1))
			p.BlockedTP = float64(blk["trustpositif"]-c.prevBlk["trustpositif"]) * rate
			p.BlockedCustom = float64(blk["custom"]-c.prevBlk["custom"]) * rate
		}
		c.prevBlk = blk
	}

	if c.Unbound != nil {
		uctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		us, err := c.Unbound(uctx)
		cancel()
		if err == nil && c.prevUBOK && us.Secure >= c.prevUB.Secure && us.Bogus >= c.prevUB.Bogus {
			p.Secure, p.Bogus = float64(us.Secure-c.prevUB.Secure), float64(us.Bogus-c.prevUB.Bogus)
		}
		c.prevUB, c.prevUBOK = us, err == nil
	}

	if f, err := os.Open(c.proc("stat")); err == nil {
		idle, total, err := ReadCPU(f)
		f.Close()
		if err == nil {
			if c.prevTotal > 0 && total > c.prevTotal && idle >= c.prevIdle {
				p.CPU = (1 - float64(idle-c.prevIdle)/float64(total-c.prevTotal)) * 100
			}
			c.prevIdle, c.prevTotal = idle, total
		}
	}
	if f, err := os.Open(c.proc("meminfo")); err == nil {
		if v, err := ReadMemPct(f); err == nil {
			p.RAM = v
		}
		f.Close()
	}
	c.Store.Add(p)
	return p
}

// Run mengambil sampel tiap 10 detik dan menyimpan riwayat tiap menit dan
// saat ctx selesai.
func (c *Collector) Run(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			if err := c.Store.Save(); err != nil {
				log.Printf("metrics: simpan: %v", err)
			}
			return
		case <-tick.C:
			c.Tick(ctx)
			if n++; n%6 == 0 {
				if err := c.Store.Save(); err != nil {
					log.Printf("metrics: simpan: %v", err)
				}
			}
		}
	}
}

// UnboundStats: penghitung kumulatif jawaban DNSSEC dari unbound.
type UnboundStats struct{ Secure, Bogus uint64 }

// ParseUnboundStats membaca keluaran `unbound-control stats_noreset`.
func ParseUnboundStats(out []byte) (UnboundStats, error) {
	var s UnboundStats
	var have int
	for _, l := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "num.answer.secure":
			s.Secure, have = n, have|1
		case "num.answer.bogus":
			s.Bogus, have = n, have|2
		}
	}
	if have != 3 {
		return s, errors.New("num.answer.secure/bogus tidak ada (extended-statistics mati?)")
	}
	return s, nil
}
