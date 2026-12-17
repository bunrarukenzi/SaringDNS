package metrics

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var base = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T, now *time.Time) *Store {
	t.Helper()
	return NewStore(filepath.Join(t.TempDir(), "metrics.bin"), func() time.Time { return *now })
}

func pt(at time.Time, qps, tp float64) Point {
	return Point{T: at.Unix(), Valid: true, QPS: qps, CachePct: 50, LatAvgMs: 2, LatP95Ms: qps / 10, CPU: 10, RAM: 40, BlockedTP: tp}
}

func TestP95Interpolation(t *testing.T) {
	if got := P95([6]uint64{90, 8, 2, 0, 0, 0}); math.Abs(got-6.625) > 0.01 {
		t.Errorf("p95 %v", got)
	}
	if got := P95([6]uint64{}); !math.IsNaN(got) {
		t.Errorf("empty p95 %v", got)
	}
	if got := P95([6]uint64{1, 0, 0, 0, 0, 99}); got != 1000 {
		t.Errorf("slow p95 %v", got)
	}
}

func TestMinuteAggregation(t *testing.T) {
	now := base.Add(2 * time.Minute)
	s := newStore(t, &now)
	for i := 0; i < 6; i++ {
		s.Add(pt(base.Add(time.Duration(i*10)*time.Second), float64(10*(i+1)), float64(i+1)))
	}
	s.Add(pt(base.Add(time.Minute), 1, 0)) // menit berikutnya memicu agregasi
	sr, err := s.Series("24h")
	if err != nil {
		t.Fatal(err)
	}
	i := len(sr.T) - 2 // menit 'base' (menit terakhir yang lengkap adalah base+1m)
	if sr.T[i] != base.Unix() {
		t.Fatalf("t[%d]=%d want %d", i, sr.T[i], base.Unix())
	}
	if *sr.BlockedTP[i] != 21 || *sr.QPS[i] != 35 || *sr.LatP95[i] != 6 {
		t.Errorf("tp=%v qps=%v p95=%v", *sr.BlockedTP[i], *sr.QPS[i], *sr.LatP95[i])
	}
}

func TestGapFilledWithNull(t *testing.T) {
	now := base.Add(7 * time.Minute)
	s := newStore(t, &now)
	s.Add(pt(base, 10, 1))
	s.Add(pt(base.Add(5*time.Minute), 10, 1))
	s.Add(pt(base.Add(6*time.Minute), 10, 1))
	sr, _ := s.Series("24h")
	n := len(sr.T)
	// urutan akhir: base(0) .. base+6m ; base+6m adalah menit terakhir lengkap
	for k, want := range []bool{true, false, false, false, false, true} {
		idx := n - 7 + k
		if (sr.QPS[idx] != nil) != want {
			t.Errorf("minute %d present=%v want %v", k, sr.QPS[idx] != nil, want)
		}
	}
}

func TestClockJumpBackward(t *testing.T) {
	now := base.Add(3 * time.Minute)
	s := newStore(t, &now)
	s.Add(pt(base.Add(time.Minute), 10, 1))
	s.Add(pt(base.Add(-time.Hour), 999, 999))
	s.Add(pt(base.Add(2*time.Minute), 10, 1))
	sr, _ := s.Series("24h")
	for _, v := range sr.QPS {
		if v != nil && *v == 999 {
			t.Fatal("backward sample stored")
		}
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	now := base.Add(3 * time.Minute)
	s := newStore(t, &now)
	s.Add(pt(base, 42, 7))
	s.Add(pt(base.Add(time.Minute), 1, 0))
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore(s.path, func() time.Time { return now })
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	sr, _ := s2.Series("24h")
	found := false
	for i, ts := range sr.T {
		if ts == base.Unix() && sr.QPS[i] != nil && *sr.QPS[i] == 42 && *sr.BlockedTP[i] == 7 {
			found = true
		}
	}
	if !found {
		t.Error("minute not restored")
	}
}

func TestLoadCorruptStartsEmpty(t *testing.T) {
	now := base
	for name, data := range map[string][]byte{
		"truncated": []byte("SRMT\x01\x00"),
		"magic":     []byte(strings.Repeat("x", 500)),
		"empty":     {},
	} {
		s := newStore(t, &now)
		os.WriteFile(s.path, data, 0o644)
		if err := s.Load(); err == nil {
			t.Errorf("%s: Load accepted corrupt file", name)
		}
		s.Add(pt(base, 1, 0)) // tetap bisa dipakai
	}
	// versi lain
	s := newStore(t, &now)
	s.Add(pt(base, 1, 0))
	s.Save()
	b, _ := os.ReadFile(s.path)
	b[4] = 9
	os.WriteFile(s.path, b, 0o644)
	if err := newStoreAt(s.path, now).Load(); err == nil {
		t.Error("other version accepted")
	}
}

func newStoreAt(path string, now time.Time) *Store {
	return NewStore(path, func() time.Time { return now })
}

func TestSeriesRanges(t *testing.T) {
	now := base
	s := newStore(t, &now)
	for _, c := range []struct {
		r          string
		n, step    int
		trendIsNil bool
	}{{"15m", 90, 10, false}, {"1h", 360, 10, false}, {"24h", 1440, 60, false}, {"7d", 2016, 300, true}} {
		sr, err := s.Series(c.r)
		if err != nil {
			t.Fatal(err)
		}
		if len(sr.T) != c.n || len(sr.QPS) != c.n || sr.Step != c.step {
			t.Errorf("%s: len %d step %d", c.r, len(sr.T), sr.Step)
		}
		if c.trendIsNil && sr.Trend["qps"] != nil {
			t.Errorf("%s: trend should be nil", c.r)
		}
	}
	if _, err := s.Series("2y"); err == nil {
		t.Error("bad range accepted")
	}
}

func TestTrendQPS(t *testing.T) {
	now := base.Add(2*time.Hour + 30*time.Second)
	s := newStore(t, &now)
	for m := 0; m < 120; m++ {
		q := 10.0
		if m >= 60 {
			q = 20
		}
		s.Add(pt(base.Add(time.Duration(m)*time.Minute), q, 0))
	}
	s.Add(pt(base.Add(120*time.Minute), 20, 0))
	sr, _ := s.Series("1h")
	if sr.Trend["qps"] == nil || math.Abs(*sr.Trend["qps"]-100) > 0.01 {
		t.Errorf("trend %v", sr.Trend["qps"])
	}
}

func TestBars24(t *testing.T) {
	now := base.Add(time.Hour)
	s := newStore(t, &now)
	total := 0.0
	for i := 0; i < 360; i++ {
		s.Add(pt(base.Add(time.Duration(i*10)*time.Second), 10, 2))
		total += 2
	}
	ts, tp, custom := s.Bars("1h", 24)
	if len(ts) != 24 || len(tp) != 24 || len(custom) != 24 {
		t.Fatalf("lens %d %d %d", len(ts), len(tp), len(custom))
	}
	sum := 0.0
	for _, v := range tp {
		sum += v
	}
	if sum != total {
		t.Errorf("bar sum %v want %v", sum, total)
	}
}

func TestLatest(t *testing.T) {
	now := base.Add(5 * time.Minute)
	s := newStore(t, &now)
	for i := 0; i < 30; i++ {
		s.Add(pt(base.Add(time.Duration(i*10)*time.Second), float64(i), 1))
	}
	p := s.Latest(time.Minute) // 6 sampel terakhir: 24..29
	if p.QPS != 26.5 || p.BlockedTP != 6 {
		t.Errorf("latest %+v", p)
	}
}

func TestLatestEmptyStore(t *testing.T) {
	now := base
	if p := newStore(t, &now).Latest(time.Minute); p.Valid {
		t.Errorf("empty store valid: %+v", p)
	}
}

func TestFutureStampedFileDoesNotFreezeRecording(t *testing.T) {
	future := base.Add(48 * time.Hour)
	s := newStoreAt(filepath.Join(t.TempDir(), "metrics.bin"), future)
	s.Add(pt(future, 99, 0))
	s.Add(pt(future.Add(time.Minute), 99, 0))
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	now := base // jam dikoreksi mundur 2 hari
	s2 := NewStore(s.path, func() time.Time { return now })
	s2.Load()
	s2.Add(pt(now, 7, 0))
	if p := s2.Latest(time.Minute); !p.Valid || p.QPS != 7 {
		t.Errorf("sample at corrected time dropped: %+v", p)
	}
}

func TestBackwardClockJumpResets(t *testing.T) {
	now := base.Add(time.Hour)
	s := newStore(t, &now)
	s.Add(pt(base.Add(time.Hour), 99, 0))
	now = base
	s.Add(pt(base, 7, 0))
	if p := s.Latest(time.Minute); !p.Valid || p.QPS != 7 {
		t.Errorf("after backward jump: %+v", p)
	}
}

func TestLatestStaleIsInvalid(t *testing.T) {
	now := base
	s := newStore(t, &now)
	s.Add(pt(base, 7, 0))
	now = base.Add(5 * time.Minute)
	if p := s.Latest(time.Minute); p.Valid {
		t.Errorf("5 min old sample reported live: %+v", p)
	}
}
