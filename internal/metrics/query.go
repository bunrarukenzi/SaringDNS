package metrics

import (
	"math"
	"time"
)

// Series adalah data grafik untuk satu rentang. nil = tidak ada data.
type Series struct {
	Step          int                 `json:"step"`
	T             []int64             `json:"t"`
	QPS           []*float64          `json:"qps"`
	CachePct      []*float64          `json:"cache_pct"`
	LatAvg        []*float64          `json:"lat_avg_ms"`
	LatP95        []*float64          `json:"lat_p95_ms"`
	CPU           []*float64          `json:"cpu"`
	RAM           []*float64          `json:"ram"`
	BlockedTP     []*float64          `json:"blocked_tp"`
	BlockedCustom []*float64          `json:"blocked_custom"`
	DNSSECSecure  []*float64          `json:"dnssec_secure"`
	DNSSECBogus   []*float64          `json:"dnssec_bogus"`
	Trend         map[string]*float64 `json:"trend"`
}

// rangeSpec: jumlah titik, langkah (detik), sumber (ring 10 s atau menit), dan
// berapa menit per titik untuk ring menit.
func rangeSpec(r string) (n, step int, fromSec bool, perPoint int64, ok bool) {
	switch r {
	case "15m":
		return 90, 10, true, 0, true
	case "1h":
		return 360, 10, true, 0, true
	case "24h":
		return 1440, 60, false, 1, true
	case "7d":
		return 2016, 300, false, 5, true
	}
	return 0, 0, false, 0, false
}

// points mengembalikan waktu dan nilai (ok=false bila kosong) untuk rentang r.
func (s *Store) points(r string) ([]int64, []vals, []bool, int, error) {
	n, step, fromSec, per, ok := rangeSpec(r)
	if !ok {
		return nil, nil, nil, 0, errRange
	}
	now := s.now().Unix()
	ts := make([]int64, n)
	vs := make([]vals, n)
	have := make([]bool, n)
	if fromSec {
		end := now/secStep*secStep - secStep // slot terakhir yang lengkap
		for i := 0; i < n; i++ {
			t := end - int64(n-1-i)*secStep
			ts[i] = t
			vs[i], have[i] = s.secAt(t)
		}
		return ts, vs, have, step, nil
	}
	endM := now/60 - 1 // menit terakhir yang lengkap
	for i := 0; i < n; i++ {
		first := endM - int64(n-i)*per + 1
		ts[i] = first * 60
		var a acc
		any := false
		for m := first; m < first+per; m++ {
			if v, ok := s.minAt(m); ok {
				a.add(v)
				any = true
			}
		}
		if any {
			vs[i], have[i] = a.result(), true
		}
	}
	return ts, vs, have, step, nil
}

func ptr(v float64, ok bool) *float64 {
	if !ok || math.IsNaN(v) {
		return nil
	}
	return &v
}

// Series mengembalikan data grafik untuk "15m", "1h", "24h", atau "7d".
func (s *Store) Series(r string) (Series, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushStale()
	ts, vs, have, step, err := s.points(r)
	if err != nil {
		return Series{}, err
	}
	out := Series{Step: step, T: ts}
	cols := []*[]*float64{&out.QPS, &out.CachePct, &out.LatAvg, &out.LatP95, &out.CPU, &out.RAM, &out.BlockedTP, &out.BlockedCustom, &out.DNSSECSecure, &out.DNSSECBogus}
	for f, c := range cols {
		*c = make([]*float64, len(ts))
		for i := range ts {
			(*c)[i] = ptr(vs[i][f], have[i])
		}
	}
	out.Trend = s.trend(r)
	return out, nil
}

// window merangkum ring menit [end-len+1, end].
type window struct {
	qps, cache, lat float64
	blocked, total  float64
	ok              bool
}

func (s *Store) window(end, length int64) window {
	var a acc
	var w window
	for m := end - length + 1; m <= end; m++ {
		v, ok := s.minAt(m)
		if !ok {
			continue
		}
		a.add(v)
		if !math.IsNaN(v[fQPS]) {
			w.total += v[fQPS] * 60
			for _, f := range []int{fBlockTP, fBlockCus} {
				if !math.IsNaN(v[f]) {
					w.blocked += v[f]
				}
			}
		}
	}
	r := a.result()
	w.qps, w.cache, w.lat, w.ok = r[fQPS], r[fCache], r[fLatAvg], a.n[fQPS] > 0
	return w
}

// trend membandingkan rentang terpilih dengan rentang sebelumnya yang sama
// panjang: persen untuk qps dan latensi, selisih poin untuk persen.
func (s *Store) trend(r string) map[string]*float64 {
	out := map[string]*float64{"qps": nil, "cache_pct": nil, "blocked_pct": nil, "lat_avg_ms": nil}
	length := map[string]int64{"15m": 15, "1h": 60, "24h": 1440}[r]
	if length == 0 {
		return out
	}
	end := s.now().Unix()/60 - 1
	cur, prev := s.window(end, length), s.window(end-length, length)
	if !cur.ok || !prev.ok {
		return out
	}
	pct := func(a, b float64) *float64 {
		if b == 0 || math.IsNaN(a) || math.IsNaN(b) {
			return nil
		}
		v := (a - b) / b * 100
		return &v
	}
	diff := func(a, b float64) *float64 {
		if math.IsNaN(a) || math.IsNaN(b) {
			return nil
		}
		v := a - b
		return &v
	}
	out["qps"] = pct(cur.qps, prev.qps)
	out["lat_avg_ms"] = pct(cur.lat, prev.lat)
	out["cache_pct"] = diff(cur.cache, prev.cache)
	if cur.total > 0 && prev.total > 0 {
		out["blocked_pct"] = diff(cur.blocked/cur.total*100, prev.blocked/prev.total*100)
	}
	return out
}

// Bars membagi rentang r menjadi n kelompok dan menjumlahkan query diblokir.
func (s *Store) Bars(r string, n int) (t []int64, tp, custom []float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushStale()
	ts, vs, have, _, err := s.points(r)
	if err != nil || n <= 0 {
		return nil, nil, nil
	}
	t, tp, custom = make([]int64, n), make([]float64, n), make([]float64, n)
	for g := range t {
		t[g] = ts[g*len(ts)/n]
	}
	for i := range ts {
		if !have[i] {
			continue
		}
		g := i * n / len(ts)
		if x := vs[i][fBlockTP]; !math.IsNaN(x) {
			tp[g] += x
		}
		if x := vs[i][fBlockCus]; !math.IsNaN(x) {
			custom[g] += x
		}
	}
	return t, tp, custom
}

// Latest merangkum sampel 10 detik dalam rentang d terakhir (sampai sampel
// terbaru): rata-rata untuk laju/persen, jumlah untuk diblokir.
func (s *Store) Latest(d time.Duration) Point {
	s.mu.Lock()
	defer s.mu.Unlock()
	var a acc
	end := s.lastT / secStep * secStep
	for t := end; t > end-int64(d.Seconds()); t -= secStep {
		if v, ok := s.secAt(t); ok {
			a.add(v)
		}
	}
	r := a.result()
	fresh := s.now().Unix()-s.lastT <= 30 // sampel lebih tua dari ini bukan angka "sekarang"
	return Point{T: s.lastT, Valid: fresh && a.n[fQPS] > 0, QPS: r[fQPS], CachePct: r[fCache], LatAvgMs: r[fLatAvg], LatP95Ms: r[fLatP95],
		CPU: r[fCPU], RAM: r[fRAM], BlockedTP: r[fBlockTP], BlockedCustom: r[fBlockCus], Secure: r[fSecure], Bogus: r[fBogus]}
}
