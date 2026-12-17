package web

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/metrics"
	"github.com/bunrarukenzi/SaringDNS/internal/querylog"
)

const (
	maxStreams         = 10 // koneksi SSE bersamaan
	streamPerSecond    = 20 // event query per detik per koneksi
	summaryEvery       = 5 * time.Second
	streamWriteTimeout = 10 * time.Second
)

// Health adalah kondisi layanan untuk kartu kesehatan di sidebar.
type Health struct {
	Dnsdist bool    `json:"dnsdist"`
	Unbound bool    `json:"unbound"`
	DiskPct float64 `json:"disk_pct"`
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

type metricsJSON struct {
	metrics.Series
	Bars struct {
		T      []int64   `json:"t"`
		TP     []float64 `json:"tp"`
		Custom []float64 `json:"custom"`
	} `json:"bars"`
}

func (s *server) apiMetrics(w http.ResponseWriter, r *http.Request) {
	if s.Metrics == nil {
		http.Error(w, "metrik tidak aktif", http.StatusServiceUnavailable)
		return
	}
	rng := r.URL.Query().Get("range")
	if rng == "" {
		rng = "1h"
	}
	bars := 24
	if b := r.URL.Query().Get("bars"); b != "" {
		n, err := strconv.Atoi(b)
		if err != nil || n < 1 || n > 200 {
			http.Error(w, "bars harus 1–200", http.StatusBadRequest)
			return
		}
		bars = n
	}
	sr, err := s.Metrics.Series(rng)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out := metricsJSON{Series: sr}
	out.Bars.T, out.Bars.TP, out.Bars.Custom = s.Metrics.Bars(rng, bars)
	writeJSON(w, out)
}

type tpJSON struct {
	Active      int    `json:"active"`
	Prev        int    `json:"prev"`
	LastSuccess *int64 `json:"last_success"`
	NextUpdate  *int64 `json:"next_update"`
	Pending     int    `json:"pending"`
	PSRejected  int    `json:"ps_rejected"`
}

type countJSON struct {
	Key string `json:"key"`
	N   int64  `json:"n"`
}

type summaryJSON struct {
	QPS        *float64    `json:"qps"`
	BlockedPct *float64    `json:"blocked_pct"`
	CachePct   *float64    `json:"cache_pct"`
	LatMs      *float64    `json:"lat_ms"`
	Health     Health      `json:"health"`
	TP         tpJSON      `json:"tp"`
	TopBlocked []countJSON `json:"top_blocked"`
	TopClients []countJSON `json:"top_clients"`
	Since      int64       `json:"since"`
	DNSSEC     dnssecJSON  `json:"dnssec"`
}

type dnssecJSON struct {
	Enabled bool `json:"enabled"`
}

func num(v float64) *float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	return &v
}

func unix(t time.Time) *int64 {
	if t.IsZero() {
		return nil
	}
	u := t.Unix()
	return &u
}

func counts(c []querylog.Count) []countJSON {
	out := make([]countJSON, len(c))
	for i, x := range c {
		out[i] = countJSON{x.Key, x.N}
	}
	return out
}

// summary: kartu KPI = rata-rata 60 detik terakhir.
func (s *server) summary() summaryJSON {
	out := summaryJSON{Since: s.started.Unix(), DNSSEC: dnssecJSON{Enabled: s.Cfg.DNSSEC.On()}}
	if s.Metrics != nil {
		p := s.Metrics.Latest(time.Minute)
		if p.Valid {
			out.QPS, out.CachePct, out.LatMs = num(p.QPS), num(p.CachePct), num(p.LatAvgMs)
			blocked := 0.0
			for _, b := range []float64{p.BlockedTP, p.BlockedCustom} {
				if !math.IsNaN(b) {
					blocked += b
				}
			}
			if p.QPS > 0 {
				out.BlockedPct = num(math.Min(100, blocked/(p.QPS*60)*100))
			}
		}
	}
	if s.Health != nil {
		out.Health = s.Health()
	}
	u := s.State.Get().Update
	out.TP = tpJSON{Active: u.ActiveCount, Prev: u.PrevCount, LastSuccess: unix(u.LastSuccess), Pending: u.PendingCount, PSRejected: u.PublicSuffixRejected}
	if s.NextUpdate != nil {
		out.TP.NextUpdate = unix(s.NextUpdate())
	}
	out.TopBlocked = counts(s.Log.TopBlocked(10))
	out.TopClients = counts(s.Log.TopClients(10))
	return out
}

func (s *server) apiSummary(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.summary()) }

type queryJSON struct {
	T      int64  `json:"t"`
	Client string `json:"client"`
	Name   string `json:"name"`
	QType  string `json:"qtype"`
	RCode  string `json:"rcode"`
	List   string `json:"list"`
}

// apiStream mengirim Server-Sent Events: "query" (entri baru yang cocok
// filter, maks streamPerSecond/detik) dan "summary" (tiap summaryEvery).
// Stream berakhir saat sesi tidak lagi berlaku.
func (s *server) apiStream(w http.ResponseWriter, r *http.Request) {
	select {
	case s.streams <- struct{}{}:
		defer func() { <-s.streams }()
	default:
		http.Error(w, "terlalu banyak koneksi live", http.StatusServiceUnavailable)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{}) // stream panjang; ReadTimeout server tidak berlaku
	q := r.URL.Query()
	f := querylog.Filter{Only: q.Get("only"), Client: q.Get("client"), Q: q.Get("q")}
	ch, stop := s.Log.Subscribe(f, 64)
	defer stop()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	send := func(event string, v any) bool {
		b, _ := json.Marshal(v)
		// Batas per tulis: klien yang berhenti membaca dilepas, slot kembali.
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("summary", s.summary()) {
		return
	}
	tick := time.NewTicker(summaryEvery)
	defer tick.Stop()
	window, sent := time.Now(), 0
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			if !s.Sessions.Valid(r) {
				return
			}
			if !send("summary", s.summary()) {
				return
			}
		case e := <-ch:
			if now := time.Now(); now.Sub(window) >= time.Second {
				window, sent = now, 0
			}
			if sent >= streamPerSecond {
				continue
			}
			sent++
			if !send("query", queryJSON{T: e.Time.Unix(), Client: e.Client.String(), Name: e.Name, QType: e.QType, RCode: e.RCode, List: e.List}) {
				return
			}
		}
	}
}
