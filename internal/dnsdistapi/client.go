// Package dnsdistapi membaca statistik dari webserver lokal dnsdist.
package dnsdistapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type Stats struct {
	QPS         float64
	Queries     uint64
	CacheHits   uint64
	CacheMisses uint64
	Uptime      uint64
	BackendUp   bool
	// Latensi dnsdist (semua protokol UDP).
	LatencyAvgUs   float64   // latency-avg1000, rata-rata bergerak (µs)
	LatencySumMs   uint64    // latency-sum (ms), kumulatif
	LatencyCount   uint64    // latency-count, kumulatif
	LatencyBuckets [6]uint64 // latency0-1, 1-10, 10-50, 50-100, 100-1000, latency-slow (kumulatif)
}

type Client struct {
	BaseURL string // http://127.0.0.1:8083
	APIKey  string
	HTTP    *http.Client

	mu       sync.Mutex
	prevQ    uint64
	prevTime time.Time
}

func (c *Client) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", c.APIKey)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("dnsdist API %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// Stats mengambil statistik; QPS dihitung dari selisih dengan panggilan sebelumnya.
func (c *Client) Stats(ctx context.Context) (Stats, error) {
	var raw map[string]any
	if err := c.get(ctx, "/jsonstat?command=stats", &raw); err != nil {
		return Stats{}, err
	}
	num := func(k string) uint64 {
		if f, ok := raw[k].(float64); ok && f > 0 {
			return uint64(f)
		}
		return 0
	}
	s := Stats{Queries: num("queries"), CacheHits: num("cache-hits"), CacheMisses: num("cache-misses"), Uptime: num("uptime"),
		LatencySumMs: num("latency-sum"), LatencyCount: num("latency-count")}
	if f, ok := raw["latency-avg1000"].(float64); ok {
		s.LatencyAvgUs = f
	}
	for i, k := range []string{"latency0-1", "latency1-10", "latency10-50", "latency50-100", "latency100-1000", "latency-slow"} {
		s.LatencyBuckets[i] = num(k)
	}
	var srv struct {
		Servers []struct {
			State string `json:"state"`
		} `json:"servers"`
	}
	if err := c.get(ctx, "/api/v1/servers/localhost", &srv); err == nil {
		for _, b := range srv.Servers {
			if b.State == "up" {
				s.BackendUp = true
			}
		}
	}
	now := time.Now()
	c.mu.Lock()
	if !c.prevTime.IsZero() && s.Queries >= c.prevQ {
		if dt := now.Sub(c.prevTime).Seconds(); dt > 0 {
			s.QPS = float64(s.Queries-c.prevQ) / dt
		}
	}
	c.prevQ, c.prevTime = s.Queries, now
	c.mu.Unlock()
	return s, nil
}
