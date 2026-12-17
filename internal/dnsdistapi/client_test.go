package dnsdistapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestStats(t *testing.T) {
	var q atomic.Int64
	q.Store(1000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/jsonstat":
			w.Write([]byte(`{"queries":` + itoa(q.Load()) + `,"cache-hits":600,"cache-misses":400,"uptime":3600}`))
		case "/api/v1/servers/localhost":
			w.Write([]byte(`{"servers":[{"state":"up"}]}`))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, APIKey: "k"}
	s, err := c.Stats(context.Background())
	if err != nil || s.Queries != 1000 || s.CacheHits != 600 || !s.BackendUp || s.QPS != 0 {
		t.Fatalf("%+v %v", s, err)
	}
	c.prevTime = time.Now().Add(-2 * time.Second)
	q.Store(1200)
	s, _ = c.Stats(context.Background())
	if s.QPS < 90 || s.QPS > 110 {
		t.Errorf("qps %v", s.QPS)
	}
	bad := &Client{BaseURL: srv.URL, APIKey: "x"}
	if _, err := bad.Stats(context.Background()); err == nil {
		t.Error("want auth error")
	}
}

func itoa(n int64) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestStatsLatency(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jsonstat" {
			w.Write([]byte(`{"queries":10,"latency-avg1000":2500.5,"latency-sum":420,"latency-count":120,
"latency0-1":90,"latency1-10":8,"latency10-50":2,"latency50-100":1,"latency100-1000":3,"latency-slow":4}`))
			return
		}
		w.Write([]byte(`{"servers":[]}`))
	}))
	defer srv.Close()
	s, err := (&Client{BaseURL: srv.URL}).Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.LatencyAvgUs != 2500.5 || s.LatencySumMs != 420 || s.LatencyCount != 120 {
		t.Errorf("avg/sum/count %+v", s)
	}
	if s.LatencyBuckets != [6]uint64{90, 8, 2, 1, 3, 4} {
		t.Errorf("buckets %v", s.LatencyBuckets)
	}
}
