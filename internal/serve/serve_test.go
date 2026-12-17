package serve

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/auth"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

type nopExec struct{}

func (nopExec) Run(context.Context, string, ...string) ([]byte, error) { return nil, nil }

func TestServeStartsAndStops(t *testing.T) {
	dir := t.TempDir()
	c := &config.Config{}
	c.ISP.Name = "Uji"
	c.Block.IPv4 = "192.0.2.1"
	c.Paths.DataDir = dir
	c.Paths.DnstapSocket = filepath.Join(dir, "tap.sock")
	c.Paths.UnboundLocalConf = filepath.Join(dir, "local.conf")
	c.Dashboard.Listen = freePort(t)
	c.Dashboard.Allow = []string{"127.0.0.0/8"}
	c.BlockPage.ListenHTTP = freePort(t)
	c.BlockPage.ListenHTTPS = freePort(t)
	cp := filepath.Join(dir, "saring.yaml")
	c.Save(cp)
	cfg, err := config.Load(cp)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, cp, Options{Exec: nopExec{}, NoScheduler: true, DnsdistAPIURL: "http://127.0.0.1:1"})
	}()
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var lastErr error
	ok := false
	for i := 0; i < 100 && !ok; i++ {
		time.Sleep(30 * time.Millisecond)
		r1, err1 := hc.Get("https://" + cfg.Dashboard.Listen + "/login")
		r2, err2 := hc.Get("http://" + cfg.BlockPage.ListenHTTP + "/")
		if err1 == nil && err2 == nil && r1.StatusCode == 200 && r2.StatusCode == 200 {
			ok = true
		} else {
			lastErr = fmt.Errorf("%v %v", err1, err2)
		}
	}
	if !ok {
		t.Fatalf("servers not up: %v", lastErr)
	}
	if r, err := hc.Get("https://" + cfg.Dashboard.Listen + "/api/metrics?range=1h"); err != nil || r.StatusCode != http.StatusUnauthorized {
		t.Errorf("anon /api/metrics: %v %v", r, err)
	}

	// Stream live yang terbuka tidak boleh menahan shutdown.
	st, _ := state.Open(filepath.Join(dir, "state.json"))
	h, _ := auth.HashPassword("password-admin-123")
	st.Mutate(func(s *state.State) { s.PasswordHash = h })
	lr, err := hc.PostForm("https://"+cfg.Dashboard.Listen+"/login", url.Values{"password": {"password-admin-123"}})
	if err != nil || lr.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %v %v", lr, err)
	}
	sc := &http.Client{Transport: hc.Transport}
	req, _ := http.NewRequest("GET", "https://"+cfg.Dashboard.Listen+"/api/stream", nil)
	req.AddCookie(lr.Cookies()[0])
	sr, err := sc.Do(req)
	if err != nil || sr.StatusCode != 200 {
		t.Fatalf("stream %v %v", sr, err)
	}
	defer sr.Body.Close()

	cancel()
	start := time.Now()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("Run did not stop")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("shutdown took %v with an open stream", d)
	}
	if _, err := os.Stat(filepath.Join(dir, "metrics.bin")); err != nil {
		t.Errorf("metrics.bin not saved on shutdown: %v", err)
	}
}

func TestNextDelay(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	iv := 6 * time.Hour
	if d := NextDelay(time.Time{}, now, iv, 0); d != time.Minute {
		t.Errorf("never: %v", d)
	}
	if d := NextDelay(now.Add(-7*time.Hour), now, iv, 0); d != time.Minute {
		t.Errorf("stale: %v", d)
	}
	if d := NextDelay(now.Add(-time.Hour), now, iv, 0); d != 5*time.Hour {
		t.Errorf("fresh: %v", d)
	}
	if d := NextDelay(now.Add(-time.Hour), now, iv, 1); d != 5*time.Hour+18*time.Minute {
		t.Errorf("jitter: %v", d)
	}
}

func TestScheduleDelay(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	iv := 6 * time.Hour
	ok := now.Add(-2 * time.Hour)
	// Gagal biasa: coba lagi 15 menit setelah percobaan, tanpa jitter besar.
	failed := state.UpdateStatus{LastSuccess: ok, LastAttempt: now.Add(-5 * time.Minute), LastError: "timeout"}
	if d := ScheduleDelay(failed, now, iv, 1); d != 10*time.Minute {
		t.Errorf("retry: %v", d)
	}
	// Daftar tertahan menunggu admin: jangan unduh ulang 235 MB tiap 15 menit.
	pending := failed
	pending.PendingCount, pending.LastError = 9000000, "turun drastis"
	if d := ScheduleDelay(pending, now, iv, 0); d != iv-5*time.Minute {
		t.Errorf("pending: %v", d)
	}
	// Sukses terakhir sudah basi: tetap tunggu interval penuh dari percobaan.
	pending.LastSuccess = now.Add(-30 * time.Hour)
	if d := ScheduleDelay(pending, now, iv, 0); d != iv-5*time.Minute {
		t.Errorf("pending stale: %v", d)
	}
	if d := ScheduleDelay(state.UpdateStatus{LastSuccess: ok}, now, iv, 0); d != 4*time.Hour {
		t.Errorf("normal: %v", d)
	}
}
