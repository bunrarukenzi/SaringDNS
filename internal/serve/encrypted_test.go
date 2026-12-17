package serve

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

func TestServeEncryptedSkipsBlockPageHTTPS(t *testing.T) {
	dir := t.TempDir()
	c := &config.Config{}
	c.ISP.Name = "Uji"
	c.Block.IPv4 = "192.0.2.1"
	c.Paths.DataDir = dir
	c.Paths.DnstapSocket = filepath.Join(dir, "tap.sock")
	c.Paths.UnboundLocalConf = filepath.Join(dir, "local.conf")
	c.Paths.DnsdistConf = filepath.Join(dir, "dnsdist.conf")
	c.Paths.UnboundConf = filepath.Join(dir, "unbound.conf")
	c.Dashboard.Listen = freePort(t)
	c.Dashboard.Allow = []string{"127.0.0.0/8"}
	c.BlockPage.ListenHTTP = freePort(t)
	c.BlockPage.ListenHTTPS = freePort(t)
	c.Encrypted.Hostname = "dns.example.id"
	c.Encrypted.ACMEDirectory = "http://" + freePort(t) + "/directory" // tertutup: penerbitan gagal cepat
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
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	up := false
	for i := 0; i < 100 && !up; i++ {
		time.Sleep(30 * time.Millisecond)
		r, err := hc.Get("http://" + cfg.BlockPage.ListenHTTP + "/.well-known/acme-challenge/x")
		up = err == nil && r.StatusCode == http.StatusNotFound
	}
	if !up {
		t.Fatal("port 80 server without acme challenge handler")
	}
	if r, err := hc.Get("http://" + cfg.BlockPage.ListenHTTP + "/"); err != nil || r.StatusCode != 200 {
		t.Errorf("block page behind acme handler: %v %v", r, err)
	}
	if conn, err := net.DialTimeout("tcp", cfg.BlockPage.ListenHTTPS, 300*time.Millisecond); err == nil {
		conn.Close()
		t.Error("block page HTTPS still listening; :443 belongs to DoH")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown hang")
	}
	if time.Since(start) > 5*time.Second {
		t.Error("slow shutdown")
	}
}

// restartFails menggagalkan "systemctl restart dnsdist" sebanyak n kali pertama.
type restartFails struct {
	n        int
	restarts int
}

func (r *restartFails) Run(_ context.Context, name string, a ...string) ([]byte, error) {
	if name == "systemctl" && len(a) == 2 && a[0] == "restart" && a[1] == "dnsdist" {
		r.restarts++
		if r.restarts <= r.n {
			return nil, errors.New("dnsdist gagal start")
		}
	}
	return nil, nil
}

func firstCertCfg(t *testing.T) string {
	dir := t.TempDir()
	c := &config.Config{}
	c.ISP.Name = "Uji"
	c.Block.IPv4 = "192.0.2.1"
	c.Paths.DataDir = dir
	c.Paths.DnsdistConf = filepath.Join(dir, "dnsdist.conf")
	c.Paths.UnboundConf = filepath.Join(dir, "unbound.conf")
	c.Paths.UnboundLocalConf = filepath.Join(dir, "local.conf")
	c.Encrypted.Hostname = "dns.example.id"
	cp := filepath.Join(dir, "saring.yaml")
	if err := c.Save(cp); err != nil {
		t.Fatal(err)
	}
	return cp
}

// dnsdist yang gagal start dengan listener DoH/DoT baru tidak boleh membuat
// DNS biasa mati: config dirender ulang tanpa TLS dan dnsdist distart lagi.
func TestFirstCertFallsBackWithoutTLS(t *testing.T) {
	cp := firstCertCfg(t)
	ex := &restartFails{n: 1}
	if err := installFirstCert(context.Background(), ex, cp, func(*config.Config) error { return nil }); err == nil {
		t.Error("want error reported")
	}
	if ex.restarts != 2 {
		t.Errorf("restarts %d, want 2 (fallback)", ex.restarts)
	}
}

func TestFirstCertRendersWithoutTLSOnFallback(t *testing.T) {
	cp := firstCertCfg(t)
	var rendered []bool
	ex := &restartFails{n: 1}
	installFirstCert(context.Background(), ex, cp, func(c *config.Config) error {
		rendered = append(rendered, c.Encrypted.On())
		return nil
	})
	if len(rendered) != 2 || !rendered[0] || rendered[1] {
		t.Errorf("render calls (encrypted on?) %v, want [true false]", rendered)
	}
}

func TestFirstCertOK(t *testing.T) {
	cp := firstCertCfg(t)
	ex := &restartFails{}
	if err := installFirstCert(context.Background(), ex, cp, func(*config.Config) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if ex.restarts != 1 {
		t.Errorf("restarts %d", ex.restarts)
	}
}
