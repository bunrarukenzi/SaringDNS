// Package serve menjalankan daemon saring: dashboard, block page, dnstap,
// dan jadwal update.
package serve

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/acme"
	"github.com/bunrarukenzi/SaringDNS/internal/auth"
	"github.com/bunrarukenzi/SaringDNS/internal/blockpage"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/dnsdistapi"
	"github.com/bunrarukenzi/SaringDNS/internal/lists"
	"github.com/bunrarukenzi/SaringDNS/internal/localdns"
	"github.com/bunrarukenzi/SaringDNS/internal/metrics"
	"github.com/bunrarukenzi/SaringDNS/internal/querylog"
	"github.com/bunrarukenzi/SaringDNS/internal/render"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
	"github.com/bunrarukenzi/SaringDNS/internal/updater"
	"github.com/bunrarukenzi/SaringDNS/internal/web"
)

// Options memungkinkan test mengganti dependensi eksternal.
type Options struct {
	Exec          localdns.Runner // default localdns.ExecRunner
	NoScheduler   bool
	DnsdistAPIURL string // default http://127.0.0.1:8083
}

// Run berjalan sampai ctx selesai, lalu mematikan semua server dengan rapi.
func Run(ctx context.Context, cfg *config.Config, cfgPath string, opt Options) error {
	dir := cfg.Paths.DataDir
	if err := render.PrepareData(dir); err != nil {
		return err
	}
	if err := lists.Rebuild(dir); err != nil {
		return err
	}
	st, err := state.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		return err
	}
	if len(st.Get().SessionSecret) == 0 {
		sec := make([]byte, 32)
		_, _ = rand.Read(sec)
		if err := st.Mutate(func(s *state.State) { s.SessionSecret = sec }); err != nil {
			return err
		}
	}
	if st.Get().PasswordHash == "" {
		log.Print("PERINGATAN: password admin belum di-set; jalankan `saring reset-password`")
	}
	secrets, err := render.LoadSecrets(dir)
	if err != nil {
		return err
	}
	exec := opt.Exec
	if exec == nil {
		exec = localdns.ExecRunner{}
	}
	apiURL := opt.DnsdistAPIURL
	if apiURL == "" {
		apiURL = "http://127.0.0.1:8083"
	}
	cert, err := loadOrCreateCert(cfg)
	if err != nil {
		return err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}

	qlog := querylog.New(cfg.Log.RingSize)
	upd := &updater.Updater{Cfg: cfg, State: st}
	sess := &auth.Sessions{Hash: func() string { return st.Get().PasswordHash }, Secret: st.Get().SessionSecret}
	// Collector punya klien dnsdist sendiri: perhitungan QPS di klien bergantung
	// pada selang antar panggilan, jadi tidak dibagi dengan dashboard.
	mstore := metrics.NewStore(filepath.Join(dir, "metrics.bin"), nil)
	if err := mstore.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("metrics: %v; mulai dengan riwayat kosong", err)
	}
	coll := &metrics.Collector{Store: mstore, DNS: &dnsdistapi.Client{BaseURL: apiURL, APIKey: secrets.WebAPIKey}, Log: qlog, SampleRate: cfg.Log.SampleRate,
		Unbound: func(ctx context.Context) (metrics.UnboundStats, error) {
			out, err := exec.Run(ctx, "unbound-control", "stats_noreset")
			if err != nil {
				return metrics.UnboundStats{}, err
			}
			return metrics.ParseUnboundStats(out)
		}}
	// DNS terenkripsi: sertifikat untuk listener DoH/DoT dnsdist.
	challenges := &acme.Challenges{}
	var certStatus func() acme.Status
	var certMgr *acme.Manager
	if e := cfg.Encrypted; e.On() && e.Manual() {
		certStatus = func() acme.Status { return manualCertStatus(e) }
	} else if e.On() {
		adir := filepath.Join(dir, "acme")
		certMgr = &acme.Manager{
			Host: e.Hostname, Dir: adir, Group: "_dnsdist",
			Issuer: &acme.LE{Directory: e.ACMEDirectory, Email: e.ACMEEmail, AccountKey: filepath.Join(adir, "account.key"), Ch: challenges},
			OnNew: func(ctx context.Context, first bool) error {
				if !first {
					_, err := exec.Run(ctx, "dnsdist", "-c", "-C", cfg.Paths.DnsdistConf, "-e", "reloadAllCertificates()")
					return err
				}
				return installFirstCert(ctx, exec, cfgPath, render.WriteConfigs)
			},
		}
		certStatus = certMgr.Status
	}
	var nextUpdate atomic.Int64
	dash := web.NewDashboard(web.Deps{
		Cfg: cfg, CfgPath: cfgPath, State: st, Upd: upd, Log: qlog,
		Stats: &dnsdistapi.Client{BaseURL: apiURL, APIKey: secrets.WebAPIKey},
		Local: &localdns.Manager{DataDir: dir, ConfPath: cfg.Paths.UnboundLocalConf, DnsdistConf: cfg.Paths.DnsdistConf, Exec: exec},
		Exec:  exec, Sessions: sess, Render: render.WriteConfigs,
		Metrics:   mstore,
		Encrypted: certStatus,
		Health: func() web.Health {
			s, err := coll.Last()
			h := web.Health{Dnsdist: err == nil, Unbound: err == nil && s.BackendUp}
			h.DiskPct, _ = metrics.DiskPct(dir)
			return h
		},
		NextUpdate: func() time.Time {
			if n := nextUpdate.Load(); n > 0 {
				return time.Unix(n, 0)
			}
			return time.Time{}
		},
	})

	var wg sync.WaitGroup
	errc := make(chan error, 4)
	var servers []*http.Server
	start := func(addr string, h http.Handler, tlsOn, fatal bool) {
		srv := &http.Server{Addr: addr, Handler: h, BaseContext: func(net.Listener) context.Context { return ctx }, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second, ErrorLog: log.New(os.Stderr, "http "+addr+": ", 0)}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			if fatal {
				errc <- fmt.Errorf("listen %s: %w", addr, err)
			} else {
				log.Printf("lewati %s: %v", addr, err)
			}
			return
		}
		if tlsOn {
			srv.TLSConfig = tlsCfg
			ln = tls.NewListener(ln, tlsCfg)
		}
		servers = append(servers, srv)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	start(cfg.Dashboard.Listen, dash, true, true)
	var bp http.Handler
	if cfg.BlockPage.On() {
		bp = blockpage.NewBlockPage(cfg)
	}
	if bp != nil || cfg.Encrypted.On() {
		// Port 80 juga menjawab tantangan ACME HTTP-01.
		start(cfg.BlockPage.ListenHTTP, challenges.Wrap(bp), false, true)
	}
	if bp != nil && !cfg.Encrypted.On() {
		start(cfg.BlockPage.ListenHTTPS, bp, true, false)
	} else if bp != nil {
		log.Printf("halaman blokir HTTPS dimatikan: %s dipakai DoH", cfg.Encrypted.DoHListen)
	}
	if certMgr != nil {
		wg.Add(1)
		go func() { defer wg.Done(); certMgr.Run(ctx) }()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := os.MkdirAll(filepath.Dir(cfg.Paths.DnstapSocket), 0o755); err != nil {
			log.Printf("dnstap: %v", err)
			return
		}
		if err := querylog.Listen(ctx, cfg.Paths.DnstapSocket, qlog); err != nil {
			log.Printf("dnstap: %v", err)
		}
	}()
	wg.Add(1)
	go func() { defer wg.Done(); coll.Run(ctx) }()
	if !opt.NoScheduler {
		wg.Add(1)
		go func() {
			defer wg.Done()
			schedule(ctx, upd, st, cfg.Update.Interval, time.Now, func(t time.Time) { nextUpdate.Store(t.Unix()) })
		}()
	}
	log.Printf("saring jalan: dashboard https://%s, block page %s", cfg.Dashboard.Listen, cfg.BlockPage.ListenHTTP)

	select {
	case <-ctx.Done():
		err = nil
	case err = <-errc:
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shut)
	}
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-shut.Done():
	}
	return nil
}

// NextDelay menentukan kapan update berikutnya: 1 menit bila daftar basi
// (atau belum pernah), selain itu sisa interval ±5% jitter.
func NextDelay(lastSuccess, now time.Time, interval time.Duration, jitter float64) time.Duration {
	if lastSuccess.IsZero() || now.Sub(lastSuccess) >= interval {
		return time.Minute
	}
	d := interval - now.Sub(lastSuccess)
	d += time.Duration(float64(interval) * 0.05 * jitter) // jitter dalam [-1, 1]
	if d < time.Minute {
		d = time.Minute
	}
	return d
}

// ScheduleDelay menentukan jeda sampai update terjadwal berikutnya.
// Gagal biasa dicoba lagi 15 menit setelah percobaan terakhir. Daftar yang
// tertahan menunggu persetujuan admin (PendingCount > 0) tidak memicu retry
// cepat: mengunduh ulang 235 MB tiap 15 menit hanya membuang bandwidth dan RAM.
func ScheduleDelay(up state.UpdateStatus, now time.Time, interval time.Duration, jitter float64) time.Duration {
	if up.LastError != "" && up.PendingCount == 0 && up.LastAttempt.After(up.LastSuccess) {
		d := 15*time.Minute - now.Sub(up.LastAttempt)
		if d < time.Minute {
			d = time.Minute
		}
		return d
	}
	last := up.LastSuccess
	if up.PendingCount > 0 && up.LastAttempt.After(last) {
		last = up.LastAttempt
	}
	return NextDelay(last, now, interval, jitter)
}

// schedule menjalankan update terjadwal; onNext menerima waktu update berikutnya.
func schedule(ctx context.Context, u *updater.Updater, st *state.Store, interval time.Duration, now func() time.Time, onNext func(time.Time)) {
	for {
		d := ScheduleDelay(st.Get().Update, now(), interval, mrand.Float64()*2-1)
		onNext(now().Add(d))
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
		if r, err := u.Run(ctx, false); err != nil {
			log.Printf("update terjadwal: %v", err)
		} else if !r.NotModified {
			log.Printf("update terjadwal: aktif %d domain", r.Count)
		}
	}
}

func loadOrCreateCert(cfg *config.Config) (tls.Certificate, error) {
	if cfg.Dashboard.CertFile != "" {
		return tls.LoadX509KeyPair(cfg.Dashboard.CertFile, cfg.Dashboard.KeyFile)
	}
	dir := filepath.Join(cfg.Paths.DataDir, "tls")
	cp, kp := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if c, err := tls.LoadX509KeyPair(cp, kp); err == nil {
		return c, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "saring " + host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{host, "localhost"},
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				tpl.IPAddresses = append(tpl.IPAddresses, ipn.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(cp, kp)
}

// manualCertStatus membaca masa berlaku sertifikat yang diberikan admin.
func manualCertStatus(e config.Encrypted) acme.Status {
	st := acme.Status{Host: e.Hostname}
	pair, err := tls.LoadX509KeyPair(e.CertFile, e.KeyFile)
	if err == nil {
		var c *x509.Certificate
		if c, err = x509.ParseCertificate(pair.Certificate[0]); err == nil {
			st.NotAfter = c.NotAfter
		}
	}
	if err != nil {
		st.LastError = err.Error()
	}
	return st
}

// installFirstCert memasang sertifikat pertama: listener DoH/DoT baru ada
// setelah config dirender ulang (dari file terbaru) dan dnsdist direstart.
// Bila dnsdist gagal start (port 443/853 dipakai, sertifikat tak termuat),
// config dirender ulang tanpa TLS dan dnsdist distart lagi agar DNS :53 tetap
// jalan; galatnya dikembalikan supaya tampil di dashboard dan dicoba lagi.
func installFirstCert(ctx context.Context, exec localdns.Runner, cfgPath string, write func(*config.Config) error) error {
	fresh, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if err := write(fresh); err != nil {
		return err
	}
	_, err = exec.Run(ctx, "systemctl", "restart", "dnsdist")
	if err == nil {
		return nil
	}
	plain := *fresh
	plain.Encrypted = config.Encrypted{}
	if werr := write(&plain); werr != nil {
		return fmt.Errorf("dnsdist gagal start dengan DoH/DoT (%v); render tanpa TLS: %w", err, werr)
	}
	if _, rerr := exec.Run(ctx, "systemctl", "restart", "dnsdist"); rerr != nil {
		return fmt.Errorf("dnsdist gagal start dengan DoH/DoT (%v) dan tanpa TLS: %w", err, rerr)
	}
	return fmt.Errorf("dnsdist gagal start dengan DoH/DoT, kembali tanpa TLS: %w", err)
}
