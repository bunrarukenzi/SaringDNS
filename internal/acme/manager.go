package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
)

const (
	renewBefore = 30 * 24 * time.Hour
	checkEvery  = 12 * time.Hour
	retryMin    = 5 * time.Minute
)

// Status adalah keadaan sertifikat untuk dashboard.
type Status struct {
	Host      string
	NotAfter  time.Time // nol = belum ada sertifikat
	LastTry   time.Time
	LastError string
}

// defaultIssueTimeout membatasi satu penerbitan: koneksi macet ke CA tidak
// boleh menahan pembaruan selamanya.
const defaultIssueTimeout = 5 * time.Minute

// Manager menjaga sertifikat Host di Dir/cert.pem dan Dir/key.pem: meminta
// yang baru bila belum ada, untuk host lain, atau sisa masa berlaku < 30 hari.
type Manager struct {
	Host   string
	Dir    string
	Issuer Issuer
	Now    func() time.Time
	// Group: grup pemilik file (mis. _dnsdist) agar dnsdist bisa membaca kunci.
	// Dilewati bila grup tidak ada.
	Group string
	// OnNew dipanggil setelah sertifikat baru ditulis. first = sebelumnya belum
	// ada file sertifikat (dnsdist belum punya listener DoH/DoT).
	OnNew func(ctx context.Context, first bool) error

	sleep        func(ctx context.Context, d time.Duration) bool
	issueTimeout time.Duration // 0 = defaultIssueTimeout

	mu      sync.Mutex
	status  Status
	pending *bool // OnNew yang gagal, diulang pada Check berikutnya
}

// Paths mengembalikan lokasi sertifikat (rantai PEM) dan kunci.
func (m *Manager) Paths() (cert, key string) {
	return filepath.Join(m.Dir, "cert.pem"), filepath.Join(m.Dir, "key.pem")
}

// Status mengembalikan salinan keadaan terakhir.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.status
	s.Host = m.Host
	return s
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// current membaca sertifikat di disk; ok=false bila tidak ada, rusak, atau untuk host lain.
func (m *Manager) current() (notAfter time.Time, exists, ok bool) {
	cp, kp := m.Paths()
	if _, err := os.Stat(cp); err != nil {
		return time.Time{}, false, false
	}
	pair, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		return time.Time{}, true, false
	}
	c, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || c.VerifyHostname(m.Host) != nil {
		return time.Time{}, true, false
	}
	return c.NotAfter, true, true
}

func (m *Manager) setErr(err error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.LastTry = m.now()
	if err != nil {
		m.status.LastError = err.Error()
	} else {
		m.status.LastError = ""
	}
	return err
}

// Check memastikan sertifikat berlaku; meminta yang baru bila perlu.
func (m *Manager) Check(ctx context.Context) error {
	notAfter, exists, ok := m.current()
	if ok {
		m.mu.Lock()
		m.status.NotAfter = notAfter
		p := m.pending
		m.mu.Unlock()
		if p != nil {
			return m.notify(ctx, *p)
		}
		if notAfter.Sub(m.now()) >= renewBefore {
			return m.setErr(nil)
		}
	}
	to := m.issueTimeout
	if to == 0 {
		to = defaultIssueTimeout
	}
	ictx, cancel := context.WithTimeout(ctx, to)
	certPEM, keyPEM, err := m.Issuer.Issue(ictx, m.Host)
	cancel()
	if err != nil {
		return m.setErr(fmt.Errorf("minta sertifikat %s: %w", m.Host, err))
	}
	if err := m.write(certPEM, keyPEM); err != nil {
		return m.setErr(err)
	}
	notAfter, _, ok = m.current()
	if !ok {
		return m.setErr(errors.New("sertifikat dari penerbit tidak sah untuk " + m.Host))
	}
	m.mu.Lock()
	m.status.NotAfter = notAfter
	m.mu.Unlock()
	log.Printf("acme: sertifikat %s baru, berlaku sampai %s", m.Host, notAfter.Format(time.RFC3339))
	return m.notify(ctx, !exists)
}

func (m *Manager) notify(ctx context.Context, first bool) error {
	var err error
	if m.OnNew != nil {
		err = m.OnNew(ctx, first)
	}
	m.mu.Lock()
	if err != nil {
		m.pending = &first
	} else {
		m.pending = nil
	}
	m.mu.Unlock()
	if err != nil {
		err = fmt.Errorf("pasang sertifikat: %w", err)
	}
	return m.setErr(err)
}

func (m *Manager) write(certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(m.Dir, 0o750); err != nil {
		return err
	}
	if gid, ok := groupID(m.Group); ok {
		if err := os.Chown(m.Dir, -1, gid); err != nil {
			return err
		}
	}
	cp, kp := m.Paths()
	for _, f := range []struct {
		path string
		b    []byte
	}{{kp, keyPEM}, {cp, certPEM}} {
		if err := fsutil.WriteAtomic(f.path, f.b, 0o640); err != nil {
			return err
		}
		if gid, ok := groupID(m.Group); ok {
			if err := os.Chown(f.path, -1, gid); err != nil {
				return err
			}
		}
	}
	return nil
}

func groupID(name string) (int, bool) {
	if name == "" {
		return 0, false
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, false
	}
	id, err := strconv.Atoi(g.Gid)
	return id, err == nil
}

// Run memeriksa saat mulai lalu tiap 12 jam; setelah gagal mencoba lagi
// mulai 5 menit, berlipat dua, maksimal 12 jam. Berhenti saat ctx selesai.
func (m *Manager) Run(ctx context.Context) {
	sleep := m.sleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) bool {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return false
			case <-t.C:
				return true
			}
		}
	}
	delay := retryMin
	for {
		wait := checkEvery
		if err := m.Check(ctx); err != nil {
			log.Printf("acme: %v (coba lagi %s)", err, delay)
			wait, delay = delay, min(delay*2, checkEvery)
		} else {
			delay = retryMin
		}
		if !sleep(ctx, wait) {
			return
		}
	}
}
