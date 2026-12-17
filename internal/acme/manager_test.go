package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

func selfSigned(t *testing.T, host string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: notAfter.AddDate(0, -3, 0), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

type fakeIssuer struct {
	t        *testing.T
	n        int
	notAfter time.Time
	err      error
}

func (f *fakeIssuer) Issue(_ context.Context, host string) ([]byte, []byte, error) {
	f.n++
	if f.err != nil {
		return nil, nil, f.err
	}
	c, k := selfSigned(f.t, host, f.notAfter)
	return c, k, nil
}

type onNew struct{ calls []bool }

func newManager(t *testing.T, iss Issuer) (*Manager, *onNew) {
	o := &onNew{}
	m := &Manager{Host: "dns.example.id", Dir: t.TempDir(), Issuer: iss, Now: func() time.Time { return t0 },
		OnNew: func(_ context.Context, first bool) error { o.calls = append(o.calls, first); return nil }}
	return m, o
}

func writeCert(t *testing.T, m *Manager, host string, notAfter time.Time) {
	c, k := selfSigned(t, host, notAfter)
	cp, kp := m.Paths()
	os.WriteFile(cp, c, 0o640)
	os.WriteFile(kp, k, 0o640)
}

func TestChallengesWrap(t *testing.T) {
	c := &Challenges{}
	c.Set("tok", "tok.thumb")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("next")) })
	h := c.Wrap(next)
	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		return w
	}
	if w := get("/.well-known/acme-challenge/tok"); w.Code != 200 || w.Body.String() != "tok.thumb" {
		t.Errorf("token: %d %q", w.Code, w.Body.String())
	}
	if w := get("/.well-known/acme-challenge/x"); w.Code != 404 {
		t.Errorf("unknown: %d", w.Code)
	}
	if w := get("/"); w.Body.String() != "next" {
		t.Error("next not called")
	}
	c.Delete("tok")
	if w := get("/.well-known/acme-challenge/tok"); w.Code != 404 {
		t.Error("deleted token served")
	}
	if w := httptest.NewRecorder(); true {
		(&Challenges{}).Wrap(nil).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != 404 {
			t.Errorf("nil next: %d", w.Code)
		}
	}
}

func TestManagerIssuesWhenMissing(t *testing.T) {
	iss := &fakeIssuer{t: t, notAfter: t0.AddDate(0, 0, 90)}
	m, o := newManager(t, iss)
	if err := m.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	cp, kp := m.Paths()
	if iss.n != 1 || len(o.calls) != 1 || !o.calls[0] {
		t.Errorf("issue %d onNew %v", iss.n, o.calls)
	}
	if st, err := os.Stat(kp); err != nil || st.Mode().Perm() != 0o640 {
		t.Errorf("key file %v %v", st, err)
	}
	if _, err := os.Stat(cp); err != nil {
		t.Error(err)
	}
	if !m.Status().NotAfter.Equal(iss.notAfter) {
		t.Errorf("status %v", m.Status())
	}
}

func TestManagerSkipsFreshCert(t *testing.T) {
	iss := &fakeIssuer{t: t, notAfter: t0.AddDate(0, 0, 90)}
	m, o := newManager(t, iss)
	writeCert(t, m, m.Host, t0.AddDate(0, 0, 60))
	if err := m.Check(context.Background()); err != nil || iss.n != 0 || len(o.calls) != 0 {
		t.Errorf("err %v issue %d onNew %v", err, iss.n, o.calls)
	}
	if !m.Status().NotAfter.Equal(t0.AddDate(0, 0, 60)) {
		t.Error("status not loaded from disk")
	}
}

func TestManagerRenewsNearExpiry(t *testing.T) {
	iss := &fakeIssuer{t: t, notAfter: t0.AddDate(0, 0, 90)}
	m, o := newManager(t, iss)
	writeCert(t, m, m.Host, t0.AddDate(0, 0, 29))
	m.Check(context.Background())
	if iss.n != 1 || len(o.calls) != 1 || o.calls[0] {
		t.Errorf("issue %d onNew %v", iss.n, o.calls)
	}
}

func TestManagerRenewsOnHostChange(t *testing.T) {
	iss := &fakeIssuer{t: t, notAfter: t0.AddDate(0, 0, 90)}
	m, _ := newManager(t, iss)
	writeCert(t, m, "other.example", t0.AddDate(0, 0, 80))
	m.Check(context.Background())
	if iss.n != 1 {
		t.Errorf("issue %d", iss.n)
	}
}

func TestManagerBackoffOnFailure(t *testing.T) {
	iss := &fakeIssuer{t: t, err: errors.New("connection refused")}
	m, _ := newManager(t, iss)
	writeCert(t, m, m.Host, t0.AddDate(0, 0, 10))
	before, _ := os.ReadFile(filepath.Join(m.Dir, "cert.pem"))
	var waits []time.Duration
	ctx, cancel := context.WithCancel(context.Background())
	m.sleep = func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		if len(waits) == 10 {
			cancel()
			return false
		}
		return true
	}
	m.Run(ctx)
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute, 320 * time.Minute, 640 * time.Minute, 12 * time.Hour, 12 * time.Hour}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits %v", waits)
		}
	}
	if !strings.Contains(m.Status().LastError, "connection refused") {
		t.Errorf("status %+v", m.Status())
	}
	after, _ := os.ReadFile(filepath.Join(m.Dir, "cert.pem"))
	if string(before) != string(after) {
		t.Error("existing cert touched")
	}
}

func TestManagerRunHealthyWaits12h(t *testing.T) {
	m, _ := newManager(t, &fakeIssuer{t: t, notAfter: t0.AddDate(0, 0, 90)})
	var waits []time.Duration
	ctx, cancel := context.WithCancel(context.Background())
	m.sleep = func(_ context.Context, d time.Duration) bool { waits = append(waits, d); cancel(); return false }
	m.Run(ctx)
	if len(waits) != 1 || waits[0] != 12*time.Hour {
		t.Errorf("waits %v", waits)
	}
}

func TestManagerOnNewErrorKeepsCert(t *testing.T) {
	m, _ := newManager(t, &fakeIssuer{t: t, notAfter: t0.AddDate(0, 0, 90)})
	m.OnNew = func(context.Context, bool) error { return errors.New("restart dnsdist gagal") }
	if err := m.Check(context.Background()); err == nil {
		t.Error("error not returned")
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "cert.pem")); err != nil {
		t.Error("cert removed")
	}
	if !strings.Contains(m.Status().LastError, "restart dnsdist gagal") {
		t.Errorf("status %+v", m.Status())
	}
}

func TestManagerRetriesFailedOnNew(t *testing.T) {
	iss := &fakeIssuer{t: t, notAfter: t0.AddDate(0, 0, 90)}
	m, _ := newManager(t, iss)
	var calls []bool
	fail := true
	m.OnNew = func(_ context.Context, first bool) error {
		calls = append(calls, first)
		if fail {
			return errors.New("gagal")
		}
		return nil
	}
	m.Check(context.Background())
	fail = false
	if err := m.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if iss.n != 1 || len(calls) != 2 || !calls[1] || m.Status().LastError != "" {
		t.Errorf("issue %d calls %v status %+v", iss.n, calls, m.Status())
	}
	m.Check(context.Background())
	if len(calls) != 2 {
		t.Error("OnNew repeated after success")
	}
}

type stuckIssuer struct{}

func (stuckIssuer) Issue(ctx context.Context, _ string) ([]byte, []byte, error) {
	<-ctx.Done()
	return nil, nil, ctx.Err()
}

func TestManagerIssueTimesOut(t *testing.T) {
	m, _ := newManager(t, stuckIssuer{})
	m.issueTimeout = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- m.Check(context.Background()) }()
	select {
	case err := <-done:
		if err == nil || m.Status().LastError == "" {
			t.Errorf("want error in status, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Issue without timeout blocks Check")
	}
}
