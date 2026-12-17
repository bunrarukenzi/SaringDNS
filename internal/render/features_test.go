package render

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

func dnsdistOut(t *testing.T, c *config.Config, tls *TLSFiles) string {
	t.Helper()
	b, err := Dnsdist(load(c), sec, tls)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDnsdistNoTLSWithoutCertFiles(t *testing.T) {
	s := dnsdistOut(t, cfgFor("page"), nil)
	if strings.Contains(s, "addDOHLocal") || strings.Contains(s, "addTLSLocal") {
		t.Error("DoH/DoT rendered without certificate")
	}
}

func TestDnsdistTLSListeners(t *testing.T) {
	s := dnsdistOut(t, cfgFor("page"), &TLSFiles{Cert: "/c.pem", Key: "/k.pem"})
	for _, w := range []string{
		`addDOHLocal("0.0.0.0:443", "/c.pem", "/k.pem", "/dns-query", {reusePort=true})`,
		`addDOHLocal("[::]:443", "/c.pem", "/k.pem", "/dns-query", {reusePort=true})`,
		`addTLSLocal("0.0.0.0:853", "/c.pem", "/k.pem", {reusePort=true})`,
		`addTLSLocal("[::]:853", "/c.pem", "/k.pem", {reusePort=true})`,
	} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %s", w)
		}
	}
}

func TestDnsdistTLSFullAddress(t *testing.T) {
	c := cfgFor("page")
	c.Encrypted.DoTListen = "192.0.2.1:853"
	s := dnsdistOut(t, c, &TLSFiles{Cert: "/c.pem", Key: "/k.pem"})
	if !strings.Contains(s, `addTLSLocal("192.0.2.1:853"`) || strings.Contains(s, `addTLSLocal("[::]:853"`) {
		t.Error("full address must render as-is, once")
	}
}

func TestDnsdistSafeSearchOrder(t *testing.T) {
	s := dnsdistOut(t, cfgFor("page"), nil)
	if !strings.Contains(s, `newServer({address="127.0.0.1:5300", source="127.0.0.2", name="unbound-safesearch", pool="safesearch"})`) {
		t.Error("safesearch backend must query unbound from 127.0.0.2 (access-control-view)")
	}
	pool, rl, allow := strings.Index(s, `PoolAction("safesearch")`), strings.Index(s, "MaxQPSIPRule"), strings.Index(s, "AllowAction()")
	if pool < 0 || !(rl < pool && pool < allow) {
		t.Errorf("order rate-limit %d < safesearch %d < whitelist %d", rl, pool, allow)
	}
	i := strings.Index(s, "local isSafe")
	blk := s[i : i+strings.Index(s[i:], "})\n")]
	if !strings.Contains(blk, "NotRule(KeyValueStoreLookupRule(custom") || !strings.Contains(blk, "NotRule(KeyValueStoreLookupRule(trust") {
		t.Errorf("blocked names must bypass safesearch:\n%s", blk)
	}
}

func TestDnsdistSafeSearchInitialState(t *testing.T) {
	c := cfgFor("page")
	c.SafeSearch.Subnets = []string{"10.1.0.0/16"}
	c.SafeSearch.Services = []string{"bing"}
	s := dnsdistOut(t, c, nil)
	if !strings.Contains(s, `saringSafeClients:addMask("10.1.0.0/16")`) || !strings.Contains(s, `saringSafeAll = false`) {
		t.Error("clients/all not rendered")
	}
	en := section(s, "saringSafeNames")
	if !strings.Contains(en, `"www.bing.com"`) || strings.Contains(en, `"www.google.com"`) {
		t.Errorf("enabled names wrong: %s", en)
	}
	if !strings.Contains(section(s, "safeCandidates"), `"www.google.com"`) {
		t.Error("candidates must hold every service")
	}
}

// section mengembalikan baris pengisian set Lua bernama v.
func section(s, v string) string {
	i := strings.Index(s, "for _, n in ipairs({")
	for i >= 0 {
		end := strings.Index(s[i:], "\n")
		line := s[i : i+end]
		if strings.Contains(line, v+":add(") {
			return line
		}
		j := strings.Index(s[i+end:], "for _, n in ipairs({")
		if j < 0 {
			break
		}
		i = i + end + j
	}
	return ""
}

func TestUnboundDNSSECToggle(t *testing.T) {
	on, _ := Unbound(load(cfgFor("page")))
	c := cfgFor("page")
	f := false
	c.DNSSEC.Enabled = &f
	off, _ := Unbound(load(c))
	if strings.Contains(string(on), "module-config") || !strings.Contains(string(off), `module-config: "iterator"`) {
		t.Errorf("toggle wrong")
	}
	for _, b := range []string{string(on), string(off)} {
		if !strings.Contains(b, "extended-statistics: yes") || !strings.Contains(b, "access-control-view: 127.0.0.2/32 safesearch") || strings.Contains(b, "5301") {
			t.Errorf("missing stats/view:\n%s", b)
		}
	}
}

func TestUnboundSafeSearchView(t *testing.T) {
	c := cfgFor("page")
	c.SafeSearch.YouTubeMode = "strict"
	b, err := UnboundSafeSearch(load(c))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, w := range []string{`name: "safesearch"`, "view-first: yes", `local-zone: "www.youtube.com." redirect`, `local-data: "www.youtube.com. 300 IN CNAME restrict.youtube.com."`} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %s", w)
		}
	}
}

func certPair(t *testing.T, host string) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

// noTLSUser mematikan cek izin baca user dnsdist (file uji milik user penguji).
func noTLSUser(t *testing.T) {
	old := tlsUser
	tlsUser = ""
	t.Cleanup(func() { tlsUser = old })
}

func TestTLSForRequiresReadableFiles(t *testing.T) {
	noTLSUser(t)
	c := cfgFor("page")
	c.Paths.DataDir = t.TempDir()
	c.Encrypted.Hostname = "dns.example.id"
	if TLSFor(c) != nil {
		t.Error("no files → nil")
	}
	d := filepath.Join(c.Paths.DataDir, "acme")
	os.MkdirAll(d, 0o750)
	cp, kp := certPair(t, "dns.example.id")
	os.WriteFile(filepath.Join(d, "cert.pem"), cp, 0o640)
	if TLSFor(c) != nil {
		t.Error("key missing → nil")
	}
	os.WriteFile(filepath.Join(d, "key.pem"), kp, 0o640)
	if got := TLSFor(c); got == nil || got.Cert != filepath.Join(d, "cert.pem") || got.Key != filepath.Join(d, "key.pem") {
		t.Errorf("got %+v", got)
	}
	c.Encrypted.Hostname = ""
	if TLSFor(c) != nil {
		t.Error("feature off → nil")
	}
	c.Encrypted = config.Encrypted{Hostname: "x.id", CertFile: filepath.Join(d, "cert.pem"), KeyFile: filepath.Join(d, "key.pem")}
	if got := TLSFor(c); got == nil || got.Cert != c.Encrypted.CertFile {
		t.Errorf("manual: %+v", got)
	}
}

// dnsdist gagal start dengan sertifikat rusak atau kunci yang tidak cocok.
func TestTLSForRejectsBadPair(t *testing.T) {
	noTLSUser(t)
	d := t.TempDir()
	c := cfgFor("page")
	cp, _ := certPair(t, "x.id")
	_, other := certPair(t, "x.id")
	os.WriteFile(filepath.Join(d, "cert.pem"), cp, 0o640)
	os.WriteFile(filepath.Join(d, "key.pem"), other, 0o640)
	os.WriteFile(filepath.Join(d, "junk.pem"), []byte("x"), 0o640)
	c.Encrypted = config.Encrypted{Hostname: "x.id", CertFile: filepath.Join(d, "cert.pem"), KeyFile: filepath.Join(d, "key.pem")}
	if TLSFor(c) != nil {
		t.Error("mismatched key → nil")
	}
	c.Encrypted.CertFile, c.Encrypted.KeyFile = filepath.Join(d, "junk.pem"), filepath.Join(d, "junk.pem")
	if TLSFor(c) != nil {
		t.Error("corrupt PEM → nil")
	}
}

// dnsdist berjalan sebagai _dnsdist: file harus terbaca olehnya, termasuk
// izin masuk ke tiap direktori induk.
func TestReadableBy(t *testing.T) {
	d := t.TempDir()
	os.Chmod(filepath.Dir(d), 0o755)
	os.Chmod(d, 0o750)
	f := filepath.Join(d, "key.pem")
	os.WriteFile(f, []byte("k"), 0o640)
	gid := os.Getgid()
	const other = 4000000
	if !readableBy(f, other, []int{gid}) {
		t.Error("group member must read 0640 in 0750 dir")
	}
	if readableBy(f, other, []int{other}) {
		t.Error("stranger must not read 0640")
	}
	os.Chmod(f, 0o600)
	if readableBy(f, other, []int{gid}) {
		t.Error("group must not read 0600")
	}
	os.Chmod(f, 0o640)
	os.Chmod(d, 0o700)
	if readableBy(f, other, []int{gid}) {
		t.Error("group cannot traverse 0700 dir")
	}
	if !readableBy(f, 0, nil) {
		t.Error("root reads anything")
	}
}

func TestWriteConfigsSkipsUnreadableCert(t *testing.T) {
	dir := t.TempDir()
	c := cfgFor("page")
	c.Paths.DataDir = dir
	c.Paths.DnsdistConf = filepath.Join(dir, "dnsdist.conf")
	c.Paths.UnboundConf = filepath.Join(dir, "saring.conf")
	c.Encrypted.Hostname = "dns.example.id"
	c = load(c)
	if err := PrepareData(dir); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "acme"), 0o750)
	os.WriteFile(filepath.Join(dir, "acme", "cert.pem"), []byte("x"), 0o640)
	if err := WriteConfigs(c); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(c.Paths.DnsdistConf)
	if strings.Contains(string(b), "addDOHLocal") {
		t.Error("DoH rendered with key missing")
	}
	if _, err := os.Stat(filepath.Join(dir, "saring-safesearch.conf")); err != nil {
		t.Error("safesearch view not written")
	}
}
