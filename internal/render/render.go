// Package render menghasilkan config dnsdist (Lua) dan unbound dari saring.yaml.
package render

import (
	"bytes"
	"crypto/tls"
	"embed"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/template"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/safesearch"
)

//go:embed templates/*.tmpl
var tmplFS embed.FS

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{"lua": luaString, "luaList": luaList}).ParseFS(tmplFS, "templates/*.tmpl"))

// TLSFiles: sertifikat dan kunci untuk listener DoH/DoT dnsdist.
type TLSFiles struct{ Cert, Key string }

// tlsUser: user yang menjalankan dnsdist dan harus bisa membaca sertifikat.
// Bila user tidak ada (mesin pengembang) cek izin dilewati.
var tlsUser = "_dnsdist"

// TLSFor mengembalikan file sertifikat bila DoH/DoT aktif, pasangan sertifikat
// dan kunci sah, dan keduanya bisa dibaca user dnsdist; selain itu nil.
// dnsdist gagal start (DNS :53 ikut mati) bila listener TLS tidak bisa dimuat.
func TLSFor(cfg *config.Config) *TLSFiles {
	e := cfg.Encrypted
	if !e.On() {
		return nil
	}
	f := &TLSFiles{Cert: e.CertFile, Key: e.KeyFile}
	if !e.Manual() {
		d := filepath.Join(cfg.Paths.DataDir, "acme")
		f = &TLSFiles{Cert: filepath.Join(d, "cert.pem"), Key: filepath.Join(d, "key.pem")}
	}
	if _, err := tls.LoadX509KeyPair(f.Cert, f.Key); err != nil {
		log.Printf("DoH/DoT tidak dipasang: %v", err)
		return nil
	}
	if uid, gids, ok := lookupUser(tlsUser); ok {
		for _, p := range []string{f.Cert, f.Key} {
			if !readableBy(p, uid, gids) {
				log.Printf("DoH/DoT tidak dipasang: %s tidak bisa dibaca %s", p, tlsUser)
				return nil
			}
		}
	}
	return f
}

func lookupUser(name string) (uid int, gids []int, ok bool) {
	if name == "" {
		return 0, nil, false
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, nil, false
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return 0, nil, false
	}
	ids, _ := u.GroupIds()
	for _, g := range append(ids, u.Gid) {
		if n, err := strconv.Atoi(g); err == nil {
			gids = append(gids, n)
		}
	}
	return uid, gids, true
}

// readableBy: apakah user uid (anggota grup gids) bisa membaca p, termasuk
// izin masuk (x) ke setiap direktori induk.
func readableBy(p string, uid int, gids []int) bool {
	if uid == 0 {
		return true
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	if !permits(abs, uid, gids, 4) {
		return false
	}
	for d := filepath.Dir(abs); ; d = filepath.Dir(d) {
		if !permits(d, uid, gids, 1) {
			return false
		}
		if d == filepath.Dir(d) {
			return true
		}
	}
}

// permits mengecek bit izin bit (4 = r, 1 = x) untuk pemilik, grup, atau lainnya.
func permits(p string, uid int, gids []int, bit os.FileMode) bool {
	fi, err := os.Stat(p)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	m := fi.Mode().Perm()
	switch {
	case int(st.Uid) == uid:
		return m&(bit<<6) != 0
	case slices.Contains(gids, int(st.Gid)):
		return m&(bit<<3) != 0
	default:
		return m&bit != 0
	}
}

// SafeSearchPath adalah file view SafeSearch untuk unbound.
func SafeSearchPath(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Paths.UnboundConf), "saring-safesearch.conf")
}

// listenAddrs: ":443" menjadi IPv4 dan IPv6; alamat lengkap dipakai apa adanya.
func listenAddrs(l string) []string {
	if strings.HasPrefix(l, ":") {
		return []string{"0.0.0.0" + l, "[::]" + l}
	}
	return []string{l}
}

func candidateNames() []string {
	var out []string
	for _, r := range safesearch.All("moderate") {
		out = append(out, r.Name)
	}
	return out
}

// Secrets dibuat installer dan disimpan di <DataDir>/secrets.json (mode 0600).
type Secrets struct {
	ConsoleKey string `json:"console_key"` // base64 32 byte, untuk setKey dnsdist
	WebAPIKey  string `json:"web_api_key"`
}

// Files adalah lokasi CDB di DataDir.
type Files struct{ TrustPositif, Custom, WhitelistExact, WhitelistSuffix string }

// CDBFiles mengembalikan path semua CDB yang dirujuk dnsdist.
func CDBFiles(dataDir string) Files {
	return Files{
		TrustPositif:    filepath.Join(dataDir, "trustpositif.cdb"),
		Custom:          filepath.Join(dataDir, "custom.cdb"),
		WhitelistExact:  filepath.Join(dataDir, "whitelist-exact.cdb"),
		WhitelistSuffix: filepath.Join(dataDir, "whitelist-suffix.cdb"),
	}
}

// All mengembalikan semua path CDB.
func (f Files) All() []string {
	return []string{f.TrustPositif, f.Custom, f.WhitelistExact, f.WhitelistSuffix}
}

func threads(c *config.Config) int {
	if c.Tuning.DnsdistThreads > 0 {
		return c.Tuning.DnsdistThreads
	}
	return runtime.NumCPU()
}

// Dnsdist merender /etc/dnsdist/dnsdist.conf.
func Dnsdist(cfg *config.Config, s Secrets, tls *TLSFiles) ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if s.ConsoleKey == "" || s.WebAPIKey == "" {
		return nil, fmt.Errorf("secrets kosong")
	}
	data := map[string]any{
		"Cfg":     cfg,
		"ACL":     config.EffectiveACL(cfg.ACL),
		"Secrets": s,
		"Files":   CDBFiles(cfg.Paths.DataDir),
		"Threads": threads(cfg),
		"Proba":   fmt.Sprintf("%.6f", 1/float64(cfg.Log.SampleRate)),
		"TLS":     tls,
		"DoH":     listenAddrs(cfg.Encrypted.DoHListen),
		"DoT":     listenAddrs(cfg.Encrypted.DoTListen),
		"SafeOn":  safesearch.Names(cfg.SafeSearch.Services),
		"SafeAll": candidateNames(),
	}
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, "dnsdist.conf.tmpl", data); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Unbound merender /etc/unbound/unbound.conf.d/saring.conf.
func Unbound(cfg *config.Config) ([]byte, error) {
	data := map[string]any{"Threads": threads(cfg), "MsgCacheMB": 64, "RRsetCacheMB": 128, "DNSSEC": cfg.DNSSEC.On()}
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, "unbound.conf.tmpl", data); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// luaString menghasilkan literal string Lua yang aman.
func luaString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '\\' || r == '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\%03d", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// UnboundSafeSearch merender view "safesearch" (CNAME ke versi aman).
func UnboundSafeSearch(cfg *config.Config) ([]byte, error) {
	var b bytes.Buffer
	err := tmpl.ExecuteTemplate(&b, "unbound-safesearch.conf.tmpl", safesearch.All(cfg.SafeSearch.YouTubeMode))
	return b.Bytes(), err
}

// luaList merender daftar string sebagai isi tabel Lua.
func luaList(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = luaString(s)
	}
	return strings.Join(q, ", ")
}
