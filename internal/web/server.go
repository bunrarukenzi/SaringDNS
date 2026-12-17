// Package web: dashboard admin saring (HTTPS).
package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/acme"
	"github.com/bunrarukenzi/SaringDNS/internal/auth"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/control"
	"github.com/bunrarukenzi/SaringDNS/internal/dnsdistapi"
	"github.com/bunrarukenzi/SaringDNS/internal/lists"
	"github.com/bunrarukenzi/SaringDNS/internal/localdns"
	"github.com/bunrarukenzi/SaringDNS/internal/metrics"
	"github.com/bunrarukenzi/SaringDNS/internal/querylog"
	"github.com/bunrarukenzi/SaringDNS/internal/safesearch"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
	"github.com/bunrarukenzi/SaringDNS/internal/updater"
)

//go:embed templates/*.html
var tmplFS embed.FS

//go:embed static
var staticFS embed.FS

type Deps struct {
	Cfg      *config.Config
	CfgPath  string
	State    *state.Store
	Upd      *updater.Updater
	Log      *querylog.Log
	Stats    *dnsdistapi.Client
	Local    *localdns.Manager
	Exec     localdns.Runner
	Sessions *auth.Sessions
	// Render menulis ulang config dnsdist/unbound setelah Cfg berubah.
	Render func(*config.Config) error
	// Dashboard v2. Semua boleh nil.
	Metrics    *metrics.Store
	Health     func() Health
	NextUpdate func() time.Time // jadwal update Trust Positif berikutnya
	// Encrypted: status sertifikat DoH/DoT; nil = fitur mati.
	Encrypted func() acme.Status
}

type server struct {
	Deps
	pages   map[string]*template.Template
	cfgMu   sync.Mutex
	started time.Time
	streams chan struct{} // semaphore koneksi SSE
}

// NewDashboard mengembalikan handler dashboard lengkap, dibatasi Dashboard.Allow.
func NewDashboard(d Deps) http.Handler {
	s := &server{Deps: d, pages: map[string]*template.Template{}, started: time.Now(), streams: make(chan struct{}, maxStreams)}
	for _, p := range []string{"login", "status", "check", "lists", "local", "acl", "logs", "password", "trustpositif", "blockpage", "safesearch", "encrypted"} {
		s.pages[p] = template.Must(template.New(p).Funcs(funcs).ParseFS(tmplFS, "templates/layout.html", "templates/icons.html", "templates/"+p+".html"))
	}
	static, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginPost)

	auth := func(h http.HandlerFunc) http.Handler { return d.Sessions.Require(d.Sessions.CheckCSRF(h)) }
	mux.Handle("POST /logout", auth(s.logout))
	mux.Handle("GET /{$}", auth(s.status))
	mux.Handle("GET /api/status", auth(s.apiStatus))
	mux.Handle("GET /api/metrics", auth(s.apiMetrics))
	mux.Handle("GET /api/summary", auth(s.apiSummary))
	mux.Handle("GET /api/stream", auth(s.apiStream))
	mux.Handle("POST /update", auth(s.update))
	mux.Handle("POST /update/accept", auth(s.accept))
	mux.Handle("GET /trustpositif", auth(s.trustpositif))
	mux.Handle("GET /blockpage", auth(s.blockpage))
	mux.Handle("GET /check", auth(s.check))
	mux.Handle("GET /lists/{kind}", auth(s.lists))
	mux.Handle("POST /lists/{kind}", auth(s.listsPost))
	mux.Handle("GET /local", auth(s.local))
	mux.Handle("POST /local", auth(s.localPost))
	mux.Handle("GET /safesearch", auth(s.safeSearch))
	mux.Handle("POST /safesearch", auth(s.safeSearchPost))
	mux.Handle("GET /encrypted", auth(s.encrypted))
	mux.Handle("GET /acl", auth(s.acl))
	mux.Handle("POST /acl", auth(s.aclPost))
	mux.Handle("GET /logs", auth(s.logs))
	mux.Handle("GET /password", auth(s.password))
	mux.Handle("POST /password", auth(s.passwordPost))
	return auth_(d.Cfg.Dashboard.Allow, secHeaders(mux))
}

func auth_(allow []string, h http.Handler) http.Handler { return auth.AllowCIDR(allow, h) }

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

type page map[string]any

var funcs = template.FuncMap{"num": formatNum, "iso": isoTime, "tgl": tanggal, "jam": func(t time.Time) string { return t.UTC().Format("15.04.05") }}

// isoTime untuk atribut <time datetime>; app.js mengubahnya ke zona waktu browser.
func isoTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

var bulan = [...]string{"Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"}

// tanggal adalah teks cadangan (tanpa JS): "16 Des 2026 14.42 UTC".
func tanggal(t time.Time) string {
	t = t.UTC()
	return fmt.Sprintf("%d %s %d %s UTC", t.Day(), bulan[t.Month()-1], t.Year(), t.Format("15.04"))
}

// formatNum menulis bilangan bulat dengan pemisah ribuan titik (10.472.018).
func formatNum(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte('.')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func (s *server) render(w http.ResponseWriter, r *http.Request, name, title string, data page) {
	if data == nil {
		data = page{}
	}
	data["Title"] = title
	data["Page"] = name
	data["ISP"] = s.Cfg.ISP.Name
	data["CSRF"] = s.Sessions.CSRFToken(r)
	if _, ok := data["Msg"]; !ok {
		data["Msg"] = r.URL.Query().Get("msg")
	}
	if _, ok := data["Err"]; !ok {
		data["Err"] = r.URL.Query().Get("err")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[pageFile(name)].ExecuteTemplate(w, "layout", data); err != nil {
		log.Printf("web: render %s: %v", name, err)
	}
}

func pageFile(name string) string {
	if name == "whitelist" || name == "custom" {
		return "lists"
	}
	return name
}

func back(w http.ResponseWriter, r *http.Request, path, msg string, err error) {
	q := url.Values{}
	if err != nil {
		q.Set("err", err.Error())
	} else if msg != "" {
		q.Set("msg", msg)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// --- login ---

func (s *server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "login", "Masuk", nil)
}

func (s *server) loginPost(w http.ResponseWriter, r *http.Request) {
	if err := s.Sessions.Login(w, r, r.PostFormValue("password")); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login", "Masuk", page{"Err": err.Error()})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	s.Sessions.Logout(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- status ---

type statusJSON struct {
	QPS        float64 `json:"qps"`
	Queries    uint64  `json:"queries"`
	BlockedPct float64 `json:"blocked_pct"`
	CachePct   float64 `json:"cache_pct"`
	BackendUp  bool    `json:"backend_up"`
	Dropped    int64   `json:"dropped"`
	Active     int     `json:"active_domains"`
	LastError  string  `json:"last_error"`
}

func (s *server) snapshot(ctx context.Context) (dnsdistapi.Stats, querylog.Totals, float64, float64, error) {
	var st dnsdistapi.Stats
	var err error
	if s.Stats != nil {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		st, err = s.Stats.Stats(ctx)
		cancel()
	} else {
		err = errors.New("tidak dikonfigurasi")
	}
	t := s.Log.Totals()
	var blocked int64
	for _, n := range t.Blocked {
		blocked += n
	}
	bp, cp := 0.0, 0.0
	if t.Total > 0 {
		bp = float64(blocked) * 100 / float64(t.Total)
	}
	if hm := st.CacheHits + st.CacheMisses; hm > 0 {
		cp = float64(st.CacheHits) * 100 / float64(hm)
	}
	return st, t, bp, cp, err
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	st, t, bp, cp, err := s.snapshot(r.Context())
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	s.render(w, r, "status", "Ringkasan", page{
		"S": st, "T": t, "BlockedPct": bp, "CachePct": cp, "StatsErr": errStr,
		"U": s.State.Get().Update, "Interval": s.Cfg.Update.Interval.String(), "Estimate": s.Cfg.Log.SampleRate > 1, "SampleRate": s.Cfg.Log.SampleRate,
	})
}

func (s *server) apiStatus(w http.ResponseWriter, r *http.Request) {
	st, t, bp, cp, _ := s.snapshot(r.Context())
	u := s.State.Get().Update
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(statusJSON{QPS: st.QPS, Queries: st.Queries, BlockedPct: bp, CachePct: cp, BackendUp: st.BackendUp, Dropped: t.Dropped, Active: u.ActiveCount, LastError: u.LastError})
}

func (s *server) update(w http.ResponseWriter, r *http.Request) {
	if !s.Upd.RunAsync(false) {
		back(w, r, "/trustpositif", "", updater.ErrBusy)
		return
	}
	back(w, r, "/trustpositif", "Update dimulai di latar belakang. Muat ulang halaman ini sebentar lagi.", nil)
}

func (s *server) accept(w http.ResponseWriter, r *http.Request) {
	res, err := s.Upd.AcceptPending(r.Context())
	if err != nil {
		back(w, r, "/trustpositif", "", err)
		return
	}
	back(w, r, "/trustpositif", "Daftar diterima: "+strconv.Itoa(res.Count)+" domain aktif.", nil)
}

// --- cek domain ---

func (s *server) check(w http.ResponseWriter, r *http.Request) {
	d := strings.TrimSpace(r.URL.Query().Get("d"))
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	data := page{"D": d, "IP": ip}
	if d != "" {
		if v, err := lists.Check(s.Cfg.Paths.DataDir, d); err != nil {
			data["Err"] = err.Error()
		} else {
			data["V"] = v
		}
	}
	if d != "" && ip != "" {
		if a, err := netip.ParseAddr(ip); err != nil {
			data["Err"] = "IP klien tidak sah: " + ip
		} else {
			s.cfgMu.Lock()
			ss := s.Cfg.SafeSearch
			s.cfgMu.Unlock()
			if t, ok := safesearch.Lookup(ss, a, d); ok {
				data["Safe"] = t
			}
		}
	}
	s.render(w, r, "check", "Cek domain", data)
}

// --- whitelist / custom ---

func kindOf(r *http.Request) (lists.Kind, bool) {
	k := lists.Kind(r.PathValue("kind"))
	return k, k == lists.Whitelist || k == lists.Custom
}

func (s *server) lists(w http.ResponseWriter, r *http.Request) {
	k, ok := kindOf(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	entries, err := lists.List(s.Cfg.Paths.DataDir, k)
	data := page{"Kind": string(k), "Entries": entries}
	if err != nil {
		data["Err"] = err.Error()
	}
	title := "Whitelist"
	if k == lists.Custom {
		title = "Blokir tambahan"
	}
	s.render(w, r, string(k), title, data)
}

func (s *server) listsPost(w http.ResponseWriter, r *http.Request) {
	k, ok := kindOf(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	entry := r.PostFormValue("entry")
	var err error
	msg := ""
	switch r.PostFormValue("action") {
	case "add":
		err, msg = lists.Add(s.Cfg.Paths.DataDir, k, entry), "Ditambahkan. Aktif di dnsdist dalam ±1 menit."
	case "remove":
		err, msg = lists.Remove(s.Cfg.Paths.DataDir, k, entry), "Dihapus. Berlaku di dnsdist dalam ±1 menit."
	default:
		err = errors.New("aksi tidak dikenal")
	}
	back(w, r, "/lists/"+string(k), msg, err)
}

// --- DNS lokal ---

func (s *server) local(w http.ResponseWriter, r *http.Request) {
	rs, err := s.Local.List()
	data := page{"Records": rs}
	if err != nil {
		data["Err"] = err.Error()
	}
	s.render(w, r, "local", "DNS lokal", data)
}

func (s *server) localPost(w http.ResponseWriter, r *http.Request) {
	var err error
	switch r.PostFormValue("action") {
	case "add":
		ttl, _ := strconv.Atoi(r.PostFormValue("ttl"))
		err = s.Local.Add(r.Context(), localdns.Record{Name: r.PostFormValue("name"), Type: r.PostFormValue("type"), Value: r.PostFormValue("value"), TTL: ttl})
	case "remove":
		err = s.Local.Remove(r.Context(), r.PostFormValue("name"), r.PostFormValue("type"))
	default:
		err = errors.New("aksi tidak dikenal")
	}
	back(w, r, "/local", "Tersimpan dan aktif.", err)
}

// --- ACL ---

func (s *server) acl(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	acl := strings.Join(s.Cfg.ACL, "\n")
	s.cfgMu.Unlock()
	s.render(w, r, "acl", "Akses (ACL)", page{"ACL": acl})
}

func (s *server) aclPost(w http.ResponseWriter, r *http.Request) {
	var cidrs []string
	for _, l := range strings.Split(r.PostFormValue("acl"), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			if !config.ValidCIDR(l) {
				back(w, r, "/acl", "", errors.New("CIDR tidak sah: "+l))
				return
			}
			cidrs = append(cidrs, l)
		}
	}
	if len(cidrs) == 0 {
		back(w, r, "/acl", "", errors.New("ACL tidak boleh kosong"))
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	// Ubah hanya acl di file di disk (bukan salinan config saat start), lalu
	// render dari file terbaru supaya editan manual operator tidak hilang.
	orig, err := os.ReadFile(s.CfgPath)
	if err != nil {
		back(w, r, "/acl", "", err)
		return
	}
	err = config.SetACL(s.CfgPath, cidrs)
	if err == nil {
		err = s.renderFromDisk()
	}
	if err == nil {
		err = control.ApplyACL(r.Context(), s.Exec, s.Cfg.Paths.DnsdistConf, cidrs)
	}
	if err != nil {
		_ = os.WriteFile(s.CfgPath, orig, 0o640)
		_ = s.renderFromDisk()
		back(w, r, "/acl", "", err)
		return
	}
	s.Cfg.ACL = cidrs
	back(w, r, "/acl", "ACL disimpan dan diterapkan.", nil)
}

// --- DNS terenkripsi ---

func (s *server) encrypted(w http.ResponseWriter, r *http.Request) {
	data := page{"Host": s.Cfg.Encrypted.Hostname}
	if s.Encrypted != nil {
		st := s.Encrypted()
		data["St"] = st
		data["On"] = true
	}
	s.render(w, r, "encrypted", "DNS terenkripsi", data)
}

// --- SafeSearch ---

func (s *server) safeSearch(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	ss := s.Cfg.SafeSearch
	s.cfgMu.Unlock()
	on := map[string]bool{}
	for _, v := range ss.Services {
		on[v] = true
	}
	s.render(w, r, "safesearch", "SafeSearch", page{"SS": ss, "On": on, "Subnets": strings.Join(ss.Subnets, "\n")})
}

func (s *server) safeSearchPost(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	ss := config.SafeSearch{Services: []string{}, YouTubeMode: r.PostFormValue("youtube_mode"), Subnets: []string{}, AllClients: r.PostFormValue("all_clients") != ""}
	for _, v := range config.SafeSearchServices {
		if slices.Contains(r.PostForm["services"], v) {
			ss.Services = append(ss.Services, v)
		}
	}
	for _, l := range strings.Split(r.PostFormValue("subnets"), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			ss.Subnets = append(ss.Subnets, l)
		}
	}
	if ss.AllClients && r.PostFormValue("confirm_all") != "ya" {
		back(w, r, "/safesearch", "", errors.New("centang konfirmasi untuk memaksa SafeSearch ke semua pelanggan"))
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	orig, err := os.ReadFile(s.CfgPath)
	if err != nil {
		back(w, r, "/safesearch", "", err)
		return
	}
	old := s.Cfg.SafeSearch
	err = config.SetSafeSearch(s.CfgPath, ss)
	if err == nil {
		err = s.renderFromDisk()
	}
	if err == nil {
		// Tidak ikut batal bila browser menutup koneksi: penerapan setengah
		// jalan membuat runtime dan file berbeda.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
		err = control.ApplySafeSearch(ctx, s.Exec, s.Cfg.Paths.DnsdistConf, old, ss)
		cancel()
	}
	if err != nil {
		_ = os.WriteFile(s.CfgPath, orig, 0o640)
		_ = s.renderFromDisk()
		back(w, r, "/safesearch", "", err)
		return
	}
	s.Cfg.SafeSearch = ss
	back(w, r, "/safesearch", "SafeSearch disimpan dan diterapkan.", nil)
}

func (s *server) renderFromDisk() error {
	fresh, err := config.Load(s.CfgPath)
	if err != nil {
		return err
	}
	if s.Render != nil {
		return s.Render(fresh)
	}
	return nil
}

// --- log ---

func (s *server) logs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := querylog.Filter{Only: q.Get("only"), Client: strings.TrimSpace(q.Get("client")), Q: strings.TrimSpace(q.Get("q"))}
	if f.Only != "blocked" && f.Only != "whitelist" {
		f.Only = ""
	}
	s.render(w, r, "logs", "Log query", page{
		"F": f, "Recent": s.Log.Matching(200, f), "TopBlocked": s.Log.TopBlocked(20), "TopClients": s.Log.TopClients(20),
	})
}

// --- Trust Positif & halaman blokir ---

func (s *server) trustpositif(w http.ResponseWriter, r *http.Request) {
	u := s.State.Get().Update
	data := page{"U": u, "Interval": s.Cfg.Update.Interval.String(), "Source": s.Cfg.Update.SourceURL, "Diff": u.ActiveCount - u.PrevCount}
	if s.NextUpdate != nil {
		if t := s.NextUpdate(); !t.IsZero() {
			data["Next"] = t
		}
	}
	s.render(w, r, "trustpositif", "Trust Positif", data)
}

func (s *server) blockpage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "blockpage", "Halaman blokir", page{"B": s.Cfg.Block, "ISPCfg": s.Cfg.ISP, "BP": s.Cfg.BlockPage})
}

// --- password ---

func (s *server) password(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "password", "Password", nil)
}

func (s *server) passwordPost(w http.ResponseWriter, r *http.Request) {
	if !auth.VerifyPassword(s.State.Get().PasswordHash, r.PostFormValue("old")) {
		back(w, r, "/password", "", errors.New("password lama salah"))
		return
	}
	n1, n2 := r.PostFormValue("new"), r.PostFormValue("new2")
	if n1 != n2 {
		back(w, r, "/password", "", errors.New("password baru tidak sama"))
		return
	}
	h, err := auth.HashPassword(n1)
	if err != nil {
		back(w, r, "/password", "", err)
		return
	}
	if err := s.State.Mutate(func(st *state.State) { st.PasswordHash = h }); err != nil {
		back(w, r, "/password", "", err)
		return
	}
	s.Sessions.LogoutAll()
	back(w, r, "/login", "Password diganti. Silakan masuk lagi.", nil)
}
