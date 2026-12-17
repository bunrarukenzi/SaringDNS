package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"fmt"

	"github.com/bunrarukenzi/SaringDNS/internal/auth"
	"github.com/bunrarukenzi/SaringDNS/internal/cdbstore"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/localdns"
	"github.com/bunrarukenzi/SaringDNS/internal/metrics"
	"github.com/bunrarukenzi/SaringDNS/internal/querylog"
	"github.com/bunrarukenzi/SaringDNS/internal/render"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
	"github.com/bunrarukenzi/SaringDNS/internal/updater"
)

type fakeExec struct{ calls [][]string }

func (f *fakeExec) Run(ctx context.Context, n string, a ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{n}, a...))
	return nil, ctx.Err()
}

type tenv struct {
	ctx    context.Context // bila diisi, dipakai sebagai konteks request
	h      http.Handler
	cookie *http.Cookie
	csrf   string
	cfg    *config.Config
	path   string
	exec   *fakeExec
	dir    string
	st     *state.Store
	ms     *metrics.Store
	log    *querylog.Log
	sess   *auth.Sessions
	now    time.Time
}

func setup(t *testing.T) *tenv {
	t.Helper()
	dir := t.TempDir()
	c := &config.Config{}
	c.ISP.Name = "ISP Uji"
	c.Block.IPv4 = "192.0.2.1"
	c.Paths.DataDir = dir
	c.Paths.DnsdistConf = filepath.Join(dir, "dnsdist.conf")
	c.Paths.UnboundConf = filepath.Join(dir, "unbound.conf")
	c.Paths.UnboundLocalConf = filepath.Join(dir, "local.conf")
	cp := filepath.Join(dir, "saring.yaml")
	if err := c.Save(cp); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cp)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := state.Open(filepath.Join(dir, "state.json"))
	h, _ := auth.HashPassword("password-admin-123")
	st.Mutate(func(s *state.State) { s.PasswordHash = h })
	fe := &fakeExec{}
	sess := &auth.Sessions{Hash: func() string { return st.Get().PasswordHash }, Secret: []byte("s")}
	e := &tenv{cfg: cfg, path: cp, exec: fe, dir: dir, st: st, log: querylog.New(100), sess: sess, now: time.Now()}
	e.ms = metrics.NewStore(filepath.Join(dir, "metrics.bin"), func() time.Time { return e.now })
	e.h = NewDashboard(Deps{
		Cfg: cfg, CfgPath: cp, State: st, Log: e.log, Metrics: e.ms,
		Health: func() Health { return Health{Dnsdist: true, Unbound: true, DiskPct: 42} },
		Upd:    &updater.Updater{Cfg: cfg, State: st},
		Local:  &localdns.Manager{DataDir: dir, ConfPath: cfg.Paths.UnboundLocalConf, Exec: fe},
		Exec:   fe, Sessions: sess,
		Render: render.WriteConfigs,
	})
	render.PrepareData(dir)
	return e
}

func (e *tenv) req(method, path string, form url.Values) *httptest.ResponseRecorder {
	var r *http.Request
	if form != nil {
		if e.csrf != "" && form.Get("csrf") == "" {
			form.Set("csrf", e.csrf)
		}
		r = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.RemoteAddr = "10.0.0.5:1111"
	if e.ctx != nil {
		r = r.WithContext(e.ctx)
	}
	if e.cookie != nil {
		r.AddCookie(e.cookie)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *tenv) login(t *testing.T) {
	t.Helper()
	w := e.req("POST", "/login", url.Values{"password": {"password-admin-123"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login %d", w.Code)
	}
	e.cookie = w.Result().Cookies()[0]
	m := csrfRe.FindStringSubmatch(e.req("GET", "/", nil).Body.String())
	if m == nil {
		t.Fatal("no csrf token in page")
	}
	e.csrf = m[1]
}

func TestAnonRedirectAndCIDR(t *testing.T) {
	e := setup(t)
	if w := e.req("GET", "/", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Errorf("anon %d", w.Code)
	}
	r := httptest.NewRequest("GET", "/login", nil)
	r.RemoteAddr = "8.8.8.8:1"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Errorf("outside allow %d", w.Code)
	}
	if w := e.req("POST", "/login", url.Values{"password": {"salah-salah-salah"}}); w.Code != 401 || !strings.Contains(w.Body.String(), "password salah") {
		t.Errorf("bad login %d", w.Code)
	}
}

func TestStatusAndUpdate(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("GET", "/", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Update sekarang") || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("status %d", w.Code)
	}
	bad := url.Values{"csrf": {"x"}}
	if w := e.req("POST", "/update", bad); w.Code != 403 {
		t.Errorf("update without csrf %d", w.Code)
	}
	if w := e.req("GET", "/api/status", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"qps"`) {
		t.Errorf("api %d %s", w.Code, w.Body)
	}
}

func TestUpdateRunsInBackground(t *testing.T) {
	e := setup(t)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 50; i++ {
			fmt.Fprintf(w, "d%d.example\n", i)
		}
	}))
	defer src.Close()
	e.cfg.Update.SourceURL = src.URL
	e.cfg.Update.MinDomains = 10
	e.login(t)
	w := e.req("POST", "/update", url.Values{})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "msg=") {
		t.Fatalf("update %d %s", w.Code, w.Header().Get("Location"))
	}
	for i := 0; i < 1000 && e.st.Get().Update.ActiveCount != 50; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if e.st.Get().Update.ActiveCount != 50 {
		t.Fatal("background update did not finish")
	}
}

func TestCheckEscapes(t *testing.T) {
	e := setup(t)
	e.login(t)
	cdbstore.BuildAtomic(render.CDBFiles(e.dir).TrustPositif, "trustpositif", func(add func(string) error) error { return add("example.com") })
	w := e.req("GET", "/check?d=a.b.example.com", nil)
	if !strings.Contains(w.Body.String(), "diblokir") || !strings.Contains(w.Body.String(), "trustpositif") {
		t.Errorf("check body %s", w.Body)
	}
	w = e.req("GET", "/check?d="+url.QueryEscape("<script>alert(1)</script>"), nil)
	if strings.Contains(w.Body.String(), "<script>alert") {
		t.Error("unescaped input")
	}
}

func TestListsManage(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("POST", "/lists/whitelist", url.Values{"action": {"add"}, "entry": {"*.A.com"}})
	if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "err=") {
		t.Fatalf("add %d %s", w.Code, w.Header().Get("Location"))
	}
	if !strings.Contains(e.req("GET", "/lists/whitelist", nil).Body.String(), "*.a.com") {
		t.Error("entry not listed")
	}
	if !strings.Contains(e.req("GET", "/check?d=x.a.com", nil).Body.String(), "whitelist") {
		t.Error("check not whitelist")
	}
	if w := e.req("POST", "/lists/evil", url.Values{"action": {"add"}, "entry": {"a.com"}}); w.Code != 404 {
		t.Errorf("unknown kind %d", w.Code)
	}
}

func TestLocalRejectsBadIP(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("POST", "/local", url.Values{"action": {"add"}, "name": {"r.lan"}, "type": {"A"}, "value": {"999.1.1.1"}})
	if !strings.Contains(w.Header().Get("Location"), "err=") || len(e.exec.calls) != 0 {
		t.Errorf("bad ip accepted: %s %v", w.Header().Get("Location"), e.exec.calls)
	}
}

func TestACL(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("POST", "/acl", url.Values{"acl": {"10.0.0.0/8\n10.0.0.0/33"}})
	if !strings.Contains(w.Header().Get("Location"), "err=") || len(e.exec.calls) != 0 {
		t.Errorf("bad cidr accepted")
	}
	if l, _ := config.Load(e.path); len(l.ACL) != len(config.DefaultACL) {
		t.Error("yaml changed on invalid input")
	}
	w = e.req("POST", "/acl", url.Values{"acl": {"10.0.0.0/8\n2001:db8::/32"}})
	if strings.Contains(w.Header().Get("Location"), "err=") {
		t.Fatalf("valid acl rejected: %s", w.Header().Get("Location"))
	}
	if l, _ := config.Load(e.path); len(l.ACL) != 2 {
		t.Errorf("yaml acl %v", l.ACL)
	}
	if len(e.exec.calls) != 1 || e.exec.calls[0][0] != "dnsdist" {
		t.Errorf("calls %v", e.exec.calls)
	}
}

func TestPasswordChange(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("POST", "/password", url.Values{"old": {"salah"}, "new": {"baru-panjang-12345"}, "new2": {"baru-panjang-12345"}})
	if !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Error("wrong old password accepted")
	}
	w = e.req("POST", "/password", url.Values{"old": {"password-admin-123"}, "new": {"baru-panjang-12345"}, "new2": {"baru-panjang-12345"}})
	if !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Fatalf("change %s", w.Header().Get("Location"))
	}
	if w := e.req("GET", "/", nil); w.Code != http.StatusSeeOther {
		t.Error("old session still valid")
	}
}

// Simpan ACL tidak boleh menimpa editan manual saring.yaml atau komentarnya.
func TestACLKeepsManualEdits(t *testing.T) {
	e := setup(t)
	e.login(t)
	b, _ := os.ReadFile(e.path)
	edited := "# catatan operator\n" + strings.Replace(string(b), "ISP Uji", "ISP Baru", 1)
	if err := os.WriteFile(e.path, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	w := e.req("POST", "/acl", url.Values{"acl": {"10.0.0.0/8"}})
	if strings.Contains(w.Header().Get("Location"), "err=") {
		t.Fatalf("acl: %s", w.Header().Get("Location"))
	}
	after, _ := os.ReadFile(e.path)
	if !strings.Contains(string(after), "# catatan operator") || !strings.Contains(string(after), "ISP Baru") {
		t.Errorf("manual edit lost:\n%s", after)
	}
	l, err := config.Load(e.path)
	if err != nil || len(l.ACL) != 1 || l.ACL[0] != "10.0.0.0/8" || l.ISP.Name != "ISP Baru" {
		t.Errorf("reloaded %v %+v", err, l)
	}
	conf, _ := os.ReadFile(e.cfg.Paths.DnsdistConf)
	if !strings.Contains(string(conf), "10.0.0.0/8") {
		t.Error("dnsdist.conf not rendered with new ACL")
	}
}
