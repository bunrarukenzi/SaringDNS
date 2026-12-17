package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/acme"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

func errOf(w interface{ Header() http.Header }) string {
	u, _ := url.Parse(w.Header().Get("Location"))
	return u.Query().Get("err")
}

func TestSafeSearchPageRenders(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("GET", "/safesearch", nil)
	b := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("code %d", w.Code)
	}
	for _, s := range []string{`name="subnets"`, `value="youtube"`, "Moderat", `href="/safesearch"`, `aria-current="page"`} {
		if !strings.Contains(b, s) {
			t.Errorf("missing %s", s)
		}
	}
}

func TestSafeSearchPostApplies(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("POST", "/safesearch", url.Values{"services": {"google"}, "youtube_mode": {"strict"}, "subnets": {"10.1.0.0/16\n# kantor\n"}})
	if w.Code != http.StatusSeeOther || errOf(w) != "" {
		t.Fatalf("%d err=%q", w.Code, errOf(w))
	}
	l, _ := config.Load(e.path)
	if len(l.SafeSearch.Subnets) != 1 || l.SafeSearch.Subnets[0] != "10.1.0.0/16" || l.SafeSearch.YouTubeMode != "strict" || len(l.SafeSearch.Services) != 1 {
		t.Errorf("saved %+v", l.SafeSearch)
	}
	found := false
	for _, c := range e.exec.calls {
		found = found || (c[0] == "dnsdist" && strings.Contains(strings.Join(c, " "), `saringSafeClients:addMask("10.1.0.0/16")`))
	}
	if !found {
		t.Errorf("not applied: %v", e.exec.calls)
	}
	if !strings.Contains(e.req("GET", "/safesearch", nil).Body.String(), "10.1.0.0/16") {
		t.Error("page does not show saved subnet")
	}
}

func TestSafeSearchPostRejectsOutsideACL(t *testing.T) {
	e := setup(t)
	e.login(t)
	before, _ := os.ReadFile(e.path)
	w := e.req("POST", "/safesearch", url.Values{"services": {"google"}, "youtube_mode": {"moderate"}, "subnets": {"8.8.8.0/24"}})
	if !strings.Contains(errOf(w), "di luar ACL") {
		t.Errorf("err=%q", errOf(w))
	}
	after, _ := os.ReadFile(e.path)
	if string(before) != string(after) || len(e.exec.calls) != 0 {
		t.Error("changed on invalid input")
	}
}

func TestSafeSearchAllClientsNeedsConfirm(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("POST", "/safesearch", url.Values{"services": {"google"}, "youtube_mode": {"moderate"}, "all_clients": {"1"}})
	if errOf(w) == "" {
		t.Error("all clients accepted without confirmation")
	}
	if l, _ := config.Load(e.path); l.SafeSearch.AllClients {
		t.Error("saved")
	}
	w = e.req("POST", "/safesearch", url.Values{"services": {"google"}, "youtube_mode": {"moderate"}, "all_clients": {"1"}, "confirm_all": {"ya"}})
	if l, _ := config.Load(e.path); errOf(w) != "" || !l.SafeSearch.AllClients {
		t.Errorf("confirmed all clients not saved: %q", errOf(w))
	}
}

func TestSafeSearchPostNeedsCSRF(t *testing.T) {
	e := setup(t)
	e.login(t)
	if w := e.req("POST", "/safesearch", url.Values{"csrf": {"x"}, "subnets": {"10.1.0.0/16"}}); w.Code != 403 {
		t.Errorf("code %d", w.Code)
	}
}

func TestCheckShowsSafeSearch(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.cfg.SafeSearch.Subnets = []string{"10.1.0.0/16"}
	e.cfg.SafeSearch.Services = []string{"google"}
	b := e.req("GET", "/check?d=www.google.com&ip=10.1.2.3", nil).Body.String()
	if !strings.Contains(b, "SafeSearch") || !strings.Contains(b, "forcesafesearch.google.com") {
		t.Errorf("no safesearch result:\n%s", b)
	}
	if strings.Contains(e.req("GET", "/check?d=www.google.com&ip=10.9.9.9", nil).Body.String(), "forcesafesearch") {
		t.Error("shown for client outside subnet")
	}
	if !strings.Contains(e.req("GET", "/check?d=www.google.com&ip=abc", nil).Body.String(), "IP klien tidak sah") {
		t.Error("bad ip not reported")
	}
}

func TestSummaryDNSSECEnabled(t *testing.T) {
	e := setup(t)
	e.login(t)
	if b := e.req("GET", "/api/summary", nil).Body.String(); !strings.Contains(b, `"dnssec":{"enabled":true}`) {
		t.Errorf("on: %s", b)
	}
	f := false
	e.cfg.DNSSEC.Enabled = &f
	if b := e.req("GET", "/api/summary", nil).Body.String(); !strings.Contains(b, `"dnssec":{"enabled":false}`) {
		t.Errorf("off: %s", b)
	}
	if b := e.req("GET", "/", nil).Body.String(); !strings.Contains(b, `id="k-dnssec"`) {
		t.Error("no DNSSEC card")
	}
}

func TestEncryptedPageOff(t *testing.T) {
	e := setup(t)
	e.login(t)
	w := e.req("GET", "/encrypted", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "encrypted.hostname") || !strings.Contains(w.Body.String(), `href="/encrypted"`) {
		t.Errorf("%d", w.Code)
	}
}

func TestEncryptedPageStatus(t *testing.T) {
	e := setup(t)
	at := time.Date(2027, 3, 17, 8, 0, 0, 0, time.UTC)
	e.h = NewDashboard(Deps{Cfg: e.cfg, CfgPath: e.path, State: e.st, Log: e.log, Sessions: e.sess, Exec: e.exec,
		Encrypted: func() acme.Status { return acme.Status{Host: "dns.example.id", NotAfter: at, LastError: "timeout"} }})
	e.login(t)
	b := e.req("GET", "/encrypted", nil).Body.String()
	for _, w := range []string{"https://dns.example.id/dns-query", "timeout", `datetime="2027-03-17T08:00:00Z"`} {
		if !strings.Contains(b, w) {
			t.Errorf("missing %s", w)
		}
	}
}

func TestSafeSearchApplySurvivesClientDisconnect(t *testing.T) {
	e := setup(t)
	e.login(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.ctx = ctx
	w := e.req("POST", "/safesearch", url.Values{"services": {"google"}, "youtube_mode": {"moderate"}, "subnets": {"10.1.0.0/16"}})
	if errOf(w) != "" {
		t.Fatalf("apply aborted by client disconnect: %q", errOf(w))
	}
	if l, _ := config.Load(e.path); len(l.SafeSearch.Subnets) != 1 {
		t.Errorf("saved %+v", l.SafeSearch)
	}
}
