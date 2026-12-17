package web

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/metrics"
	"github.com/bunrarukenzi/SaringDNS/internal/querylog"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
)

func TestMetricsAPIRequiresLogin(t *testing.T) {
	e := setup(t)
	for _, p := range []string{"/api/metrics?range=1h", "/api/summary", "/api/stream"} {
		if w := e.req("GET", p, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%s anon %d", p, w.Code)
		}
	}
}

func TestMetricsAPIShape(t *testing.T) {
	e := setup(t)
	e.login(t)
	base := e.now.Truncate(10 * time.Second)
	e.ms.Add(metrics.Point{T: base.Add(-30 * time.Second).Unix(), Valid: true, QPS: 12, CachePct: 50, LatAvgMs: 2, LatP95Ms: 4, CPU: 1, RAM: 2, BlockedTP: 3})
	w := e.req("GET", "/api/metrics?range=1h&bars=24", nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var got struct {
		Step int        `json:"step"`
		T    []int64    `json:"t"`
		QPS  []*float64 `json:"qps"`
		Bars struct {
			T      []int64   `json:"t"`
			TP     []float64 `json:"tp"`
			Custom []float64 `json:"custom"`
		} `json:"bars"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.T) != 360 || len(got.QPS) != 360 || got.Step != 10 {
		t.Fatalf("len %d step %d", len(got.T), got.Step)
	}
	nulls, vals := 0, 0
	for _, v := range got.QPS {
		if v == nil {
			nulls++
		} else if *v == 12 {
			vals++
		}
	}
	if vals != 1 || nulls != 359 {
		t.Errorf("vals %d nulls %d", vals, nulls)
	}
	if len(got.Bars.T) != 24 || len(got.Bars.TP) != 24 {
		t.Errorf("bars %d", len(got.Bars.T))
	}
}

func TestMetricsAPIBadRange(t *testing.T) {
	e := setup(t)
	e.login(t)
	for _, p := range []string{"/api/metrics?range=2y", "/api/metrics?range=1h&bars=0", "/api/metrics?range=1h&bars=999"} {
		if w := e.req("GET", p, nil); w.Code != 400 {
			t.Errorf("%s %d", p, w.Code)
		}
	}
}

func TestSummaryShape(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.log.Add(querylog.Entry{Name: "judi.example", List: "trustpositif", Client: netip.MustParseAddr("100.64.0.1")})
	w := e.req("GET", "/api/summary", nil)
	var got map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("%d %v", w.Code, err)
	}
	for _, k := range []string{"qps", "blocked_pct", "cache_pct", "lat_ms", "health", "tp", "top_blocked", "top_clients", "since"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if !strings.Contains(string(got["top_blocked"]), `"key":"judi.example"`) || !strings.Contains(string(got["health"]), `"disk_pct":42`) {
		t.Errorf("top %s health %s", got["top_blocked"], got["health"])
	}
	for _, k := range []string{"active", "prev", "last_success", "next_update", "pending", "ps_rejected"} {
		if !strings.Contains(string(got["tp"]), `"`+k+`"`) {
			t.Errorf("tp missing %s: %s", k, got["tp"])
		}
	}
}

// stream membuka /api/stream lewat server HTTP sungguhan.
func (e *tenv) stream(t *testing.T, srv *httptest.Server, q string) (*http.Response, error) {
	t.Helper()
	r, _ := http.NewRequest("GET", srv.URL+"/api/stream"+q, nil)
	r.AddCookie(e.cookie)
	return srv.Client().Do(r)
}

func readEvents(resp *http.Response, kind string, d time.Duration) []string {
	var mu sync.Mutex
	var out []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(resp.Body)
		ev := ""
		for sc.Scan() {
			l := sc.Text()
			if strings.HasPrefix(l, "event: ") {
				ev = strings.TrimPrefix(l, "event: ")
			} else if strings.HasPrefix(l, "data: ") && ev == kind {
				mu.Lock()
				out = append(out, strings.TrimPrefix(l, "data: "))
				mu.Unlock()
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(d):
		resp.Body.Close()
		<-done
	}
	mu.Lock()
	defer mu.Unlock()
	return out
}

func TestStreamFilterAndRate(t *testing.T) {
	e := setup(t)
	e.login(t)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	resp, err := e.stream(t, srv, "?only=blocked")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", err, resp)
	}
	if resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Errorf("headers %v", resp.Header)
	}
	time.Sleep(100 * time.Millisecond) // tunggu langganan aktif
	for i := 0; i < 100; i++ {
		l := ""
		if i%2 == 0 {
			l = "trustpositif"
		}
		e.log.Add(querylog.Entry{Name: "<b>x.example", List: l, Client: netip.MustParseAddr("10.0.0.1")})
	}
	got := readEvents(resp, "query", 1500*time.Millisecond)
	if len(got) == 0 || len(got) > 40 {
		t.Fatalf("got %d events (want 1..40 in 1.5 s)", len(got))
	}
	for _, d := range got {
		var q map[string]any
		if err := json.Unmarshal([]byte(d), &q); err != nil || q["list"] != "trustpositif" || q["name"] != "<b>x.example" {
			t.Errorf("event %s", d)
		}
	}
}

func TestStreamMaxConnections(t *testing.T) {
	e := setup(t)
	e.login(t)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	var open []*http.Response
	defer func() {
		for _, r := range open {
			r.Body.Close()
		}
	}()
	for i := 0; i < 10; i++ {
		r, err := e.stream(t, srv, "")
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("conn %d: %v %v", i, err, r)
		}
		open = append(open, r)
	}
	r, err := e.stream(t, srv, "")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("11th conn %d", r.StatusCode)
	}
}

func TestStreamClosesOnLogout(t *testing.T) {
	e := setup(t)
	e.login(t)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/stream", nil)
	r.AddCookie(e.cookie)
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	time.Sleep(100 * time.Millisecond)
	e.sess.LogoutAll()
	start := time.Now()
	buf := make([]byte, 4096)
	for {
		if _, err := resp.Body.Read(buf); err != nil {
			break
		}
	}
	if d := time.Since(start); d > 6500*time.Millisecond {
		t.Errorf("stream lived %v after logout", d)
	}
}

var inlineStyle = regexp.MustCompile(`(?i)\sstyle\s*=`)
var inlineScript = regexp.MustCompile(`(?i)<script(?:\s+[^>]*)?>`)

func TestLayoutNoInlineStyleOrScript(t *testing.T) {
	e := setup(t)
	pages := []string{"/login"}
	e.login(t)
	pages = append(pages, "/", "/logs", "/check", "/check?d=example.com", "/lists/whitelist", "/lists/custom", "/local", "/acl", "/password")
	for _, p := range pages {
		w := e.req("GET", p, nil)
		if w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
			continue
		}
		b := w.Body.String()
		if inlineStyle.MatchString(b) {
			t.Errorf("%s: inline style", p)
		}
		for _, tag := range inlineScript.FindAllString(b, -1) {
			if !strings.Contains(tag, "src=") {
				t.Errorf("%s: inline script %s", p, tag)
			}
		}
	}
	if b := e.req("GET", "/", nil).Body.String(); !strings.Contains(b, `class="nav on" href="/" aria-current="page"`) || !strings.Contains(b, `href="/trustpositif"`) || !strings.Contains(b, `id="health"`) {
		t.Errorf("sidebar missing: %s", b)
	}
}

func TestStaticAssetsServed(t *testing.T) {
	e := setup(t)
	for p, ct := range map[string]string{"/static/uplot.min.js": "javascript", "/static/uplot.min.css": "text/css", "/static/app.css": "text/css"} {
		w := e.req("GET", p, nil)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), ct) || w.Body.Len() < 500 {
			t.Errorf("%s: %d %q %d", p, w.Code, w.Header().Get("Content-Type"), w.Body.Len())
		}
	}
}

func TestStatusPageHasChartsAndCSRF(t *testing.T) {
	e := setup(t)
	e.login(t)
	b := e.req("GET", "/", nil).Body.String()
	for _, want := range []string{
		`id="ch-traffic"`, `id="ch-blocked"`, `id="ch-latency"`, `id="ch-resource"`,
		`data-range="15m"`, `data-range="7d"`, `id="feed"`, `id="top-blocked"`, `id="top-clients"`,
		`sejak saring jalan`, `action="/update"`, `name="csrf" value="` + e.csrf + `"`,
		`<script src="/static/charts.js"></script>`, `href="/trustpositif"`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("status page missing %s", want)
		}
	}
	if i, j := strings.Index(b, "<h1"), strings.Index(b, "<h2"); i < 0 || j < i {
		t.Error("heading order: h1 must come before h2")
	}
}

func TestFeedRendersTextOnly(t *testing.T) {
	for _, f := range []string{"static/app.js", "static/charts.js"} {
		b, err := staticFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", f, bad)
			}
		}
	}
}

func TestFormatNum(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1.000", 10472018: "10.472.018", -1284: "-1.284"} {
		if got := formatNum(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
}

func TestTrustPositifHistoryPage(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.st.Mutate(func(s *state.State) {
		s.Update.ActiveCount, s.Update.PrevCount = 10472018, 10470734
		s.Update.PendingCount, s.Update.PendingReason = 5000, "jumlah domain turun"
		s.Update.AddHistory(state.UpdateRecord{At: time.Now(), Result: "ok", Count: 10472018})
		s.Update.AddHistory(state.UpdateRecord{At: time.Now(), Result: "rejected", Count: 5000, Message: "<script>x</script>"})
	})
	b := e.req("GET", "/trustpositif", nil).Body.String()
	for _, want := range []string{"Riwayat update", "10.472.018", "+1.284", "Berhasil", "Ditolak", "&lt;script&gt;x&lt;/script&gt;", `action="/update/accept"`, `action="/update"`, `class="nav on" href="/trustpositif"`} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	if w := e.req("POST", "/update/accept", url.Values{}); !strings.HasPrefix(w.Header().Get("Location"), "/trustpositif") {
		t.Errorf("accept redirect %s", w.Header().Get("Location"))
	}
}

func TestBlockpageInfoPage(t *testing.T) {
	e := setup(t)
	e.login(t)
	b := e.req("GET", "/blockpage", nil).Body.String()
	for _, want := range []string{"Halaman blokir", "192.0.2.1", `href="http://192.0.2.1/"`, `class="nav on" href="/blockpage"`} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestLogsServerFilter(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.log.Add(querylog.Entry{Time: time.Now(), Name: "judi.example", List: "trustpositif", Client: netip.MustParseAddr("100.64.1.2")})
	e.log.Add(querylog.Entry{Time: time.Now(), Name: "berita.example", Client: netip.MustParseAddr("100.64.1.2")})
	e.log.Add(querylog.Entry{Time: time.Now(), Name: "judi-lain.example", List: "custom", Client: netip.MustParseAddr("10.9.9.9")})
	b := e.req("GET", "/logs?only=blocked&client=100.64.&q=JUDI", nil).Body.String()
	if !strings.Contains(b, `id="logfeed"`) || !strings.Contains(b, `<option value="blocked" selected>`) {
		t.Fatal("live table or selected filter missing")
	}
	feed := b[strings.Index(b, `id="logfeed"`):]
	feed = feed[:strings.Index(feed, "</tbody>")]
	if !strings.Contains(feed, "judi.example") || strings.Contains(feed, "berita.example") || strings.Contains(feed, "judi-lain.example") {
		t.Errorf("filter wrong: %s", feed)
	}
}

func TestServerTimesAreLocalizable(t *testing.T) {
	e := setup(t)
	e.login(t)
	at := time.Date(2026, 12, 16, 14, 42, 0, 0, time.UTC)
	e.st.Mutate(func(s *state.State) {
		s.Update.LastSuccess, s.Update.LastAttempt = at, at
		s.Update.AddHistory(state.UpdateRecord{At: at, Result: "ok", Count: 1})
	})
	e.log.Add(querylog.Entry{Time: at, Name: "x.example"})
	for _, p := range []string{"/trustpositif", "/", "/logs"} {
		b := e.req("GET", p, nil).Body.String()
		if !strings.Contains(b, `<time datetime="2026-12-16T14:42:00Z"`) {
			t.Errorf("%s: no <time datetime>", p)
		}
		if strings.Contains(b, "Dec") {
			t.Errorf("%s: English month name", p)
		}
	}
}

// Server dashboard asli memakai ReadTimeout; stream tidak boleh terputus olehnya.
func TestStreamSurvivesServerReadTimeout(t *testing.T) {
	e := setup(t)
	e.login(t)
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.ReadTimeout = time.Second
	srv.StartTLS() // produksi: TLS, HTTP/1.1
	defer srv.Close()
	resp, err := e.stream(t, srv, "")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", err, resp)
	}
	got := readEvents(resp, "summary", summaryEvery+2*time.Second)
	if len(got) < 2 {
		t.Errorf("stream cut early: %d summary events", len(got))
	}
}

func TestSummaryMarksSampledEstimate(t *testing.T) {
	e := setup(t)
	e.login(t)
	if b := e.req("GET", "/", nil).Body.String(); strings.Contains(b, "perkiraan") {
		t.Error("sample_rate 1 must not say perkiraan")
	}
	e.cfg.Log.SampleRate = 10
	if b := e.req("GET", "/", nil).Body.String(); !strings.Contains(b, "perkiraan") {
		t.Error("sample_rate 10: blocked numbers must be marked perkiraan")
	}
}
