package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHashVerify(t *testing.T) {
	h, err := HashPassword("rahasia-panjang-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Errorf("format %s", h)
	}
	if !VerifyPassword(h, "rahasia-panjang-1") || VerifyPassword(h, "rahasia-panjang-2") {
		t.Error("verify wrong")
	}
	for _, bad := range []string{"", "x", "$argon2id$v=19$m=1,t=1,p=1$!!$!!", "$bcrypt$...", "$argon2id$v=19$m=999999999,t=1,p=1$YQ$YQ"} {
		if VerifyPassword(bad, "rahasia-panjang-1") {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := HashPassword("pendek"); err != ErrShortPass {
		t.Errorf("short err %v", err)
	}
	if len(RandomPassword()) != 20 {
		t.Error("random length")
	}
}

type env struct {
	s   *Sessions
	now time.Time
	h   http.Handler
}

func newEnv(t *testing.T) *env {
	h, _ := HashPassword("password-benar-123")
	e := &env{now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	e.s = &Sessions{Hash: func() string { return h }, Secret: []byte("k"), Now: func() time.Time { return e.now }}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if err := e.s.Login(w, r, r.PostFormValue("password")); err != nil {
			http.Error(w, err.Error(), 401)
		}
	})
	mux.Handle("/", e.s.Require(e.s.CheckCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok " + e.s.CSRFToken(r)))
	}))))
	e.h = mux
	return e
}

func (e *env) do(method, path string, form url.Values, cookie *http.Cookie, ip string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if ip != "" {
		r.RemoteAddr = ip + ":1234"
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func login(t *testing.T, e *env) *http.Cookie {
	w := e.do("POST", "/login", url.Values{"password": {"password-benar-123"}}, nil, "10.0.0.5")
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie flags %+v", c)
	}
	return c
}

func TestLoginFlow(t *testing.T) {
	e := newEnv(t)
	if w := e.do("GET", "/", nil, nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Errorf("anon get %d", w.Code)
	}
	if w := e.do("GET", "/api/status", nil, nil, ""); w.Code != 401 {
		t.Errorf("anon api %d", w.Code)
	}
	c := login(t, e)
	w := e.do("GET", "/", nil, c, "")
	if w.Code != 200 {
		t.Fatalf("authed get %d", w.Code)
	}
	tok := strings.TrimPrefix(w.Body.String(), "ok ")
	if w := e.do("POST", "/x", url.Values{}, c, ""); w.Code != 403 {
		t.Errorf("post without csrf %d", w.Code)
	}
	if w := e.do("POST", "/x", url.Values{"csrf": {"salah"}}, c, ""); w.Code != 403 {
		t.Errorf("post bad csrf %d", w.Code)
	}
	if w := e.do("POST", "/x", url.Values{"csrf": {tok}}, c, ""); w.Code != 200 {
		t.Errorf("post good csrf %d", w.Code)
	}
	e.now = e.now.Add(13 * time.Hour)
	if w := e.do("GET", "/", nil, c, ""); w.Code != http.StatusSeeOther {
		t.Errorf("expired session %d", w.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 5; i++ {
		e.do("POST", "/login", url.Values{"password": {"salah-salah-salah"}}, nil, "10.0.0.9")
	}
	w := e.do("POST", "/login", url.Values{"password": {"password-benar-123"}}, nil, "10.0.0.9")
	if !strings.Contains(w.Body.String(), ErrTooMany.Error()) {
		t.Errorf("6th attempt %d %s", w.Code, w.Body)
	}
	if w := e.do("POST", "/login", url.Values{"password": {"password-benar-123"}}, nil, "10.0.0.10"); w.Code != 200 {
		t.Errorf("other IP blocked %d", w.Code)
	}
	e.now = e.now.Add(16 * time.Minute)
	if w := e.do("POST", "/login", url.Values{"password": {"password-benar-123"}}, nil, "10.0.0.9"); w.Code != 200 {
		t.Errorf("after window %d", w.Code)
	}
}

func TestLogoutAll(t *testing.T) {
	e := newEnv(t)
	c := login(t, e)
	e.s.LogoutAll()
	if w := e.do("GET", "/", nil, c, ""); w.Code != http.StatusSeeOther {
		t.Errorf("session survived LogoutAll")
	}
}

func TestAllowCIDR(t *testing.T) {
	h := AllowCIDR([]string{"10.0.0.0/8", "fd00::/8"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for ip, want := range map[string]int{"10.1.2.3:5": 200, "8.8.8.8:5": 403, "[fd00::1]:5": 200, "[::ffff:10.0.0.1]:5": 200, "garbage": 403} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = ip
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s -> %d want %d", ip, w.Code, want)
		}
	}
}

func TestLoginConcurrentAttemptsLimited(t *testing.T) {
	h, _ := HashPassword("password-benar-123")
	s := &Sessions{Hash: func() string { return h }, Secret: []byte("k")}
	var wg sync.WaitGroup
	var wrong, many atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("POST", "/login", nil)
			r.RemoteAddr = "100.64.0.9:1000"
			switch s.Login(httptest.NewRecorder(), r, "salah-salah-salah") {
			case ErrWrongPass:
				wrong.Add(1)
			case ErrTooMany:
				many.Add(1)
			}
		}()
	}
	wg.Wait()
	if wrong.Load() > int32(maxFails) || wrong.Load()+many.Load() != 20 {
		t.Errorf("wrong=%d tooMany=%d, max wrong %d", wrong.Load(), many.Load(), maxFails)
	}
}

func TestArgonConcurrencyBounded(t *testing.T) {
	var cur, peak atomic.Int32
	old := verifyPassword
	verifyPassword = func(string, string) bool {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		cur.Add(-1)
		return false
	}
	defer func() { verifyPassword = old }()
	s := &Sessions{Hash: func() string { return "x" }, Secret: []byte("k")}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := httptest.NewRequest("POST", "/login", nil)
			r.RemoteAddr = fmt.Sprintf("100.64.1.%d:1", i)
			s.Login(httptest.NewRecorder(), r, "apa-saja-123456")
		}(i)
	}
	wg.Wait()
	if peak.Load() > maxVerify {
		t.Errorf("peak concurrent verify %d > %d", peak.Load(), maxVerify)
	}
}

func TestValid(t *testing.T) {
	e := newEnv(t)
	c := login(t, e)
	r := httptest.NewRequest("GET", "/", nil)
	if e.s.Valid(r) {
		t.Error("no cookie valid")
	}
	r.AddCookie(c)
	if !e.s.Valid(r) {
		t.Error("cookie not valid")
	}
	e.s.LogoutAll()
	if e.s.Valid(r) {
		t.Error("valid after LogoutAll")
	}
}
