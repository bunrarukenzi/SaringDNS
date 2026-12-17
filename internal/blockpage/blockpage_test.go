package blockpage

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

func cfg() *config.Config {
	c := &config.Config{}
	c.ISP.Name = "ISP Uji"
	c.ISP.ContactWA = "0812-3456-7890"
	c.ISP.ContactEmail = "cs@contoh.id"
	c.ISP.CheckURL = "https://trustpositif.komdigi.go.id"
	return c
}

func get(t *testing.T, c *config.Config, host string) (string, *httptest.ResponseRecorder) {
	r := httptest.NewRequest("GET", "/apa/saja?x=1", nil)
	r.Host = host
	r.RemoteAddr = "100.64.1.2:5555"
	w := httptest.NewRecorder()
	NewBlockPage(c).ServeHTTP(w, r)
	return w.Body.String(), w
}

func TestContent(t *testing.T) {
	body, w := get(t, cfg(), "judi.example:80")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("code %d headers %v", w.Code, w.Header())
	}
	for _, must := range []string{"Situs ini diblokir", "judi.example", "ISP Uji", "https://wa.me/6281234567890", "cs@contoh.id", "trustpositif.komdigi.go.id", "100.64.1.2"} {
		if !strings.Contains(body, must) {
			t.Errorf("missing %q", must)
		}
	}
}

func TestHostEscapedAndTruncated(t *testing.T) {
	body, _ := get(t, cfg(), "<script>x</script>.com")
	if strings.Contains(body, "<script>x") {
		t.Error("host not escaped")
	}
	long := strings.Repeat("a", 500)
	body, _ = get(t, cfg(), long)
	if strings.Contains(body, strings.Repeat("a", 254)) || !strings.Contains(body, strings.Repeat("a", 253)) {
		t.Error("host not truncated to 253")
	}
}

func TestBadCheckURL(t *testing.T) {
	c := cfg()
	c.ISP.CheckURL = "javascript:alert(1)"
	body, _ := get(t, c, "a.com")
	if strings.Contains(body, "javascript:") {
		t.Error("javascript URL rendered")
	}
}

func TestNoLogo(t *testing.T) {
	w := httptest.NewRecorder()
	NewBlockPage(cfg()).ServeHTTP(w, httptest.NewRequest("GET", "/_saring/logo", nil))
	if w.Code != 404 {
		t.Errorf("logo %d", w.Code)
	}
}
