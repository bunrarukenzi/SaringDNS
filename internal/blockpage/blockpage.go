// Package blockpage menyajikan halaman "Situs ini diblokir" untuk semua Host.
package blockpage

import (
	_ "embed"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/auth"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

//go:embed page.html
var pageHTML string

var tmpl = template.Must(template.New("p").Parse(pageHTML))

const maxHost = 253

var jakarta = func() *time.Location {
	if l, err := time.LoadLocation("Asia/Jakarta"); err == nil {
		return l
	}
	return time.FixedZone("WIB", 7*3600)
}()

// NewBlockPage mengembalikan handler block page (status 200, no-store).
func NewBlockPage(cfg *config.Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/_saring/logo", func(w http.ResponseWriter, r *http.Request) {
		if cfg.ISP.LogoPath == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		http.ServeFile(w, r, cfg.ISP.LogoPath)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if len(host) > maxHost {
			host = host[:maxHost]
		}
		checkURL := safeURL(cfg.ISP.CheckURL)
		checkHost := checkURL
		if u, err := url.Parse(checkURL); err == nil && u.Host != "" {
			checkHost = u.Host
		}
		wa := strings.TrimSpace(cfg.ISP.ContactWA)
		waLink := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, wa)
		if strings.HasPrefix(waLink, "0") {
			waLink = "62" + waLink[1:]
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'")
		err := tmpl.Execute(w, map[string]any{
			"ISP": cfg.ISP.Name, "Logo": cfg.ISP.LogoPath != "", "Host": host,
			"CheckURL": template.URL(checkURL), "CheckHost": checkHost,
			"WA": wa, "WALink": waLink, "Email": cfg.ISP.ContactEmail,
			"Time": time.Now().In(jakarta).Format("02 Jan 2006 15:04:05 MST"), "ClientIP": auth.ClientIP(r),
		})
		if err != nil {
			log.Printf("blockpage: %v", err)
		}
	})
	return mux
}

// safeURL hanya meloloskan URL http(s).
func safeURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "https://trustpositif.komdigi.go.id"
	}
	return u.String()
}
