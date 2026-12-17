// Package safesearch menyimpan nama yang dibelokkan ke mode aman
// (SafeSearch paksa) dan mencocokkan query klien dengannya.
package safesearch

import (
	_ "embed"
	"net/netip"
	"slices"
	"strings"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

// Rewrite: Name dijawab sebagai CNAME ke Target (keduanya tanpa titik akhir).
type Rewrite struct{ Name, Target string }

//go:embed google_domains.txt
var googleList string

var googleNames = func() []string {
	var out []string
	for _, l := range strings.Split(googleList, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		d := strings.TrimPrefix(strings.ToLower(l), ".")
		out = append(out, d, "www."+d)
	}
	return out
}()

var fixed = map[string][]string{
	"youtube":    {"www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"},
	"bing":       {"www.bing.com"},
	"duckduckgo": {"duckduckgo.com", "www.duckduckgo.com"},
}

func names(service string) []string {
	if service == "google" {
		return googleNames
	}
	return fixed[service]
}

func target(service, youtubeMode string) string {
	switch service {
	case "google":
		return "forcesafesearch.google.com"
	case "youtube":
		if youtubeMode == "strict" {
			return "restrict.youtube.com"
		}
		return "restrictmoderate.youtube.com"
	case "bing":
		return "strict.bing.com"
	case "duckduckgo":
		return "safe.duckduckgo.com"
	}
	return ""
}

// Rewrites mengembalikan pembelokan untuk satu layanan.
func Rewrites(service, youtubeMode string) []Rewrite {
	t := target(service, youtubeMode)
	var out []Rewrite
	for _, n := range names(service) {
		out = append(out, Rewrite{n, t})
	}
	return out
}

// All mengembalikan pembelokan semua layanan, urut nama.
func All(youtubeMode string) []Rewrite {
	var out []Rewrite
	for _, s := range config.SafeSearchServices {
		out = append(out, Rewrites(s, youtubeMode)...)
	}
	slices.SortFunc(out, func(a, b Rewrite) int { return strings.Compare(a.Name, b.Name) })
	return slices.CompactFunc(out, func(a, b Rewrite) bool { return a.Name == b.Name })
}

// Names mengembalikan nama milik layanan yang aktif, urut.
func Names(services []string) []string {
	var out []string
	for _, s := range services {
		out = append(out, names(s)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Lookup melaporkan ke mana name dibelokkan untuk klien ini, bila SafeSearch berlaku.
func Lookup(ss config.SafeSearch, client netip.Addr, name string) (string, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	covered := ss.AllClients
	for _, s := range ss.Subnets {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(client.Unmap()) {
			covered = true
		}
	}
	if !covered {
		return "", false
	}
	for _, s := range ss.Services {
		if slices.Contains(names(s), name) {
			return target(s, ss.YouTubeMode), true
		}
	}
	return "", false
}
