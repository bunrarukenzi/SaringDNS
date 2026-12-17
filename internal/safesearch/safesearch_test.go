package safesearch

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

func has(rs []Rewrite, name, target string) bool {
	for _, r := range rs {
		if r.Name == name && r.Target == target {
			return true
		}
	}
	return false
}

func TestRewritesGoogle(t *testing.T) {
	rs := Rewrites("google", "moderate")
	if !has(rs, "google.com", "forcesafesearch.google.com") || !has(rs, "www.google.co.id", "forcesafesearch.google.com") {
		t.Errorf("missing google rewrites: %v", rs[:3])
	}
	if len(rs) < 300 {
		t.Errorf("only %d google rewrites", len(rs))
	}
}

func TestRewritesYouTubeModes(t *testing.T) {
	if !has(Rewrites("youtube", "moderate"), "www.youtube.com", "restrictmoderate.youtube.com") {
		t.Error("moderate")
	}
	s := Rewrites("youtube", "strict")
	if !has(s, "www.youtube.com", "restrict.youtube.com") || !has(s, "m.youtube.com", "restrict.youtube.com") {
		t.Error("strict")
	}
}

func TestAllSortedAndComplete(t *testing.T) {
	a := All("moderate")
	for i := 1; i < len(a); i++ {
		if a[i-1].Name >= a[i].Name {
			t.Fatalf("not sorted/unique at %q %q", a[i-1].Name, a[i].Name)
		}
	}
	if !has(a, "www.bing.com", "strict.bing.com") || !has(a, "duckduckgo.com", "safe.duckduckgo.com") {
		t.Error("bing/ddg missing")
	}
}

func TestNamesOnlyEnabled(t *testing.T) {
	if got := Names([]string{"bing"}); !reflect.DeepEqual(got, []string{"www.bing.com"}) {
		t.Errorf("got %v", got)
	}
}

func TestLookup(t *testing.T) {
	ss := config.SafeSearch{Services: []string{"google", "youtube"}, YouTubeMode: "moderate", Subnets: []string{"10.1.0.0/16"}}
	cases := []struct {
		ip, name, want string
		ok             bool
	}{
		{"10.1.2.3", "WWW.Google.co.id.", "forcesafesearch.google.com", true},
		{"10.2.0.1", "www.google.com", "", false},
		{"10.1.2.3", "mail.google.com", "", false},
		{"10.1.2.3", "www.bing.com", "", false},
	}
	for _, c := range cases {
		got, ok := Lookup(ss, netip.MustParseAddr(c.ip), c.name)
		if got != c.want || ok != c.ok {
			t.Errorf("%s %s: %q %v", c.ip, c.name, got, ok)
		}
	}
	ss.AllClients = true
	if got, ok := Lookup(ss, netip.MustParseAddr("192.0.2.1"), "www.youtube.com"); !ok || got != "restrictmoderate.youtube.com" {
		t.Errorf("all clients: %q %v", got, ok)
	}
}
