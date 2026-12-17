package render

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

var update = flag.Bool("update", false, "tulis ulang file golden")

func cfgFor(mode string) *config.Config {
	c := &config.Config{}
	c.ISP.Name = "ISP Uji"
	c.Block.Mode = mode
	switch mode {
	case "page":
		c.Block.IPv4, c.Block.IPv6 = "192.0.2.10", "2001:db8::10"
	case "external":
		c.Block.ExternalCNAME = "landing.example.id"
	}
	c.ACL = []string{"10.0.0.0/8", "2001:db8::/32"}
	c.Tuning.DnsdistThreads = 2
	return c
}

func load(c *config.Config) *config.Config {
	p := filepath.Join(os.TempDir(), "x.yaml")
	_ = c.Save(p)
	l, err := config.Load(p)
	if err != nil {
		panic(err)
	}
	return l
}

var sec = Secrets{ConsoleKey: "Y29uc29sZWtleQ==", WebAPIKey: "apikey"}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		os.WriteFile(p, got, 0o644)
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(got) {
		t.Errorf("%s berbeda dari golden:\n%s", name, got)
	}
}

func TestDnsdistGolden(t *testing.T) {
	for _, mode := range []string{"page", "external", "nxdomain"} {
		t.Run(mode, func(t *testing.T) {
			b, err := Dnsdist(load(cfgFor(mode)), sec, nil)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, "dnsdist-"+mode+".conf", b)
		})
	}
}

func TestDnsdistRules(t *testing.T) {
	b, _ := Dnsdist(load(cfgFor("page")), sec, nil)
	s := string(b)
	for _, must := range []string{
		`setACL({ "10.0.0.0/8", "2001:db8::/32", "127.0.0.0/8", "::1/128" })`,
		`KeyValueLookupKeySuffix(1, false)`,
		`KeyValueLookupKeyQName(false)`,
		`SpoofAction({"192.0.2.10"}`,
		`SpoofAction({"2001:db8::10"}`,
		`NegativeAndSOAAction(false`,
		`addSelfAnsweredResponseAction(`,
		`MaxQPSIPRule(500)`,
	} {
		if !strings.Contains(s, must) {
			t.Errorf("missing %q", must)
		}
	}
	if strings.Index(s, "AllowAction()") > strings.Index(s, `SetTagAction("list", "custom")`) {
		t.Error("whitelist must come before blocklist")
	}
}

func TestDnsdistNoIPv6BlocksAAAAWithNodata(t *testing.T) {
	c := cfgFor("page")
	c.Block.IPv6 = ""
	b, _ := Dnsdist(load(c), sec, nil)
	if strings.Contains(string(b), "DNSQType.AAAA)}), SpoofAction") {
		t.Error("AAAA spoof without ipv6")
	}
}

func TestDnsdistRejectsInvalid(t *testing.T) {
	c := load(cfgFor("page"))
	c.ACL = append(c.ACL, `10.0.0.0/8"}) os.execute("x`)
	if _, err := Dnsdist(c, sec, nil); err == nil {
		t.Error("invalid CIDR rendered")
	}
	if _, err := Dnsdist(load(cfgFor("page")), Secrets{}, nil); err == nil {
		t.Error("empty secrets rendered")
	}
}

func TestLuaString(t *testing.T) {
	if got := luaString("a\"b\\c\n"); got != `"a\"b\\c\010"` {
		t.Errorf("got %s", got)
	}
}

func TestUnboundGolden(t *testing.T) {
	b, err := Unbound(load(cfgFor("page")))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "unbound.conf", b)
}
