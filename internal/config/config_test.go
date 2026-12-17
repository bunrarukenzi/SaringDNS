package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "saring.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaults(t *testing.T) {
	p := writeYAML(t, "isp: {name: \"ISP Uji\"}\nblock: {ipv4: \"192.0.2.10\"}\n")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Update.Interval != 6*time.Hour {
		t.Errorf("interval = %v", c.Update.Interval)
	}
	if c.Update.MaxDropPercent != 30 {
		t.Errorf("maxdrop = %d", c.Update.MaxDropPercent)
	}
	if c.Update.MinDomains != 100000 {
		t.Errorf("mindomains = %d", c.Update.MinDomains)
	}
	if c.Block.Mode != "page" {
		t.Errorf("mode = %q", c.Block.Mode)
	}
	want := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fc00::/7"}
	if !reflect.DeepEqual(c.ACL, want) {
		t.Errorf("acl = %v", c.ACL)
	}
	if !reflect.DeepEqual(c.Dashboard.Allow, want) {
		t.Errorf("dashboard allow = %v", c.Dashboard.Allow)
	}
	if c.Dashboard.Listen != ":9443" {
		t.Errorf("listen = %q", c.Dashboard.Listen)
	}
	if c.Update.SourceURL != "https://trustpositif.komdigi.go.id/assets/db/domains_isp" {
		t.Errorf("source = %q", c.Update.SourceURL)
	}
	if c.ISP.CheckURL != "https://trustpositif.komdigi.go.id" {
		t.Errorf("checkurl = %q", c.ISP.CheckURL)
	}
	if c.Paths.DataDir != "/var/lib/saring" || c.RateLimitQPS != 500 || c.Log.SampleRate != 1 || c.Log.RingSize != 10000 || c.Tuning.CacheEntries != 500000 {
		t.Errorf("defaults wrong: %+v %+v %+v", c.Paths, c.Log, c.Tuning)
	}
	if !c.BlockPage.On() || c.BlockPage.ListenHTTP != ":80" {
		t.Errorf("blockpage = %+v", c.BlockPage)
	}
}

func TestValidateRejects(t *testing.T) {
	base := func() *Config {
		c := &Config{}
		c.ISP.Name = "x"
		c.Block.IPv4 = "192.0.2.10"
		c.applyDefaults()
		return c
	}
	cases := []struct {
		name  string
		field string
		mut   func(*Config)
	}{
		{"mode", "block.mode", func(c *Config) { c.Block.Mode = "foo" }},
		{"cidr", "acl", func(c *Config) { c.ACL = []string{"10.0.0.0/33"} }},
		{"page tanpa ipv4", "block.ipv4", func(c *Config) { c.Block.IPv4 = "" }},
		{"ipv4 bukan v4", "block.ipv4", func(c *Config) { c.Block.IPv4 = "::1" }},
		{"external kosong", "block", func(c *Config) { c.Block.Mode = "external"; c.Block.IPv4 = ""; c.Block.ExternalCNAME = "" }},
		{"drop 0", "update.max_drop_percent", func(c *Config) { c.Update.MaxDropPercent = 0 }},
		{"drop 101", "update.max_drop_percent", func(c *Config) { c.Update.MaxDropPercent = 101 }},
		{"interval", "update.interval", func(c *Config) { c.Update.Interval = 10 * time.Minute }},
		{"isp name", "isp.name", func(c *Config) { c.ISP.Name = "" }},
		{"dashboard allow", "dashboard.allow", func(c *Config) { c.Dashboard.Allow = []string{"bukan-cidr"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mut(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("err = %v, want mention of %q", err, tc.field)
			}
		})
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("base invalid: %v", err)
	}
}

func TestEffectiveACL(t *testing.T) {
	got := EffectiveACL([]string{"10.0.0.0/8", "::1/128"})
	want := []string{"10.0.0.0/8", "::1/128", "127.0.0.0/8"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}
