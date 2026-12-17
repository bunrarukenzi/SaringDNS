package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

const minimal = "isp: {name: \"ISP Uji\"}\nblock: {ipv4: \"192.0.2.10\"}\n"

func TestDefaultsNewSections(t *testing.T) {
	c, err := Load(writeYAML(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if !c.DNSSEC.On() {
		t.Error("dnssec default must be on")
	}
	if c.Encrypted.On() {
		t.Error("encrypted default must be off")
	}
	if c.Encrypted.DoHListen != ":443" || c.Encrypted.DoTListen != ":853" {
		t.Errorf("listen = %q %q", c.Encrypted.DoHListen, c.Encrypted.DoTListen)
	}
	if c.Encrypted.ACMEDirectory != LetsEncryptDirectory {
		t.Errorf("acme_directory = %q", c.Encrypted.ACMEDirectory)
	}
	if !reflect.DeepEqual(c.SafeSearch.Services, SafeSearchServices) {
		t.Errorf("services = %v", c.SafeSearch.Services)
	}
	if c.SafeSearch.YouTubeMode != "moderate" {
		t.Errorf("youtube_mode = %q", c.SafeSearch.YouTubeMode)
	}
	if len(c.SafeSearch.Subnets) != 0 || c.SafeSearch.AllClients {
		t.Errorf("safesearch must target nobody by default: %+v", c.SafeSearch)
	}
}

func validSS(t *testing.T, ss SafeSearch) error {
	t.Helper()
	c, err := Load(writeYAML(t, minimal+"acl: [\"10.0.0.0/8\", \"2001:db8::/32\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ss.Services != nil {
		c.SafeSearch.Services = ss.Services
	}
	if ss.YouTubeMode != "" {
		c.SafeSearch.YouTubeMode = ss.YouTubeMode
	}
	c.SafeSearch.Subnets = ss.Subnets
	return c.Validate()
}

func TestValidateSafeSearchSubnets(t *testing.T) {
	for _, ok := range [][]string{{"10.1.0.0/16"}, {"2001:db8:1::/48"}, {"10.0.0.0/8"}} {
		if err := validSS(t, SafeSearch{Subnets: ok}); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	err := validSS(t, SafeSearch{Subnets: []string{"192.168.0.0/24"}})
	if err == nil || !strings.Contains(err.Error(), "safesearch.subnets") || !strings.Contains(err.Error(), "di luar ACL") {
		t.Errorf("outside ACL: %v", err)
	}
	if err := validSS(t, SafeSearch{Subnets: []string{"10.1.0.0/33"}}); err == nil || !strings.Contains(err.Error(), "safesearch.subnets") {
		t.Errorf("bad CIDR: %v", err)
	}
	if err := validSS(t, SafeSearch{YouTubeMode: "ketat"}); err == nil || !strings.Contains(err.Error(), "youtube_mode") {
		t.Errorf("bad mode: %v", err)
	}
	if err := validSS(t, SafeSearch{Services: []string{"google", "yahoo"}}); err == nil || !strings.Contains(err.Error(), "yahoo") {
		t.Errorf("bad service: %v", err)
	}
}

func TestValidateEncryptedHostname(t *testing.T) {
	try := func(e Encrypted) error {
		c, err := Load(writeYAML(t, minimal))
		if err != nil {
			t.Fatal(err)
		}
		e.DoHListen, e.DoTListen, e.ACMEDirectory = ":443", ":853", LetsEncryptDirectory
		c.Encrypted = e
		return c.Validate()
	}
	if err := try(Encrypted{Hostname: "dns.example.id"}); err != nil {
		t.Error(err)
	}
	for _, h := range []string{"rpz2", "https://x.id"} {
		if err := try(Encrypted{Hostname: h}); err == nil || !strings.Contains(err.Error(), "encrypted.hostname") {
			t.Errorf("%q: %v", h, err)
		}
	}
	if err := try(Encrypted{Hostname: "dns.example.id", CertFile: "/c.pem"}); err == nil || !strings.Contains(err.Error(), "key_file") {
		t.Errorf("cert without key: %v", err)
	}
}

func TestSetSafeSearchKeepsComments(t *testing.T) {
	p := writeYAML(t, "# catatan operator\n"+minimal+"acl: [\"10.0.0.0/8\"]\n")
	want := SafeSearch{Services: []string{"google"}, YouTubeMode: "strict", Subnets: []string{"10.1.0.0/16"}}
	if err := SetSafeSearch(p, want); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "# catatan operator") {
		t.Errorf("comment lost:\n%s", b)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.SafeSearch, want) {
		t.Errorf("got %+v", c.SafeSearch)
	}
	before, _ := os.ReadFile(p)
	if err := SetSafeSearch(p, SafeSearch{Services: []string{"google"}, YouTubeMode: "strict", Subnets: []string{"192.168.1.0/24"}}); err == nil {
		t.Error("subnet outside ACL accepted")
	}
	after, _ := os.ReadFile(p)
	if string(before) != string(after) {
		t.Error("file changed on rejected update")
	}
}
