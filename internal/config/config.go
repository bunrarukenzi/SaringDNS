// Package config memuat dan memvalidasi /etc/saring/saring.yaml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultACL adalah daftar subnet yang boleh query bila config tidak mengisi acl.
var DefaultACL = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fc00::/7"}

type ISP struct {
	Name         string `yaml:"name"`
	LogoPath     string `yaml:"logo_path"`
	ContactWA    string `yaml:"contact_wa"`
	ContactEmail string `yaml:"contact_email"`
	CheckURL     string `yaml:"check_url"`
}

type Block struct {
	Mode          string `yaml:"mode"` // page | external | nxdomain
	IPv4          string `yaml:"ipv4"`
	IPv6          string `yaml:"ipv6"`
	ExternalCNAME string `yaml:"external_cname"`
}

type Update struct {
	SourceURL      string        `yaml:"source_url"`
	Interval       time.Duration `yaml:"interval"`
	MaxDropPercent int           `yaml:"max_drop_percent"`
	MinDomains     int           `yaml:"min_domains"`
}

type Dashboard struct {
	Listen   string   `yaml:"listen"`
	Allow    []string `yaml:"allow"`
	CertFile string   `yaml:"cert_file"`
	KeyFile  string   `yaml:"key_file"`
}

type BlockPage struct {
	Enabled     *bool  `yaml:"enabled"`
	ListenHTTP  string `yaml:"listen_http"`
	ListenHTTPS string `yaml:"listen_https"`
}

type Paths struct {
	DataDir          string `yaml:"data_dir"`
	DnsdistConf      string `yaml:"dnsdist_conf"`
	UnboundConf      string `yaml:"unbound_conf"`
	UnboundLocalConf string `yaml:"unbound_local_conf"`
	DnstapSocket     string `yaml:"dnstap_socket"`
}

type Log struct {
	SampleRate int `yaml:"sample_rate"`
	RingSize   int `yaml:"ring_size"`
}

type Tuning struct {
	DnsdistThreads int `yaml:"dnsdist_threads"`
	CacheEntries   int `yaml:"cache_entries"`
}

// DNSSEC: validasi oleh unbound. Mati hanya untuk troubleshooting.
type DNSSEC struct {
	Enabled *bool `yaml:"enabled"`
}

// On mengembalikan nilai efektif dnssec.enabled (default true).
func (d DNSSEC) On() bool { return d.Enabled == nil || *d.Enabled }

// LetsEncryptDirectory adalah direktori ACME produksi Let's Encrypt.
const LetsEncryptDirectory = "https://acme-v02.api.letsencrypt.org/directory"

// Encrypted: DNS-over-HTTPS dan DNS-over-TLS lewat dnsdist.
type Encrypted struct {
	Hostname      string `yaml:"hostname"` // kosong = DoH/DoT mati
	DoHListen     string `yaml:"doh_listen"`
	DoTListen     string `yaml:"dot_listen"`
	ACMEEmail     string `yaml:"acme_email"`
	ACMEDirectory string `yaml:"acme_directory"`
	CertFile      string `yaml:"cert_file"` // sertifikat manual; ACME dimatikan
	KeyFile       string `yaml:"key_file"`
}

// On melaporkan apakah DoH/DoT dinyalakan.
func (e Encrypted) On() bool { return e.Hostname != "" }

// Manual melaporkan apakah sertifikat diberikan admin (bukan ACME).
func (e Encrypted) Manual() bool { return e.CertFile != "" }

// SafeSearchServices adalah layanan yang bisa dipaksa ke mode aman.
var SafeSearchServices = []string{"google", "youtube", "bing", "duckduckgo"}

// SafeSearch: subnet yang dikenai SafeSearch paksa dan layanannya.
type SafeSearch struct {
	Services    []string `yaml:"services"`
	YouTubeMode string   `yaml:"youtube_mode"` // moderate | strict
	Subnets     []string `yaml:"subnets"`
	AllClients  bool     `yaml:"all_clients"`
}

type Config struct {
	ISP          ISP        `yaml:"isp"`
	Block        Block      `yaml:"block"`
	ACL          []string   `yaml:"acl"`
	RateLimitQPS int        `yaml:"rate_limit_qps"`
	Update       Update     `yaml:"update"`
	Dashboard    Dashboard  `yaml:"dashboard"`
	BlockPage    BlockPage  `yaml:"block_page"`
	Paths        Paths      `yaml:"paths"`
	Log          Log        `yaml:"log"`
	Tuning       Tuning     `yaml:"tuning"`
	DNSSEC       DNSSEC     `yaml:"dnssec"`
	Encrypted    Encrypted  `yaml:"encrypted"`
	SafeSearch   SafeSearch `yaml:"safesearch"`
}

// On mengembalikan nilai efektif block_page.enabled (default true).
func (b BlockPage) On() bool { return b.Enabled == nil || *b.Enabled }

// Load membaca file YAML, mengisi default, lalu memvalidasi.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Save menulis config ke path secara atomik (tmp + rename), mode 0640.
func (c *Config) Save(path string) error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SetACL mengganti hanya daftar acl di file YAML: komentar dan editan
// manual lain tetap utuh. Hasilnya divalidasi sebelum menggantikan file.
func SetACL(path string, cidrs []string) error {
	return setTopLevel(path, "acl", strSeq(cidrs))
}

// SetSafeSearch mengganti bagian safesearch di file config di disk dengan
// kontrak yang sama seperti SetACL: komentar dipertahankan, hasil divalidasi
// dulu, file diganti secara atomik.
func SetSafeSearch(path string, ss SafeSearch) error {
	var n yaml.Node
	if err := n.Encode(ss); err != nil {
		return err
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if v := n.Content[i+1]; v.Kind == yaml.SequenceNode {
			n.Content[i+1] = strSeq(seqValues(v))
		}
	}
	return setTopLevel(path, "safesearch", &n)
}

func seqValues(n *yaml.Node) []string {
	out := make([]string, len(n.Content))
	for i, c := range n.Content {
		out[i] = c.Value
	}
	return out
}

func strSeq(vals []string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, c := range vals {
		seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: c, Style: yaml.DoubleQuotedStyle})
	}
	return seq
}

// setTopLevel mengganti (atau menambah) satu kunci tingkat atas di file YAML.
func setTopLevel(path, key string, val *yaml.Node) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s: bukan mapping YAML", path)
	}
	root := doc.Content[0]
	found := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == key {
			val.HeadComment, val.LineComment = root.Content[i+1].HeadComment, root.Content[i+1].LineComment
			root.Content[i+1], found = val, true
		}
	}
	if !found {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, val)
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	tmp := path + "." + key + "-tmp"
	if err := os.WriteFile(tmp, out.Bytes(), 0o640); err != nil {
		return err
	}
	if _, err := Load(tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) applyDefaults() {
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	defInt := func(i *int, v int) {
		if *i == 0 {
			*i = v
		}
	}
	def(&c.ISP.CheckURL, "https://trustpositif.komdigi.go.id")
	def(&c.Block.Mode, "page")
	if len(c.ACL) == 0 {
		c.ACL = append([]string(nil), DefaultACL...)
	}
	defInt(&c.RateLimitQPS, 500)
	def(&c.Update.SourceURL, "https://trustpositif.komdigi.go.id/assets/db/domains_isp")
	if c.Update.Interval == 0 {
		c.Update.Interval = 6 * time.Hour
	}
	defInt(&c.Update.MaxDropPercent, 30)
	defInt(&c.Update.MinDomains, 100000)
	def(&c.Dashboard.Listen, ":9443")
	if len(c.Dashboard.Allow) == 0 {
		c.Dashboard.Allow = append([]string(nil), c.ACL...)
	}
	def(&c.BlockPage.ListenHTTP, ":80")
	def(&c.BlockPage.ListenHTTPS, ":443")
	def(&c.Paths.DataDir, "/var/lib/saring")
	def(&c.Paths.DnsdistConf, "/etc/dnsdist/dnsdist.conf")
	def(&c.Paths.UnboundConf, "/etc/unbound/unbound.conf.d/saring.conf")
	def(&c.Paths.UnboundLocalConf, "/etc/unbound/unbound.conf.d/saring-local.conf")
	def(&c.Paths.DnstapSocket, "/run/saring/dnstap.sock")
	defInt(&c.Log.SampleRate, 1)
	defInt(&c.Log.RingSize, 10000)
	defInt(&c.Tuning.CacheEntries, 500000)
	def(&c.Encrypted.DoHListen, ":443")
	def(&c.Encrypted.DoTListen, ":853")
	def(&c.Encrypted.ACMEDirectory, LetsEncryptDirectory)
	if c.SafeSearch.Services == nil {
		c.SafeSearch.Services = append([]string(nil), SafeSearchServices...)
	}
	def(&c.SafeSearch.YouTubeMode, "moderate")
}

// inACL melaporkan apakah prefix p seluruhnya berada di dalam salah satu entri acl.
func inACL(p netip.Prefix, acl []string) bool {
	for _, a := range acl {
		q, err := netip.ParsePrefix(a)
		if err == nil && q.Bits() <= p.Bits() && q.Contains(p.Masked().Addr()) {
			return true
		}
	}
	return false
}

var hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// EffectiveACL adalah ACL yang dipasang ke dnsdist: isi config ditambah
// loopback (127.0.0.0/8, ::1/128) agar host sendiri selalu bisa resolve.
func EffectiveACL(acl []string) []string {
	out := append([]string(nil), acl...)
	for _, lo := range []string{"127.0.0.0/8", "::1/128"} {
		found := false
		for _, a := range acl {
			if a == lo {
				found = true
			}
		}
		if !found {
			out = append(out, lo)
		}
	}
	return out
}

// ValidCIDR melaporkan apakah s berbentuk prefix IPv4/IPv6 yang sah.
func ValidCIDR(s string) bool {
	_, err := netip.ParsePrefix(s)
	return err == nil
}

// Validate memeriksa semua field; pesan error menyebut nama field YAML.
func (c *Config) Validate() error {
	var errs []error
	bad := func(field, msg string) { errs = append(errs, fmt.Errorf("%s: %s", field, msg)) }

	if c.ISP.Name == "" {
		bad("isp.name", "wajib diisi")
	}
	switch c.Block.Mode {
	case "page":
		if c.Block.IPv4 == "" {
			bad("block.ipv4", "wajib diisi untuk mode page")
		}
	case "external":
		if c.Block.IPv4 == "" && c.Block.ExternalCNAME == "" {
			bad("block", "mode external butuh ipv4 atau external_cname")
		}
		if c.Block.ExternalCNAME != "" && !hostnameRe.MatchString(c.Block.ExternalCNAME) {
			bad("block.external_cname", "bukan hostname sah")
		}
	case "nxdomain":
	default:
		bad("block.mode", "harus page, external, atau nxdomain")
	}
	if c.Block.IPv4 != "" {
		if a, err := netip.ParseAddr(c.Block.IPv4); err != nil || !a.Is4() {
			bad("block.ipv4", "bukan alamat IPv4")
		}
	}
	if c.Block.IPv6 != "" {
		if a, err := netip.ParseAddr(c.Block.IPv6); err != nil || !a.Is6() || a.Is4In6() {
			bad("block.ipv6", "bukan alamat IPv6")
		}
	}
	for _, s := range c.ACL {
		if !ValidCIDR(s) {
			bad("acl", fmt.Sprintf("CIDR tidak sah: %q", s))
		}
	}
	for _, s := range c.Dashboard.Allow {
		if !ValidCIDR(s) {
			bad("dashboard.allow", fmt.Sprintf("CIDR tidak sah: %q", s))
		}
	}
	if c.RateLimitQPS < 1 {
		bad("rate_limit_qps", "minimal 1")
	}
	if c.Update.MaxDropPercent < 1 || c.Update.MaxDropPercent > 100 {
		bad("update.max_drop_percent", "harus 1–100")
	}
	if c.Update.Interval < 15*time.Minute {
		bad("update.interval", "minimal 15m")
	}
	if c.Update.MinDomains < 0 {
		bad("update.min_domains", "tidak boleh negatif")
	}
	if c.Log.SampleRate < 1 {
		bad("log.sample_rate", "minimal 1")
	}
	if c.Log.RingSize < 100 {
		bad("log.ring_size", "minimal 100")
	}
	if e := c.Encrypted; e.On() {
		if !hostnameRe.MatchString(e.Hostname) {
			bad("encrypted.hostname", "bukan nama host lengkap (mis. dns.contoh.id)")
		}
		if (e.CertFile == "") != (e.KeyFile == "") {
			bad("encrypted.cert_file/key_file", "isi keduanya atau kosongkan keduanya")
		}
	}
	for _, s := range c.SafeSearch.Services {
		known := false
		for _, k := range SafeSearchServices {
			known = known || s == k
		}
		if !known {
			bad("safesearch.services", fmt.Sprintf("layanan tidak dikenal: %q", s))
		}
	}
	if m := c.SafeSearch.YouTubeMode; m != "moderate" && m != "strict" {
		bad("safesearch.youtube_mode", "harus moderate atau strict")
	}
	for _, s := range c.SafeSearch.Subnets {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil:
			bad("safesearch.subnets", fmt.Sprintf("CIDR tidak sah: %q", s))
		case !inACL(p, c.ACL):
			bad("safesearch.subnets", fmt.Sprintf("%s di luar ACL", s))
		}
	}
	if c.Tuning.DnsdistThreads < 0 {
		bad("tuning.dnsdist_threads", "tidak boleh negatif")
	}
	return errors.Join(errs...)
}
