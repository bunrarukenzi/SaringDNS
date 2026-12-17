// Package localdns mengelola record DNS lokal di unbound (tanpa restart):
// sumber kebenaran <DataDir>/local.json, persist ke saring-local.conf, live
// lewat unbound-control.
package localdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/bunrarukenzi/SaringDNS/internal/domains"
	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
)

type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // A | AAAA | CNAME | PTR (untuk PTR, Name = alamat IP)
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
}

// Runner menjalankan perintah eksternal; diganti fake di test.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type Manager struct {
	DataDir  string
	ConfPath string
	// DnsdistConf, bila diisi, dipakai untuk membuang nama yang berubah dari
	// cache paket dnsdist (NXDOMAIN lama bisa tersimpan sampai 1 jam).
	DnsdistConf string
	Exec        Runner
	mu          sync.Mutex
}

// expunge membuang owner dari cache dnsdist. Gagal hanya dicatat: record
// sudah aktif di unbound, cache akan kedaluwarsa sendiri.
func (m *Manager) expunge(ctx context.Context, owner string) {
	if m.DnsdistConf == "" {
		return
	}
	// owner sudah lolos Validate (huruf, angka, '-', '_', '.'), aman di string Lua.
	cmd := `getPool(""):getCache():expungeByName(newDNSName("` + owner + `."), DNSQType.ANY, false)`
	if _, err := m.Exec.Run(ctx, "dnsdist", "-c", "-C", m.DnsdistConf, "-e", cmd); err != nil {
		log.Printf("localdns: buang cache dnsdist %s: %v", owner, err)
	}
}

func (m *Manager) jsonPath() string { return filepath.Join(m.DataDir, "local.json") }

// Validate menormalkan dan memeriksa record.
func (r *Record) Validate() error {
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	r.Value = strings.TrimSpace(r.Value)
	if r.TTL == 0 {
		r.TTL = 300
	}
	if r.TTL < 1 || r.TTL > 86400 {
		return errors.New("TTL harus 1–86400")
	}
	if r.Type == "PTR" {
		a, err := netip.ParseAddr(strings.TrimSpace(r.Name))
		if err != nil {
			return fmt.Errorf("PTR: nama harus alamat IP: %q", r.Name)
		}
		r.Name = a.String()
	} else {
		d, ok := domains.Normalize(r.Name)
		if !ok {
			return fmt.Errorf("nama tidak sah: %q", r.Name)
		}
		r.Name = d
	}
	switch r.Type {
	case "A", "AAAA":
		a, err := netip.ParseAddr(r.Value)
		if err != nil || (r.Type == "A") != a.Is4() {
			return fmt.Errorf("nilai %s tidak sah: %q", r.Type, r.Value)
		}
		r.Value = a.String()
	case "CNAME", "PTR":
		d, ok := domains.Normalize(r.Value)
		if !ok {
			return fmt.Errorf("nilai %s harus hostname: %q", r.Type, r.Value)
		}
		r.Value = d
	default:
		return fmt.Errorf("tipe tidak didukung: %q", r.Type)
	}
	return nil
}

// owner mengembalikan nama DNS pemilik record (reverse untuk PTR).
func (r Record) owner() string {
	if r.Type != "PTR" {
		return r.Name
	}
	return reverseName(netip.MustParseAddr(r.Name))
}

// RR adalah baris resource record untuk unbound.
func (r Record) RR() string {
	return fmt.Sprintf("%s. %d IN %s %s", r.owner(), r.TTL, r.Type, rdata(r))
}

func rdata(r Record) string {
	if r.Type == "CNAME" || r.Type == "PTR" {
		return r.Value + "."
	}
	return r.Value
}

func reverseName(a netip.Addr) string {
	b := a.AsSlice()
	var parts []string
	if a.Is4() {
		for i := len(b) - 1; i >= 0; i-- {
			parts = append(parts, fmt.Sprint(b[i]))
		}
		return strings.Join(parts, ".") + ".in-addr.arpa"
	}
	const hex = "0123456789abcdef"
	for i := len(b) - 1; i >= 0; i-- {
		parts = append(parts, string(hex[b[i]&0xf]), string(hex[b[i]>>4]))
	}
	return strings.Join(parts, ".") + ".ip6.arpa"
}

func (m *Manager) load() ([]Record, error) {
	b, err := os.ReadFile(m.jsonPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rs []Record
	return rs, json.Unmarshal(b, &rs)
}

func (m *Manager) save(rs []Record) error {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Name != rs[j].Name {
			return rs[i].Name < rs[j].Name
		}
		return rs[i].Type < rs[j].Type
	})
	b, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(m.jsonPath(), b, 0o640); err != nil {
		return err
	}
	return fsutil.WriteAtomic(m.ConfPath, []byte(ConfFile(rs)), 0o644)
}

// ConfFile merender saring-local.conf.
func ConfFile(rs []Record) string {
	var b strings.Builder
	b.WriteString("# Dibuat oleh saring dari local.json. Jangan diedit manual.\nserver:\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "    local-data: \"%s\"\n", r.RR())
	}
	return b.String()
}

// List mengembalikan semua record.
func (m *Manager) List() ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.load()
}

// Add memvalidasi, menyimpan, lalu memasang record live di unbound.
func (m *Manager) Add(ctx context.Context, r Record) error {
	if err := r.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rs, err := m.load()
	if err != nil {
		return err
	}
	for _, x := range rs {
		if x.Name == r.Name && x.Type == r.Type && x.Value == r.Value {
			return errors.New("record sudah ada")
		}
		if x.owner() == r.owner() && (x.Type == "CNAME") != (r.Type == "CNAME") {
			return errors.New("CNAME tidak boleh berdampingan dengan record lain untuk nama yang sama")
		}
	}
	if _, err := m.Exec.Run(ctx, "unbound-control", "local_data", r.RR()); err != nil {
		return fmt.Errorf("unbound-control: %w", err)
	}
	if err := m.save(append(rs, r)); err != nil {
		return err
	}
	m.expunge(ctx, r.owner())
	return nil
}

// Remove menghapus record (name+type), lalu memasang ulang record lain
// dengan nama sama karena local_data_remove menghapus seluruh nama.
func (m *Manager) Remove(ctx context.Context, name, typ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs, err := m.load()
	if err != nil {
		return err
	}
	typ = strings.ToUpper(typ)
	var keep, gone []Record
	for _, x := range rs {
		if x.Name == name && x.Type == typ {
			gone = append(gone, x)
		} else {
			keep = append(keep, x)
		}
	}
	if len(gone) == 0 {
		return errors.New("record tidak ditemukan")
	}
	owner := gone[0].owner()
	if _, err := m.Exec.Run(ctx, "unbound-control", "local_data_remove", owner+"."); err != nil {
		return fmt.Errorf("unbound-control: %w", err)
	}
	for _, x := range keep {
		if x.owner() == owner {
			if _, err := m.Exec.Run(ctx, "unbound-control", "local_data", x.RR()); err != nil {
				return fmt.Errorf("unbound-control: %w", err)
			}
		}
	}
	if err := m.save(keep); err != nil {
		return err
	}
	m.expunge(ctx, owner)
	return nil
}
