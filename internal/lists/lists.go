// Package lists mengelola whitelist dan custom blocklist (sumber: file teks
// di DataDir) dan membangun ulang CDB yang dibaca dnsdist.
package lists

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/bunrarukenzi/SaringDNS/internal/cdbstore"
	"github.com/bunrarukenzi/SaringDNS/internal/domains"
	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
	"github.com/bunrarukenzi/SaringDNS/internal/render"
)

type Kind string

const (
	Whitelist Kind = "whitelist"
	Custom    Kind = "custom"
)

var mu sync.Mutex

func (k Kind) valid() bool { return k == Whitelist || k == Custom }

func txtPath(dataDir string, k Kind) string { return filepath.Join(dataDir, string(k)+".txt") }

// normalizeEntry memvalidasi satu entri sesuai jenis daftar.
// Whitelist: "a.com" (exact) atau "*.a.com" (suffix). Custom: domain, selalu suffix.
func normalizeEntry(k Kind, s string) (string, error) {
	if k == Whitelist {
		e, err := domains.ParseWhitelistEntry(s)
		if err != nil {
			return "", err
		}
		return e.String(), nil
	}
	d, ok := domains.Normalize(strings.TrimPrefix(strings.TrimSpace(s), "*."))
	if !ok {
		return "", fmt.Errorf("domain tidak sah: %q", s)
	}
	return d, nil
}

// List mengembalikan entri terurut.
func List(dataDir string, k Kind) ([]string, error) {
	if !k.valid() {
		return nil, fmt.Errorf("jenis daftar tidak dikenal: %q", k)
	}
	mu.Lock()
	defer mu.Unlock()
	return read(dataDir, k)
}

func read(dataDir string, k Kind) ([]string, error) {
	f, err := os.Open(txtPath(dataDir, k))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out, sc.Err()
}

// Add menambah entri (duplikat diabaikan) lalu membangun ulang CDB.
func Add(dataDir string, k Kind, entry string) error {
	return change(dataDir, k, entry, true)
}

// Remove menghapus entri lalu membangun ulang CDB. Entri yang tidak ada = error.
func Remove(dataDir string, k Kind, entry string) error {
	return change(dataDir, k, entry, false)
}

func change(dataDir string, k Kind, entry string, add bool) error {
	if !k.valid() {
		return fmt.Errorf("jenis daftar tidak dikenal: %q", k)
	}
	e, err := normalizeEntry(k, entry)
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	cur, err := read(dataDir, k)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	for _, c := range cur {
		set[c] = true
	}
	if add {
		set[e] = true
	} else {
		if !set[e] {
			return fmt.Errorf("%q tidak ada di daftar", e)
		}
		delete(set, e)
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	body := strings.Join(out, "\n")
	if body != "" {
		body += "\n"
	}
	if err := fsutil.WriteAtomic(txtPath(dataDir, k), []byte(body), 0o640); err != nil {
		return err
	}
	return rebuild(dataDir, k, out)
}

// Rebuild membangun ulang CDB dari file teks (dipakai saat start).
func Rebuild(dataDir string) error {
	mu.Lock()
	defer mu.Unlock()
	for _, k := range []Kind{Whitelist, Custom} {
		cur, err := read(dataDir, k)
		if err != nil {
			return err
		}
		if err := rebuild(dataDir, k, cur); err != nil {
			return err
		}
	}
	return nil
}

func rebuild(dataDir string, k Kind, entries []string) error {
	files := render.CDBFiles(dataDir)
	put := func(path, tag string, keep func(string) (string, bool)) error {
		_, err := cdbstore.BuildAtomic(path, tag, func(add func(string) error) error {
			for _, e := range entries {
				if d, ok := keep(e); ok {
					if err := add(d); err != nil {
						return err
					}
				}
			}
			return nil
		})
		return err
	}
	if k == Custom {
		return put(files.Custom, "custom", func(e string) (string, bool) { return e, true })
	}
	if err := put(files.WhitelistExact, "whitelist", func(e string) (string, bool) {
		return e, !strings.HasPrefix(e, "*.")
	}); err != nil {
		return err
	}
	return put(files.WhitelistSuffix, "whitelist", func(e string) (string, bool) {
		return strings.TrimPrefix(e, "*."), strings.HasPrefix(e, "*.")
	})
}

// Verdict adalah hasil cek satu domain.
type Verdict struct {
	Name  string
	List  string // "whitelist", "custom", "trustpositif", atau "" (tidak diblokir)
	Match string // "exact" atau "suffix" untuk whitelist
}

func (v Verdict) Blocked() bool { return v.List == "custom" || v.List == "trustpositif" }

func (v Verdict) String() string {
	switch {
	case v.List == "whitelist":
		return fmt.Sprintf("%s: whitelist (%s)", v.Name, v.Match)
	case v.Blocked():
		return fmt.Sprintf("%s: diblokir: %s", v.Name, v.List)
	default:
		return fmt.Sprintf("%s: tidak diblokir", v.Name)
	}
}

// Check mengevaluasi name dengan urutan yang sama seperti dnsdist.
func Check(dataDir, name string) (Verdict, error) {
	d, ok := domains.Normalize(name)
	if !ok {
		return Verdict{}, fmt.Errorf("domain tidak sah: %q", name)
	}
	f := render.CDBFiles(dataDir)
	steps := []struct {
		path, list, match string
		suffix            bool
	}{
		{f.WhitelistExact, "whitelist", "exact", false},
		{f.WhitelistSuffix, "whitelist", "suffix", true},
		{f.Custom, "custom", "", true},
		{f.TrustPositif, "trustpositif", "", true},
	}
	for _, s := range steps {
		if _, err := os.Stat(s.path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		look := cdbstore.LookupExact
		if s.suffix {
			look = cdbstore.LookupSuffix
		}
		hit, err := look(s.path, d)
		if err != nil {
			return Verdict{}, err
		}
		if hit {
			return Verdict{Name: d, List: s.list, Match: s.match}, nil
		}
	}
	return Verdict{Name: d}, nil
}
