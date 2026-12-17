// Package domains menormalkan nama domain dari daftar blokir/whitelist.
package domains

import (
	"bufio"
	"errors"
	"fmt"
	"golang.org/x/net/publicsuffix"
	"hash/maphash"
	"io"
	"strings"
)

// Normalize mengubah s menjadi nama domain lowercase tanpa titik akhir.
// Mengembalikan false untuk IP literal, URL, wildcard, label kosong/terlalu
// panjang (hyphen di awal/akhir label diterima), karakter di luar [a-z0-9-_], atau nama dengan kurang dari 2 label.
func Normalize(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return "", false
	}
	labels := 0
	allNumericTLD := false
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			c := s[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
			continue
		}
		l := s[start:i]
		if len(l) == 0 || len(l) > 63 { // '-' di awal/akhir label tetap diterima: ada di daftar Trust Positif dan tetap bisa di-query
			return "", false
		}
		labels++
		allNumericTLD = strings.Trim(l, "0123456789") == ""
		start = i + 1
	}
	if labels < 2 || allNumericTLD { // TLD numerik = IP literal
		return "", false
	}
	return s, true
}

// ParseStats menghitung hasil parsing daftar.
// PublicSuffix menghitung entri yang ditolak karena berupa public suffix
// (mis. co.id, blogspot.com): dicocokkan per suffix, satu entri seperti itu
// akan memblokir seluruh zona.
type ParseStats struct{ Valid, Invalid, Duplicate, PublicSuffix int }

// ParseList membaca daftar satu domain per baris dan memanggil emit untuk
// setiap domain valid yang belum pernah muncul. BOM, CRLF, baris kosong,
// dan komentar "#" dilewati.
func ParseList(r io.Reader, emit func(domain string)) (ParseStats, error) {
	var st ParseStats
	// Dedupe pakai hash 128-bit (dua seed maphash), bukan string: hemat ~2/3
	// memori untuk ±10 juta domain; peluang tabrakan praktis nol.
	s1, s2 := maphash.MakeSeed(), maphash.MakeSeed()
	seen := make(map[[2]uint64]struct{}, 1<<16)
	br := bufio.NewReaderSize(r, 1<<20)
	first := true
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			if first {
				line = strings.TrimPrefix(line, "\ufeff")
				first = false
			}
			t := strings.TrimSpace(line)
			if t != "" && !strings.HasPrefix(t, "#") {
				if d, ok := Normalize(t); !ok {
					st.Invalid++
				} else if ps, _ := publicsuffix.PublicSuffix(d); ps == d {
					st.PublicSuffix++
				} else if k := [2]uint64{maphash.String(s1, d), maphash.String(s2, d)}; hasKey(seen, k) {
					st.Duplicate++
				} else {
					seen[k] = struct{}{}
					st.Valid++
					emit(d)
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return st, nil
		}
		if err != nil {
			return st, err
		}
	}
}

func hasKey(m map[[2]uint64]struct{}, k [2]uint64) bool {
	_, ok := m[k]
	return ok
}

// WhitelistEntry: Suffix=true berarti domain itu dan semua subdomainnya.
type WhitelistEntry struct {
	Domain string
	Suffix bool
}

func (e WhitelistEntry) String() string {
	if e.Suffix {
		return "*." + e.Domain
	}
	return e.Domain
}

// ParseWhitelistEntry: "*.a.com" → {a.com, true}; "a.com" → {a.com, false}.
func ParseWhitelistEntry(s string) (WhitelistEntry, error) {
	s = strings.TrimSpace(s)
	suffix := strings.HasPrefix(s, "*.")
	if suffix {
		s = s[2:]
	}
	d, ok := Normalize(s)
	if !ok {
		return WhitelistEntry{}, fmt.Errorf("domain tidak sah: %q", s)
	}
	return WhitelistEntry{Domain: d, Suffix: suffix}, nil
}
