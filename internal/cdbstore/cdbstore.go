// Package cdbstore membangun dan membaca file CDB yang dipakai dnsdist.
// Kunci = nama domain teks lowercase tanpa titik akhir; nilai = tag daftar.
package cdbstore

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"github.com/colinmarc/cdb"
)

// BuildAtomic menulis CDB baru ke file sementara di direktori yang sama,
// melakukan fsync, lalu rename ke path. Bila fill gagal, file lama utuh.
func BuildAtomic(path, tag string, fill func(add func(domain string) error) error) (count int, err error) {
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	tmp := path + ".tmp-" + hex.EncodeToString(rb[:])
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	w, err := cdb.Create(tmp)
	if err != nil {
		return 0, err
	}
	val := []byte(tag)
	err = fill(func(d string) error {
		if err := w.Put([]byte(d), val); err != nil {
			return err
		}
		count++
		return nil
	})
	if err != nil {
		w.Close()
		return 0, err
	}
	if err = w.Close(); err != nil {
		return 0, err
	}
	if err = syncFile(tmp); err != nil {
		return 0, err
	}
	if err = os.Chmod(tmp, 0o644); err != nil {
		return 0, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return 0, err
	}
	return count, syncDir(filepath.Dir(path))
}

// EnsureEmpty membuat CDB kosong yang valid bila path belum ada.
func EnsureEmpty(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	_, err := BuildAtomic(path, "", func(func(string) error) error { return nil })
	return err
}

// CleanupTemps menghapus sisa file "*.tmp-*" dari build yang terputus.
func CleanupTemps(dir string) error {
	m, err := filepath.Glob(filepath.Join(dir, "*.tmp-*"))
	if err != nil {
		return err
	}
	for _, f := range m {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// LookupExact mencari name persis.
func LookupExact(path, name string) (bool, error) {
	db, err := cdb.Open(path)
	if err != nil {
		return false, err
	}
	defer db.Close()
	v, err := db.Get([]byte(name))
	return v != nil, err
}

// LookupSuffix mencari name lalu induknya, label demi label, sampai satu
// label tersisa (sama dengan KeyValueLookupKeySuffix(1, false) di dnsdist).
func LookupSuffix(path, name string) (bool, error) {
	db, err := cdb.Open(path)
	if err != nil {
		return false, err
	}
	defer db.Close()
	for n := name; n != ""; {
		v, err := db.Get([]byte(n))
		if err != nil {
			return false, err
		}
		if v != nil {
			return true, nil
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return false, nil
}

func syncFile(p string) error {
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func syncDir(d string) error {
	f, err := os.Open(d)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Sync() // tidak semua FS mendukung fsync dir
	return nil
}
