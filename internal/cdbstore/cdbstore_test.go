package cdbstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/colinmarc/cdb"
)

func build(t *testing.T, path string, names ...string) {
	t.Helper()
	_, err := BuildAtomic(path, "t", func(add func(string) error) error {
		for _, n := range names {
			if err := add(n); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBuildAndLookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.cdb")
	build(t, p, "example.com", "bad.org")
	check := func(name string, f func(string, string) (bool, error), want bool) {
		t.Helper()
		got, err := f(p, name)
		if err != nil || got != want {
			t.Errorf("%s = %v,%v want %v", name, got, err, want)
		}
	}
	check("a.b.example.com", LookupSuffix, true)
	check("example.com", LookupSuffix, true)
	check("example.co", LookupSuffix, false)
	check("com", LookupSuffix, false)
	check("a.example.com", LookupExact, false)
	check("bad.org", LookupExact, true)
}

func TestBuildCount(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.cdb")
	n, err := BuildAtomic(p, "t", func(add func(string) error) error {
		_ = add("a.com")
		return add("b.com")
	})
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestBuildAtomicKeepsOldOnError(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.cdb")
	build(t, p, "old.com")
	_, err := BuildAtomic(p, "t", func(add func(string) error) error {
		_ = add("new.com")
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("want error")
	}
	if ok, _ := LookupExact(p, "old.com"); !ok {
		t.Error("old content lost")
	}
	if ok, _ := LookupExact(p, "new.com"); ok {
		t.Error("partial content visible")
	}
	m, _ := filepath.Glob(filepath.Join(dir, "*.tmp-*"))
	if len(m) != 0 {
		t.Errorf("temp left: %v", m)
	}
}

func TestEnsureEmpty(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "e.cdb")
	if err := EnsureEmpty(p); err != nil {
		t.Fatal(err)
	}
	db, err := cdb.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if ok, err := LookupSuffix(p, "a.com"); ok || err != nil {
		t.Errorf("empty lookup = %v %v", ok, err)
	}
	q := filepath.Join(dir, "full.cdb")
	build(t, q, "keep.com")
	if err := EnsureEmpty(q); err != nil {
		t.Fatal(err)
	}
	if ok, _ := LookupExact(q, "keep.com"); !ok {
		t.Error("EnsureEmpty overwrote existing file")
	}
}

func TestCleanupTemps(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a.cdb.tmp-123", "b.cdb", "notes.txt"} {
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644)
	}
	if err := CleanupTemps(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.cdb.tmp-123")); !os.IsNotExist(err) {
		t.Error("temp not removed")
	}
	for _, n := range []string{"b.cdb", "notes.txt"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s removed", n)
		}
	}
}
