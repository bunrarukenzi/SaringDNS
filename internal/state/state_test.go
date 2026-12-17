package state

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Get().Update.ActiveCount != 0 {
		t.Fatal("not empty")
	}
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if err := s.Mutate(func(st *State) {
		st.Update.ActiveCount = 42
		st.Update.LastSuccess = now
		st.PasswordHash = "h"
		st.SessionSecret = []byte{1, 2}
	}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	g := s2.Get()
	if g.Update.ActiveCount != 42 || !g.Update.LastSuccess.Equal(now) || g.PasswordHash != "h" || len(g.SessionSecret) != 2 {
		t.Errorf("got %+v", g)
	}
}

func TestMutateAtomicPermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	p := filepath.Join(t.TempDir(), "state.json")
	s, _ := Open(p)
	if err := s.Mutate(func(st *State) { st.PasswordHash = "x" }); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}

func TestGetReturnsCopy(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "s.json"))
	_ = s.Mutate(func(st *State) { st.SessionSecret = []byte{9} })
	g := s.Get()
	g.SessionSecret[0] = 0
	if s.Get().SessionSecret[0] != 9 {
		t.Error("Get leaks internal slice")
	}
}

func TestConcurrentMutate(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "s.json"))
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Mutate(func(st *State) { st.Update.ActiveCount++ }); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if s.Get().Update.ActiveCount != 100 {
		t.Errorf("count %d", s.Get().Update.ActiveCount)
	}
}

func TestOpenCorrupt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(p, []byte("{bad"), 0o600)
	if _, err := Open(p); err == nil {
		t.Error("want error on corrupt state")
	}
}

func TestTwoStoresSeeEachOther(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	a, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Mutate(func(s *State) { s.PasswordHash = "dari-cli" }); err != nil {
		t.Fatal(err)
	}
	if got := a.Get().PasswordHash; got != "dari-cli" {
		t.Fatalf("a.Get stale: %q", got)
	}
	if err := a.Mutate(func(s *State) { s.Update.ActiveCount = 7 }); err != nil {
		t.Fatal(err)
	}
	got := b.Get()
	if got.PasswordHash != "dari-cli" || got.Update.ActiveCount != 7 {
		t.Fatalf("lost write: %+v", got)
	}
}
