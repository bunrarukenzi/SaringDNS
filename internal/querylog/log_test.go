package querylog

import (
	"net/netip"
	"testing"
	"time"
)

func TestSubscribeFilter(t *testing.T) {
	l := New(10)
	all, stopAll := l.Subscribe(Filter{}, 10)
	defer stopAll()
	blk, stopBlk := l.Subscribe(Filter{Only: "blocked"}, 10)
	defer stopBlk()
	cli, stopCli := l.Subscribe(Filter{Client: "100.64."}, 10)
	defer stopCli()
	q, stopQ := l.Subscribe(Filter{Q: "JUDI"}, 10)
	defer stopQ()
	l.Add(Entry{Name: "judi.example", List: "trustpositif", Client: netip.MustParseAddr("100.64.1.2")})
	l.Add(Entry{Name: "ok.example", List: "", Client: netip.MustParseAddr("10.0.0.1")})
	l.Add(Entry{Name: "wl.example", List: "whitelist", Client: netip.MustParseAddr("100.64.9.9")})
	if n := len(all); n != 3 {
		t.Errorf("all got %d", n)
	}
	if n := len(blk); n != 1 {
		t.Errorf("blocked got %d", n)
	}
	if n := len(cli); n != 2 {
		t.Errorf("client prefix got %d", n)
	}
	if n := len(q); n != 1 {
		t.Errorf("q got %d", n)
	}
	stopAll()
	l.Add(Entry{Name: "after.example"})
	if n := len(all); n != 3 {
		t.Errorf("received after unsubscribe: %d", n)
	}
}

func TestSubscribeSlowConsumerDoesNotBlock(t *testing.T) {
	l := New(10)
	_, stop := l.Subscribe(Filter{}, 1)
	defer stop()
	start := time.Now()
	for i := 0; i < 1000; i++ {
		l.Add(Entry{Name: "x.example"})
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("Add blocked for %v", d)
	}
	if l.SubDropped() != 999 {
		t.Errorf("SubDropped %d", l.SubDropped())
	}
}

func TestMatching(t *testing.T) {
	l := New(10)
	l.Add(Entry{Name: "judi.example", List: "trustpositif", Client: netip.MustParseAddr("100.64.1.2")})
	l.Add(Entry{Name: "ok.example", Client: netip.MustParseAddr("100.64.1.3")})
	l.Add(Entry{Name: "judi2.example", List: "custom", Client: netip.MustParseAddr("10.0.0.1")})
	got := l.Matching(5, Filter{Only: "blocked", Client: "100.64."})
	if len(got) != 1 || got[0].Name != "judi.example" {
		t.Errorf("%+v", got)
	}
	if got := l.Matching(1, Filter{}); len(got) != 1 || got[0].Name != "judi2.example" {
		t.Errorf("newest first, n respected: %+v", got)
	}
}
