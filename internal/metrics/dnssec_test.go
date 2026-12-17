package metrics

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseUnboundStats(t *testing.T) {
	s, err := ParseUnboundStats([]byte("total.num.queries=5\nnum.answer.secure=12\nnum.answer.bogus=3\n"))
	if err != nil || s != (UnboundStats{Secure: 12, Bogus: 3}) {
		t.Errorf("%+v %v", s, err)
	}
	if _, err := ParseUnboundStats([]byte("total.num.queries=5\n")); err == nil || !strings.Contains(err.Error(), "extended-statistics") {
		t.Errorf("err %v", err)
	}
}

func TestCollectorDNSSECDelta(t *testing.T) {
	c, _, now := newCollector(t)
	var us UnboundStats
	var uerr error
	c.Unbound = func(context.Context) (UnboundStats, error) { return us, uerr }
	us = UnboundStats{10, 1}
	c.Tick(context.Background())
	*now = now.Add(10 * time.Second)
	us = UnboundStats{25, 4}
	p := c.Tick(context.Background())
	if p.Secure != 15 || p.Bogus != 3 {
		t.Errorf("delta %v %v", p.Secure, p.Bogus)
	}
	*now = now.Add(10 * time.Second)
	us = UnboundStats{5, 0}
	if p := c.Tick(context.Background()); !math.IsNaN(p.Secure) || !math.IsNaN(p.Bogus) {
		t.Errorf("reset must be gap: %v %v", p.Secure, p.Bogus)
	}
	*now = now.Add(10 * time.Second)
	uerr = errors.New("down")
	if p := c.Tick(context.Background()); !math.IsNaN(p.Bogus) {
		t.Error("error must be gap")
	}
}

func TestLoadVersion1File(t *testing.T) {
	now := base.Add(3 * time.Minute)
	s := newStore(t, &now)
	const v1Slot = 8 + 8*4
	b := make([]byte, hdrSize+minSlots*v1Slot)
	copy(b, magic)
	binary.LittleEndian.PutUint16(b[4:], 1)
	binary.LittleEndian.PutUint32(b[6:], minSlots)
	m := base.Unix() / 60
	rec := b[hdrSize+int(m%minSlots)*v1Slot:]
	binary.LittleEndian.PutUint64(rec, uint64(m))
	for f := 0; f < 8; f++ {
		binary.LittleEndian.PutUint32(rec[8+f*4:], math.Float32bits(42))
	}
	os.WriteFile(s.path, b, 0o644)
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	sr, _ := s.Series("24h")
	for i, ts := range sr.T {
		if ts == base.Unix() {
			if sr.QPS[i] == nil || *sr.QPS[i] != 42 || sr.DNSSECBogus[i] != nil {
				t.Errorf("qps %v bogus %v", sr.QPS[i], sr.DNSSECBogus[i])
			}
			return
		}
	}
	t.Error("minute not restored")
}

func TestSaveLoadVersion2(t *testing.T) {
	now := base.Add(3 * time.Minute)
	s := newStore(t, &now)
	p := pt(base, 1, 0)
	p.Secure, p.Bogus = 9, 2
	s.Add(p)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s2 := newStoreAt(s.path, now)
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	sr, _ := s2.Series("24h")
	for i, ts := range sr.T {
		if ts == base.Unix() && sr.DNSSECSecure[i] != nil && *sr.DNSSECSecure[i] == 9 && *sr.DNSSECBogus[i] == 2 {
			return
		}
	}
	t.Error("dnssec counts lost")
}

func TestSeriesDNSSEC(t *testing.T) {
	now := base.Add(time.Minute)
	s := newStore(t, &now)
	for i := 0; i < 3; i++ {
		p := pt(base.Add(time.Duration(i)*10*time.Second), 1, 0)
		p.Bogus = 2
		s.Add(p)
	}
	sr, _ := s.Series("1h")
	b, _ := json.Marshal(sr)
	if !strings.Contains(string(b), `"dnssec_bogus"`) {
		t.Error("json key missing")
	}
	sum := 0.0
	for _, v := range sr.DNSSECBogus {
		if v != nil {
			sum += *v
		}
	}
	if sum != 6 {
		t.Errorf("sum %v", sum)
	}
}
