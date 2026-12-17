// Package querylog menampung log query dari dnstap dnsdist: ring buffer entri
// terbaru dan counter top-N di memori.
package querylog

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

type Entry struct {
	Time   time.Time
	Client netip.Addr
	Name   string
	QType  string
	RCode  string
	List   string // "trustpositif", "custom", "whitelist", atau ""
}

// Blocked melaporkan apakah entri adalah query yang diblokir.
func (e Entry) Blocked() bool { return e.List == "trustpositif" || e.List == "custom" }

type Count struct {
	Key string
	N   int64
}

type Totals struct {
	Total   int64
	Blocked map[string]int64 // per daftar
	Dropped int64            // frame rusak / gagal decode
}

const maxKeys = 10000

type Log struct {
	mu       sync.Mutex
	ring     []Entry
	next     int
	full     bool
	total    int64
	blocked  map[string]int64
	dropped  int64
	topBlock map[string]int64
	topCli   map[string]int64
	subs     map[*sub]struct{}
	subDrop  int64
}

type sub struct {
	f  Filter
	ch chan Entry
}

// Filter memilih entri untuk feed live. Kosong = semua.
type Filter struct {
	Only   string // "", "blocked", "whitelist"
	Client string // awalan IP klien, mis. "100.64."
	Q      string // potongan nama domain (tanpa beda huruf besar/kecil)
}

func (f Filter) Match(e Entry) bool {
	switch f.Only {
	case "blocked":
		if !e.Blocked() {
			return false
		}
	case "whitelist":
		if e.List != "whitelist" {
			return false
		}
	}
	if f.Client != "" && !strings.HasPrefix(e.Client.String(), f.Client) {
		return false
	}
	if f.Q != "" && !strings.Contains(e.Name, strings.ToLower(f.Q)) {
		return false
	}
	return true
}

// Subscribe mengembalikan kanal entri baru yang cocok dengan f. Pengirim tidak
// pernah menunggu: bila kanal penuh entri dibuang (dihitung SubDropped).
// Panggil fungsi kembalian untuk berhenti; kanal tidak ditutup.
func (l *Log) Subscribe(f Filter, buf int) (<-chan Entry, func()) {
	s := &sub{f: f, ch: make(chan Entry, buf)}
	l.mu.Lock()
	if l.subs == nil {
		l.subs = map[*sub]struct{}{}
	}
	l.subs[s] = struct{}{}
	l.mu.Unlock()
	return s.ch, func() {
		l.mu.Lock()
		delete(l.subs, s)
		l.mu.Unlock()
	}
}

// SubDropped menghitung entri yang dibuang karena pelanggan lambat.
func (l *Log) SubDropped() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.subDrop
}

func New(ringSize int) *Log {
	return &Log{ring: make([]Entry, ringSize), blocked: map[string]int64{}, topBlock: map[string]int64{}, topCli: map[string]int64{}}
}

func (l *Log) Add(e Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ring[l.next] = e
	l.next = (l.next + 1) % len(l.ring)
	if l.next == 0 {
		l.full = true
	}
	l.total++
	if e.Blocked() {
		l.blocked[e.List]++
		bump(l.topBlock, e.Name)
	}
	if e.Client.IsValid() {
		bump(l.topCli, e.Client.String())
	}
	for s := range l.subs {
		if !s.f.Match(e) {
			continue
		}
		select {
		case s.ch <- e:
		default:
			l.subDrop++
		}
	}
}

// AddDropped menghitung frame yang tidak bisa dibaca.
func (l *Log) AddDropped() {
	l.mu.Lock()
	l.dropped++
	l.mu.Unlock()
}

// bump menaikkan counter; bila kunci penuh, buang separuh dengan nilai terkecil.
func bump(m map[string]int64, k string) {
	if _, ok := m[k]; !ok && len(m) >= maxKeys {
		vals := make([]int64, 0, len(m))
		for _, v := range m {
			vals = append(vals, v)
		}
		sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
		cut := vals[len(vals)/2]
		for kk, v := range m {
			if v <= cut {
				delete(m, kk)
			}
		}
	}
	m[k]++
}

// Matching mengembalikan maksimal n entri terbaru (terbaru dulu) yang cocok f.
func (l *Log) Matching(n int, f Filter) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	size := l.next
	if l.full {
		size = len(l.ring)
	}
	out := make([]Entry, 0, min(n, size))
	for i := 1; i <= size && len(out) < n; i++ {
		if e := l.ring[(l.next-i+len(l.ring))%len(l.ring)]; f.Match(e) {
			out = append(out, e)
		}
	}
	return out
}

// Recent mengembalikan maksimal n entri terbaru (terbaru dulu) yang memuat
// filter di nama atau IP klien.
func (l *Log) Recent(n int, filter string) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	filter = strings.ToLower(strings.TrimSpace(filter))
	size := l.next
	if l.full {
		size = len(l.ring)
	}
	out := make([]Entry, 0, min(n, size))
	for i := 1; i <= size && len(out) < n; i++ {
		e := l.ring[(l.next-i+len(l.ring))%len(l.ring)]
		if filter == "" || strings.Contains(e.Name, filter) || strings.Contains(e.Client.String(), filter) {
			out = append(out, e)
		}
	}
	return out
}

func top(m map[string]int64, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (l *Log) TopBlocked(n int) []Count {
	l.mu.Lock()
	defer l.mu.Unlock()
	return top(l.topBlock, n)
}

func (l *Log) TopClients(n int) []Count {
	l.mu.Lock()
	defer l.mu.Unlock()
	return top(l.topCli, n)
}

func (l *Log) Totals() Totals {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := make(map[string]int64, len(l.blocked))
	for k, v := range l.blocked {
		b[k] = v
	}
	return Totals{Total: l.total, Blocked: b, Dropped: l.dropped}
}
