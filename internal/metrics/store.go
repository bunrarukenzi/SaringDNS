// Package metrics menyimpan sampel kinerja resolver: ring 10 detik (1 jam)
// di memori dan ring per menit (7 hari) yang disimpan ke disk.
package metrics

import (
	"fmt"
	"math"
	"sync"
	"time"
)

// Point adalah satu sampel 10 detik. NaN = nilai tidak tersedia.
// Valid=false berarti angka DNS tidak tersedia (dnsdist mati/restart).
type Point struct {
	T                                           int64
	Valid                                       bool
	QPS, CachePct, LatAvgMs, LatP95Ms, CPU, RAM float64
	BlockedTP, BlockedCustom                    float64 // jumlah query dalam sampel
	Secure, Bogus                               float64 // jawaban DNSSEC tervalidasi / gagal validasi dalam sampel
}

const (
	nField    = 10
	secStep   = 10
	secSlots  = 360   // 1 jam
	minSlots  = 10080 // 7 hari
	fQPS      = 0
	fCache    = 1
	fLatAvg   = 2
	fLatP95   = 3
	fCPU      = 4
	fRAM      = 5
	fBlockTP  = 6
	fBlockCus = 7
	fSecure   = 8
	fBogus    = 9
)

// cara menggabungkan tiap field saat agregasi.
const (
	aggAvg = iota
	aggMax
	aggSum
)

var fieldAgg = [nField]int{aggAvg, aggAvg, aggAvg, aggMax, aggAvg, aggAvg, aggSum, aggSum, aggSum, aggSum}

type vals [nField]float64

func (p Point) vals() vals {
	return vals{p.QPS, p.CachePct, p.LatAvgMs, p.LatP95Ms, p.CPU, p.RAM, p.BlockedTP, p.BlockedCustom, p.Secure, p.Bogus}
}

func nanVals() vals {
	var v vals
	for i := range v {
		v[i] = math.NaN()
	}
	return v
}

type slot struct {
	t int64 // awal slot (unix detik untuk ring 10 s, nomor menit untuk ring menit); 0 = kosong
	v vals
}

// acc mengumpulkan sampel satu kelompok waktu.
type acc struct {
	sum vals
	n   [nField]int
}

func (a *acc) add(v vals) {
	for i, x := range v {
		if math.IsNaN(x) {
			continue
		}
		if a.n[i] == 0 {
			a.sum[i] = x
		} else if fieldAgg[i] == aggMax {
			a.sum[i] = math.Max(a.sum[i], x)
		} else {
			a.sum[i] += x
		}
		a.n[i]++
	}
}

func (a *acc) result() vals {
	out := nanVals()
	for i := range out {
		if a.n[i] == 0 {
			continue
		}
		out[i] = a.sum[i]
		if fieldAgg[i] == aggAvg {
			out[i] /= float64(a.n[i])
		}
	}
	return out
}

// Store aman dipakai bersamaan.
type Store struct {
	mu    sync.Mutex
	path  string
	now   func() time.Time
	sec   [secSlots]slot
	min   [minSlots]slot
	lastT int64
	curM  int64 // menit yang sedang dikumpulkan; 0 = belum ada
	cur   acc
}

func NewStore(path string, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{path: path, now: now}
}

// Add memasukkan sampel. Sampel yang tidak lebih baru dari sampel terakhir
// (jam mundur, duplikat) diabaikan.
func (s *Store) Add(p Point) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.T <= s.lastT {
		if d := s.now().Unix() - p.T; s.lastT-p.T <= clockSlack || d > clockSlack || d < -clockSlack {
			return // duplikat, mundur sedikit, atau stempel yang tidak cocok dengan jam sekarang
		}
		// Jam mundur jauh (NTP mengoreksi jam yang kecepatan): mulai lagi dari
		// sini. Cap waktu per slot mencegah data lama tampil di tempat salah.
		s.curM, s.cur = 0, acc{}
	}
	s.lastT = p.T
	v := p.vals()
	t := p.T / secStep * secStep
	s.sec[(t/secStep)%secSlots] = slot{t: t, v: v}
	m := p.T / 60
	if s.curM != 0 && m != s.curM {
		s.flush()
	}
	s.curM = m
	s.cur.add(v)
}

// flush memindahkan menit yang sedang dikumpulkan ke ring menit.
func (s *Store) flush() {
	if s.curM == 0 {
		return
	}
	s.min[s.curM%minSlots] = slot{t: s.curM, v: s.cur.result()}
	s.curM, s.cur = 0, acc{}
}

// flushStale menutup menit berjalan bila menit itu sudah lewat.
func (s *Store) flushStale() {
	if s.curM != 0 && s.curM < s.now().Unix()/60 {
		s.flush()
	}
}

func (s *Store) secAt(t int64) (vals, bool) {
	if t <= 0 {
		return vals{}, false
	}
	sl := s.sec[(t/secStep)%secSlots]
	return sl.v, sl.t == t && t != 0
}

func (s *Store) minAt(m int64) (vals, bool) {
	if m <= 0 {
		return vals{}, false
	}
	sl := s.min[m%minSlots]
	return sl.v, sl.t == m && m != 0
}

// P95 menghitung persentil 95 (ms) dari selisih bucket latensi dnsdist
// (0-1, 1-10, 10-50, 50-100, 100-1000 ms, >1000 ms) dengan interpolasi linear.
func P95(d [6]uint64) float64 {
	bounds := [7]float64{0, 1, 10, 50, 100, 1000, 1000}
	var total uint64
	for _, c := range d {
		total += c
	}
	if total == 0 {
		return math.NaN()
	}
	target := 0.95 * float64(total)
	cum := 0.0
	for i, c := range d {
		if c == 0 {
			continue
		}
		if cum+float64(c) >= target {
			lo, hi := bounds[i], bounds[i+1]
			return lo + (target-cum)/float64(c)*(hi-lo)
		}
		cum += float64(c)
	}
	return bounds[6]
}

// clockSlack: lompatan jam mundur yang lebih besar dari ini dianggap koreksi jam.
const clockSlack = 120

var errRange = fmt.Errorf("rentang tidak dikenal (15m, 1h, 24h, 7d)")
