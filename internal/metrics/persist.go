package metrics

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"

	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
)

// Format metrics.bin (little endian):
//
//	"SRMT" | versi uint16 | jumlah slot uint32 | per slot: menit int64, nField × float32
//
// Versi 1 (dashboard v2 awal) punya 8 field; dua field DNSSEC terbaca NaN.
const (
	magic    = "SRMT"
	version  = 2
	hdrSize  = 4 + 2 + 4
	slotSize = 8 + nField*4
)

// fieldsIn mengembalikan jumlah field per slot untuk versi file v (0 = tidak dikenal).
func fieldsIn(v uint16) int {
	switch v {
	case 1:
		return 8
	case version:
		return nField
	}
	return 0
}

// Save menulis ring menit ke disk secara atomik.
func (s *Store) Save() error {
	s.mu.Lock()
	s.flushStale()
	buf := bytes.NewBuffer(make([]byte, 0, hdrSize+minSlots*slotSize))
	buf.WriteString(magic)
	binary.Write(buf, binary.LittleEndian, uint16(version))
	binary.Write(buf, binary.LittleEndian, uint32(minSlots))
	var rec [slotSize]byte
	for _, sl := range s.min {
		binary.LittleEndian.PutUint64(rec[0:], uint64(sl.t))
		for i, x := range sl.v {
			binary.LittleEndian.PutUint32(rec[8+i*4:], math.Float32bits(float32(x)))
		}
		buf.Write(rec[:])
	}
	s.mu.Unlock()
	return fsutil.WriteAtomic(s.path, buf.Bytes(), 0o640)
}

// Load membaca ring menit. File rusak atau versi lain menghasilkan error dan
// Store tetap kosong.
func (s *Store) Load() error {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	if len(b) < hdrSize || string(b[:4]) != magic {
		return errors.New("metrics.bin rusak")
	}
	nf := fieldsIn(binary.LittleEndian.Uint16(b[4:]))
	if nf == 0 {
		return errors.New("metrics.bin versi lain")
	}
	size := 8 + nf*4
	if len(b) != hdrSize+minSlots*size {
		return errors.New("metrics.bin rusak")
	}
	if n := binary.LittleEndian.Uint32(b[6:]); n != minSlots {
		return errors.New("metrics.bin ukuran ring lain")
	}
	var ring [minSlots]slot
	var last int64
	limit := s.now().Unix()/60 + 1 // slot dari masa depan (jam pernah kecepatan) dibuang
	for i := range ring {
		rec := b[hdrSize+i*size:]
		ring[i].t = int64(binary.LittleEndian.Uint64(rec))
		ring[i].v = nanVals()
		for f := 0; f < nf; f++ {
			ring[i].v[f] = float64(math.Float32frombits(binary.LittleEndian.Uint32(rec[8+f*4:])))
		}
		if ring[i].t != 0 && ring[i].t%minSlots != int64(i) {
			return errors.New("metrics.bin slot tidak konsisten")
		}
		if ring[i].t > limit {
			ring[i] = slot{}
			continue
		}
		last = max(last, ring[i].t)
	}
	s.mu.Lock()
	s.min = ring
	if last > 0 {
		s.lastT = max(s.lastT, (last+1)*60-1)
	}
	s.mu.Unlock()
	return nil
}
