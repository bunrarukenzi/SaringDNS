// Package state menyimpan status update dan rahasia login di satu file JSON.
package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"sync"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
)

type UpdateStatus struct {
	LastAttempt   time.Time `json:"last_attempt"`
	LastSuccess   time.Time `json:"last_success"`
	ActiveCount   int       `json:"active_count"`
	LastError     string    `json:"last_error"`
	PendingCount  int       `json:"pending_count"`  // daftar yang ditolak karena turun drastis
	PendingReason string    `json:"pending_reason"` // menunggu admin menekan "Terima"
	ETag          string    `json:"etag"`
	LastModified  string    `json:"last_modified"`
	// Untuk halaman Trust Positif.
	PrevCount            int            `json:"prev_count"`             // jumlah aktif sebelum update sukses terakhir
	PublicSuffixRejected int            `json:"public_suffix_rejected"` // dari daftar aktif terakhir
	History              []UpdateRecord `json:"history,omitempty"`      // terbaru dulu, maks HistoryMax
}

// HistoryMax adalah jumlah riwayat update yang disimpan.
const HistoryMax = 30

// UpdateRecord adalah satu percobaan update.
// Result: "ok", "unchanged", "rejected", atau "failed".
type UpdateRecord struct {
	At      time.Time `json:"at"`
	Result  string    `json:"result"`
	Count   int       `json:"count,omitempty"`
	Message string    `json:"message,omitempty"`
}

// AddHistory menambah r di depan riwayat dan memangkasnya ke HistoryMax.
func (u *UpdateStatus) AddHistory(r UpdateRecord) {
	u.History = append([]UpdateRecord{r}, u.History...)
	if len(u.History) > HistoryMax {
		u.History = u.History[:HistoryMax]
	}
}

type State struct {
	Update        UpdateStatus `json:"update"`
	PasswordHash  string       `json:"password_hash"`
	SessionSecret []byte       `json:"session_secret"`
}

// Store aman dipakai beberapa proses (daemon dan CLI): setiap Get membaca
// ulang file bila berubah, dan Mutate memegang flock selama baca-ubah-tulis.
type Store struct {
	mu   sync.Mutex
	path string
	cur  State
	mod  time.Time
	size int64
}

// Open membaca state dari path; file yang belum ada menghasilkan State kosong.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	if err := s.reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// reload membaca file bila mtime/ukurannya berbeda dari yang terakhir dibaca.
// Dipanggil dengan s.mu terkunci.
func (s *Store) reload() error {
	fi, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.ModTime().Equal(s.mod) && fi.Size() == s.size {
		return nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var next State
	if err := json.Unmarshal(b, &next); err != nil {
		return err
	}
	s.cur, s.mod, s.size = next, fi.ModTime(), fi.Size()
	return nil
}

// Get mengembalikan salinan state.
func (s *Store) Get() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		log.Printf("state: baca ulang %s: %v", s.path, err)
	}
	c := s.cur
	c.SessionSecret = bytes.Clone(s.cur.SessionSecret)
	return c
}

// Mutate menerapkan fn lalu menulis file secara atomik (mode 0600).
// Bila penulisan gagal, state di memori tidak berubah.
func (s *Store) Mutate(fn func(*State)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.reload(); err != nil {
		return err
	}
	next := s.cur
	next.SessionSecret = bytes.Clone(s.cur.SessionSecret)
	fn(&next)
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o600)
	}
	if err == nil {
		err = os.Rename(tmp, s.path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	s.cur = next
	if fi, err := os.Stat(s.path); err == nil {
		s.mod, s.size = fi.ModTime(), fi.Size()
	}
	return nil
}
