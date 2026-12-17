// Package auth: hash password argon2id, sesi login, CSRF, dan pembatas IP.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonMem     = 64 * 1024
	argonTime    = 3
	argonThreads = 2
	MinPassword  = 12
	cookieName   = "saring_session"
	sessionTTL   = 12 * time.Hour
	maxFails     = 5
	failWindow   = 15 * time.Minute
)

var (
	ErrTooMany   = errors.New("terlalu banyak percobaan login, coba lagi nanti")
	ErrWrongPass = errors.New("password salah")
	ErrShortPass = fmt.Errorf("password minimal %d karakter", MinPassword)
)

// HashPassword menghasilkan hash format PHC "$argon2id$v=19$m=...,t=...,p=...$salt$hash".
func HashPassword(pw string) (string, error) {
	if len(pw) < MinPassword {
		return "", ErrShortPass
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := argon2.IDKey([]byte(pw), salt, argonTime, argonMem, argonThreads, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMem, argonTime, argonThreads, enc.EncodeToString(salt), enc.EncodeToString(h)), nil
}

// VerifyPassword membandingkan pw dengan hash secara constant-time.
func VerifyPassword(hash, pw string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || m > 1<<22 || t > 16 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[4])
	want, err2 := enc.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// RandomPassword membuat password acak 20 karakter (base64url).
func RandomPassword() string {
	b := make([]byte, 15)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

type session struct {
	expires time.Time
	csrf    string
}

// Sessions menyimpan sesi di memori (hilang saat restart; admin login ulang).
type Sessions struct {
	Hash   func() string // mengembalikan hash password terkini
	Secret []byte        // untuk HMAC token CSRF
	Now    func() time.Time

	mu    sync.Mutex
	byID  map[string]*session
	fails map[string][]time.Time
}

func (s *Sessions) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func randID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ClientIP mengambil IP dari RemoteAddr (tidak mempercayai header proxy).
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Login memverifikasi password dan memasang cookie sesi.
const maxVerify = 2

var (
	verifySem      = make(chan struct{}, maxVerify)
	verifyPassword = VerifyPassword // diganti di test
)

func (s *Sessions) Login(w http.ResponseWriter, r *http.Request, pw string) error {
	ip := ClientIP(r)
	s.mu.Lock()
	if s.byID == nil {
		s.byID, s.fails = map[string]*session{}, map[string][]time.Time{}
	}
	now := s.now()
	recent := s.fails[ip][:0]
	for _, t := range s.fails[ip] {
		if now.Sub(t) < failWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxFails {
		s.fails[ip] = recent
		s.mu.Unlock()
		return ErrTooMany
	}
	// Catat percobaan sebelum verifikasi: permintaan paralel dari satu IP
	// tidak bisa melewati batas. Dihapus lagi bila login berhasil.
	s.fails[ip] = append(recent, now)
	s.mu.Unlock()

	// argon2 memakai 64 MiB per verifikasi; batasi yang berjalan bersamaan
	// supaya banjir POST /login tidak menghabiskan RAM.
	select {
	case verifySem <- struct{}{}:
	case <-r.Context().Done():
		return r.Context().Err()
	}
	ok := verifyPassword(s.Hash(), pw)
	<-verifySem
	if !ok {
		return ErrWrongPass
	}
	id := randID()
	s.mu.Lock()
	delete(s.fails, ip)
	for k, v := range s.byID { // bersihkan sesi kedaluwarsa
		if now.After(v.expires) {
			delete(s.byID, k)
		}
	}
	s.byID[id] = &session{expires: now.Add(sessionTTL), csrf: s.mac(id)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	return nil
}

func (s *Sessions) mac(id string) string {
	m := hmac.New(sha256.New, s.Secret)
	m.Write([]byte(id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Sessions) lookup(r *http.Request) (*session, string) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.byID[c.Value]
	if v == nil || s.now().After(v.expires) {
		delete(s.byID, c.Value)
		return nil, ""
	}
	return v, c.Value
}

// Logout menghapus sesi dan cookie.
func (s *Sessions) Logout(w http.ResponseWriter, r *http.Request) {
	if _, id := s.lookup(r); id != "" {
		s.mu.Lock()
		delete(s.byID, id)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// Valid melaporkan apakah permintaan membawa sesi yang masih berlaku.
func (s *Sessions) Valid(r *http.Request) bool {
	v, _ := s.lookup(r)
	return v != nil
}

// LogoutAll menghapus semua sesi (dipakai setelah ganti password).
func (s *Sessions) LogoutAll() {
	s.mu.Lock()
	s.byID = map[string]*session{}
	s.mu.Unlock()
}

// Require mengalihkan ke /login bila belum ada sesi valid.
func (s *Sessions) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v, _ := s.lookup(r); v == nil {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.Error(w, "belum login", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// CSRFToken mengembalikan token untuk sesi permintaan ini ("" bila tidak login).
func (s *Sessions) CSRFToken(r *http.Request) string {
	if v, _ := s.lookup(r); v != nil {
		return v.csrf
	}
	return ""
}

// CheckCSRF menolak metode selain GET/HEAD tanpa token yang cocok (form "csrf"
// atau header X-CSRF-Token).
func (s *Sessions) CheckCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			want := s.CSRFToken(r)
			got := r.Header.Get("X-CSRF-Token")
			if got == "" {
				got = r.PostFormValue("csrf")
			}
			if want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				http.Error(w, "token CSRF tidak sah", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// AllowCIDR menolak (403) klien di luar daftar prefix.
func AllowCIDR(cidrs []string, next http.Handler) http.Handler {
	var ps []netip.Prefix
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			ps = append(ps, p)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, err := netip.ParseAddr(ClientIP(r))
		if err == nil {
			a = a.Unmap()
			for _, p := range ps {
				if p.Contains(a) {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		http.Error(w, "akses ditolak", http.StatusForbidden)
	})
}
