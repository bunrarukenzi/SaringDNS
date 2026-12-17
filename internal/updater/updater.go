// Package updater mengunduh daftar Trust Positif dan menukarnya ke CDB aktif.
package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"github.com/bunrarukenzi/SaringDNS/internal/cdbstore"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/domains"
	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
)

const (
	ActiveFile   = "trustpositif.cdb"
	downloadFile = "download.tmp"
	pendingFile  = "pending.txt"
	Tag          = "trustpositif"
)

// ErrBusy dikembalikan bila update lain sedang berjalan.
var ErrBusy = errors.New("update sedang berjalan")

type Result struct {
	Count       int
	Stats       domains.ParseStats
	NotModified bool
	Rejected    bool
	Reason      string
}

type Updater struct {
	Cfg     *config.Config
	State   *state.Store
	HTTP    *http.Client
	Backoff []time.Duration // jeda antar percobaan; nil = 5s, 30s, 2m
	Now     func() time.Time

	mu sync.Mutex
}

type rejectErr struct{ reason string }

func (e rejectErr) Error() string { return e.reason }

type httpStatusErr struct{ code int }

func (e httpStatusErr) Error() string { return fmt.Sprintf("HTTP %d dari sumber", e.code) }

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) path(name string) string { return filepath.Join(u.Cfg.Paths.DataDir, name) }

// Run mengunduh daftar terbaru dan mengaktifkannya bila lolos validasi.
// force=true melewati pengecekan penurunan drastis (bukan batas minimum).
func (u *Updater) Run(ctx context.Context, force bool) (Result, error) {
	unlock, err := u.acquire()
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	return u.run(ctx, force)
}

// lockFile mengambil lock antar-proses: daemon dan `saring update` tidak
// boleh menulis download.tmp bersamaan.
func (u *Updater) lockFile() (func(), error) {
	unlock, err := fsutil.TryLock(u.path("update.lock"))
	if errors.Is(err, fsutil.ErrLocked) {
		return nil, ErrBusy
	}
	return unlock, err
}

// acquire mengambil lock dalam proses lalu lock antar-proses.
func (u *Updater) acquire() (func(), error) {
	if !u.mu.TryLock() {
		return nil, ErrBusy
	}
	unlock, err := u.lockFile()
	if err != nil {
		u.mu.Unlock()
		return nil, err
	}
	return func() { unlock(); u.mu.Unlock(); debug.FreeOSMemory() }, nil
}

// RunAsync memulai update di goroutine. false bila update lain sedang berjalan.
func (u *Updater) RunAsync(force bool) bool {
	unlock, err := u.acquire()
	if err != nil {
		return false
	}
	go func() {
		defer unlock()
		if r, err := u.run(context.Background(), force); err != nil {
			log.Printf("updater: %v", err)
		} else if !r.NotModified {
			log.Printf("updater: aktif %d domain", r.Count)
		}
	}()
	return true
}

func (u *Updater) run(ctx context.Context, force bool) (Result, error) {
	_ = u.State.Mutate(func(s *state.State) { s.Update.LastAttempt = u.now() })
	etag, lastMod, notMod, err := u.download(ctx)
	if err != nil {
		u.fail(err)
		return Result{}, err
	}
	if notMod {
		_ = u.State.Mutate(func(s *state.State) {
			s.Update.LastError = ""
			s.Update.AddHistory(state.UpdateRecord{At: u.now(), Result: "unchanged", Count: s.Update.ActiveCount})
		})
		return Result{NotModified: true}, nil
	}
	r, err := u.activate(u.path(downloadFile), force)
	if err != nil {
		if r.Rejected && r.Reason == reasonDrop {
			_ = os.Rename(u.path(downloadFile), u.path(pendingFile))
		} else {
			os.Remove(u.path(downloadFile))
		}
		return r, err
	}
	os.Remove(u.path(downloadFile))
	_ = u.State.Mutate(func(s *state.State) {
		s.Update.ETag, s.Update.LastModified = etag, lastMod
	})
	return r, nil
}

// AcceptPending mengaktifkan daftar yang sebelumnya ditolak karena turun
// drastis, tanpa mengunduh ulang.
func (u *Updater) AcceptPending(ctx context.Context) (Result, error) {
	unlock, err := u.acquire()
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	p := u.path(pendingFile)
	if _, err := os.Stat(p); err != nil {
		return Result{}, errors.New("tidak ada daftar yang menunggu persetujuan")
	}
	r, err := u.activate(p, true)
	if err != nil {
		return r, err
	}
	os.Remove(p)
	// ETag tidak diketahui untuk file pending; kosongkan agar unduhan berikutnya penuh.
	_ = u.State.Mutate(func(s *state.State) { s.Update.ETag, s.Update.LastModified = "", "" })
	return r, nil
}

const reasonDrop = "drop"

// activate mem-parse src, memvalidasi, dan membangun CDB aktif secara atomik.
func (u *Updater) activate(src string, force bool) (Result, error) {
	active := u.State.Get().Update.ActiveCount
	f, err := os.Open(src)
	if err != nil {
		u.fail(err)
		return Result{}, err
	}
	defer f.Close()

	var res Result
	count, err := cdbstore.BuildAtomic(u.path(ActiveFile), Tag, func(add func(string) error) error {
		var addErr error
		st, perr := domains.ParseList(f, func(d string) {
			if addErr == nil {
				addErr = add(d)
			}
		})
		res.Stats = st
		if perr != nil {
			return perr
		}
		if addErr != nil {
			return addErr
		}
		if st.Valid < u.Cfg.Update.MinDomains {
			return rejectErr{fmt.Sprintf("daftar terlalu sedikit: %d domain valid (minimum %d)", st.Valid, u.Cfg.Update.MinDomains)}
		}
		limit := active * (100 - u.Cfg.Update.MaxDropPercent) / 100
		if !force && active > 0 && st.Valid < limit {
			return rejectErr{reasonDrop}
		}
		return nil
	})
	var rj rejectErr
	if errors.As(err, &rj) {
		res.Rejected = true
		res.Count = res.Stats.Valid
		if rj.reason == reasonDrop {
			res.Reason = reasonDrop
			msg := fmt.Sprintf("jumlah domain turun dari %d ke %d (lebih dari %d%%); menunggu persetujuan admin", active, res.Stats.Valid, u.Cfg.Update.MaxDropPercent)
			_ = u.State.Mutate(func(s *state.State) {
				s.Update.PendingCount = res.Stats.Valid
				s.Update.PendingReason = msg
				s.Update.LastError = msg
				s.Update.AddHistory(state.UpdateRecord{At: u.now(), Result: "rejected", Count: res.Stats.Valid, Message: msg})
			})
			return res, errors.New(msg)
		}
		res.Reason = rj.reason
		u.record(rj, "rejected", res.Stats.Valid)
		return res, rj
	}
	if err != nil {
		u.fail(err)
		return res, err
	}
	res.Count = count
	_ = u.State.Mutate(func(s *state.State) {
		s.Update.PrevCount = s.Update.ActiveCount
		s.Update.PublicSuffixRejected = res.Stats.PublicSuffix
		s.Update.AddHistory(state.UpdateRecord{At: u.now(), Result: "ok", Count: count})
		s.Update.ActiveCount = count
		s.Update.LastSuccess = u.now()
		s.Update.LastError = ""
		s.Update.PendingCount = 0
		s.Update.PendingReason = ""
	})
	return res, nil
}

func (u *Updater) fail(err error) { u.record(err, "failed", 0) }

// record menyimpan error terakhir dan menambah riwayat.
func (u *Updater) record(err error, result string, count int) {
	_ = u.State.Mutate(func(s *state.State) {
		s.Update.LastError = err.Error()
		s.Update.AddHistory(state.UpdateRecord{At: u.now(), Result: result, Count: count, Message: err.Error()})
	})
}

// download menyimpan isi sumber ke download.tmp dengan retry + backoff.
func (u *Updater) download(ctx context.Context) (etag, lastMod string, notMod bool, err error) {
	backoff := u.Backoff
	if backoff == nil {
		backoff = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute}
	}
	for attempt := 0; ; attempt++ {
		etag, lastMod, notMod, err = u.downloadOnce(ctx)
		var hs httpStatusErr
		retryable := err != nil && !(errors.As(err, &hs) && hs.code < 500)
		if !retryable || attempt >= len(backoff) || ctx.Err() != nil {
			return
		}
		select {
		case <-time.After(backoff[attempt]):
		case <-ctx.Done():
			return "", "", false, ctx.Err()
		}
	}
}

func (u *Updater) downloadOnce(ctx context.Context) (string, string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.Cfg.Update.SourceURL, nil)
	if err != nil {
		return "", "", false, err
	}
	req.Header.Set("User-Agent", "saring-updater")
	st := u.State.Get().Update
	if st.ActiveCount > 0 {
		if st.ETag != "" {
			req.Header.Set("If-None-Match", st.ETag)
		}
		if st.LastModified != "" {
			req.Header.Set("If-Modified-Since", st.LastModified)
		}
	}
	client := u.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return "", "", true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", false, httpStatusErr{resp.StatusCode}
	}
	tmp := u.path(downloadFile)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return "", "", false, err
	}
	_, err = io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return "", "", false, err
	}
	return resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), false, nil
}
