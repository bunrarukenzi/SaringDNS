package render

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/bunrarukenzi/SaringDNS/internal/cdbstore"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
)

// LoadSecrets membaca <DataDir>/secrets.json; bila belum ada, membuatnya
// dengan kunci acak (mode 0600).
func LoadSecrets(dataDir string) (Secrets, error) {
	p := filepath.Join(dataDir, "secrets.json")
	var s Secrets
	b, err := os.ReadFile(p)
	if err == nil {
		return s, json.Unmarshal(b, &s)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return s, err
	}
	rnd := func() string {
		var k [32]byte
		_, _ = rand.Read(k[:])
		return base64.StdEncoding.EncodeToString(k[:])
	}
	s = Secrets{ConsoleKey: rnd(), WebAPIKey: rnd()}
	b, _ = json.MarshalIndent(s, "", "  ")
	return s, fsutil.WriteAtomic(p, b, 0o600)
}

// PrepareData membuat DataDir, membersihkan file temp, dan memastikan semua
// CDB ada (kosong bila belum pernah dibangun) agar dnsdist selalu bisa start.
func PrepareData(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return err
	}
	if err := cdbstore.CleanupTemps(dataDir); err != nil {
		return err
	}
	for _, f := range CDBFiles(dataDir).All() {
		if err := cdbstore.EnsureEmpty(f); err != nil {
			return err
		}
	}
	return nil
}

// WriteConfigs merender dnsdist.conf (0640, owner lama dipertahankan) dan
// saring.conf untuk unbound.
func WriteConfigs(cfg *config.Config) error {
	sec, err := LoadSecrets(cfg.Paths.DataDir)
	if err != nil {
		return err
	}
	d, err := Dnsdist(cfg, sec, TLSFor(cfg))
	if err != nil {
		return err
	}
	u, err := Unbound(cfg)
	if err != nil {
		return err
	}
	ss, err := UnboundSafeSearch(cfg)
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(SafeSearchPath(cfg), ss, 0o644); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(cfg.Paths.DnsdistConf, d, 0o640); err != nil {
		return err
	}
	return fsutil.WriteAtomic(cfg.Paths.UnboundConf, u, 0o644)
}
