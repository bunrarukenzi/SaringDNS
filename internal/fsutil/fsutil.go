// Package fsutil: penulisan file atomik yang mempertahankan owner file lama.
package fsutil

import "os"

// WriteAtomic menulis b ke path lewat file sementara + rename. Bila path
// sudah ada, owner/group-nya dipertahankan (penting untuk dnsdist.conf yang
// dibaca grup _dnsdist).
func WriteAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if fi, err := os.Stat(path); err == nil {
		copyOwner(fi, tmp)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
