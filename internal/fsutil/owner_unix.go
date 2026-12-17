//go:build unix

package fsutil

import (
	"os"
	"syscall"
)

func copyOwner(fi os.FileInfo, dst string) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(dst, int(st.Uid), int(st.Gid))
	}
}
