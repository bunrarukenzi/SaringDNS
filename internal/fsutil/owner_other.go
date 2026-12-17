//go:build !unix

package fsutil

import "os"

func copyOwner(os.FileInfo, string) {}
