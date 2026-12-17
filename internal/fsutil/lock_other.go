//go:build !unix

package fsutil

import "errors"

var ErrLocked = errors.New("lock dipegang proses lain")

// Non-unix hanya untuk pengembangan: tanpa lock antar-proses.
func lock(string, bool) (func(), error) { return func() {}, nil }
