//go:build !unix

package metrics

import "errors"

func DiskPct(string) (float64, error) { return 0, errors.New("tidak didukung") }
