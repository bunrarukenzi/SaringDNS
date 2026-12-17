package metrics

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
)

// ReadCPU membaca baris "cpu" dari /proc/stat: idle (idle+iowait) dan total jiffies.
func ReadCPU(r io.Reader) (idle, total uint64, err error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		for i, x := range f[1:] {
			n, err := strconv.ParseUint(x, 10, 64)
			if err != nil {
				return 0, 0, err
			}
			total += n
			if i == 3 || i == 4 { // idle, iowait
				idle += n
			}
		}
		return idle, total, nil
	}
	return 0, 0, errors.New("baris cpu tidak ada")
}

// ReadMemPct menghitung RAM terpakai (%) dari /proc/meminfo.
func ReadMemPct(r io.Reader) (float64, error) {
	var total, avail float64
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseFloat(f[1], 64)
		switch f[0] {
		case "MemTotal:":
			total = n
		case "MemAvailable:":
			avail = n
		}
	}
	if total == 0 {
		return 0, errors.New("MemTotal tidak ada")
	}
	return (total - avail) / total * 100, nil
}
