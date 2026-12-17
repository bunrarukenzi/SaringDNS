package metrics

import (
	"math"
	"strings"
	"testing"
)

func TestReadCPU(t *testing.T) {
	idle, total, err := ReadCPU(strings.NewReader("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n"))
	if err != nil || idle != 850 || total != 1000 {
		t.Errorf("idle %d total %d err %v", idle, total, err)
	}
}

func TestReadMemPct(t *testing.T) {
	p, err := ReadMemPct(strings.NewReader("MemTotal:       4000000 kB\nMemFree:  100 kB\nMemAvailable:   3000000 kB\n"))
	if err != nil || math.Abs(p-25) > 0.001 {
		t.Errorf("pct %v err %v", p, err)
	}
}
