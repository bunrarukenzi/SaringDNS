// Package control mengubah setelan dnsdist secara live lewat console.
package control

import (
	"context"
	"fmt"
	"strings"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/localdns"
)

// ACLCommand membangun ekspresi Lua setACL dari daftar CIDR yang sudah divalidasi.
func ACLCommand(cidrs []string) (string, error) {
	if len(cidrs) == 0 {
		return "", fmt.Errorf("ACL kosong")
	}
	cidrs = config.EffectiveACL(cidrs)
	q := make([]string, len(cidrs))
	for i, c := range cidrs {
		if !config.ValidCIDR(c) {
			return "", fmt.Errorf("CIDR tidak sah: %q", c)
		}
		q[i] = `"` + c + `"`
	}
	return "setACL({" + strings.Join(q, ", ") + "})", nil
}

// ApplyACL memasang ACL baru ke dnsdist yang berjalan tanpa restart.
func ApplyACL(ctx context.Context, exec localdns.Runner, confPath string, cidrs []string) error {
	cmd, err := ACLCommand(cidrs)
	if err != nil {
		return err
	}
	_, err = exec.Run(ctx, "dnsdist", "-c", "-C", confPath, "-e", cmd)
	return err
}
