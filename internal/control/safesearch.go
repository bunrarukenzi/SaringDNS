package control

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/localdns"
	"github.com/bunrarukenzi/SaringDNS/internal/safesearch"
)

// SafeSearchCommand membangun Lua yang mengganti variabel global SafeSearch
// di dnsdist yang berjalan (lihat dnsdist.conf.tmpl, aturan 1b).
func SafeSearchCommand(ss config.SafeSearch) (string, error) {
	var b strings.Builder
	b.WriteString("saringSafeNames = newDNSNameSet(); ")
	for _, n := range safesearch.Names(ss.Services) {
		fmt.Fprintf(&b, `saringSafeNames:add(newDNSName("%s")); `, n)
	}
	b.WriteString("saringSafeClients = newNMG(); ")
	for _, c := range ss.Subnets {
		if !config.ValidCIDR(c) {
			return "", fmt.Errorf("CIDR tidak sah: %q", c)
		}
		fmt.Fprintf(&b, `saringSafeClients:addMask("%s"); `, c)
	}
	fmt.Fprintf(&b, "saringSafeAll = %t", ss.AllClients)
	return b.String(), nil
}

// ApplySafeSearch memasang setelan SafeSearch cur ke unbound dan dnsdist yang
// berjalan, tanpa restart. old adalah setelan sebelumnya, untuk menentukan
// nama yang jawabannya di cache harus dibuang. Bila dnsdist gagal, view
// unbound dikembalikan ke mode lama; gagal membuang cache hanya dicatat.
func ApplySafeSearch(ctx context.Context, exec localdns.Runner, dnsdistConf string, old, cur config.SafeSearch) error {
	cmd, err := SafeSearchCommand(cur)
	if err != nil {
		return err
	}
	var stale []string
	ytChanged := old.YouTubeMode != cur.YouTubeMode
	if ytChanged {
		if err := setYouTubeView(ctx, exec, cur.YouTubeMode); err != nil {
			setYouTubeView(ctx, exec, old.YouTubeMode)
			return err
		}
		for _, r := range safesearch.Rewrites("youtube", cur.YouTubeMode) {
			stale = append(stale, r.Name)
		}
	}
	if _, err := exec.Run(ctx, "dnsdist", "-c", "-C", dnsdistConf, "-e", cmd); err != nil {
		if ytChanged {
			setYouTubeView(ctx, exec, old.YouTubeMode)
		}
		return err
	}
	// Nama yang berpindah pool (layanan dinyalakan/dimatikan) atau berganti target.
	before, after := safesearch.Names(old.Services), safesearch.Names(cur.Services)
	for _, n := range before {
		if !slices.Contains(after, n) {
			stale = append(stale, n)
		}
	}
	for _, n := range after {
		if !slices.Contains(before, n) {
			stale = append(stale, n)
		}
	}
	slices.Sort(stale)
	stale = slices.Compact(stale)
	if len(stale) == 0 {
		return nil
	}
	ex := make([]string, len(stale))
	for i, n := range stale {
		ex[i] = fmt.Sprintf(`getPool("safesearch"):getCache():expungeByName(newDNSName("%s."), DNSQType.ANY, false)`, n)
	}
	if _, err := exec.Run(ctx, "dnsdist", "-c", "-C", dnsdistConf, "-e", strings.Join(ex, "; ")); err != nil {
		// Setelan sudah berlaku; jawaban lama hilang sendiri setelah TTL.
		log.Printf("safesearch: buang cache: %v", err)
	}
	return nil
}

// setYouTubeView mengganti CNAME YouTube di view unbound. unbound menolak
// menambah CNAME ke nama yang sudah punya data, jadi data lama dihapus dulu.
func setYouTubeView(ctx context.Context, exec localdns.Runner, mode string) error {
	for _, r := range safesearch.Rewrites("youtube", mode) {
		if _, err := exec.Run(ctx, "unbound-control", "view_local_data_remove", "safesearch", r.Name+"."); err != nil {
			return fmt.Errorf("unbound-control: %w", err)
		}
		rr := fmt.Sprintf("%s. 300 IN CNAME %s.", r.Name, r.Target)
		if _, err := exec.Run(ctx, "unbound-control", "view_local_data", "safesearch", rr); err != nil {
			return fmt.Errorf("unbound-control: %w", err)
		}
	}
	return nil
}
