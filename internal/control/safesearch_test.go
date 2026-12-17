package control

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
)

func ss(services []string, mode string, subnets ...string) config.SafeSearch {
	return config.SafeSearch{Services: services, YouTubeMode: mode, Subnets: subnets}
}

func TestSafeSearchCommand(t *testing.T) {
	cmd, err := SafeSearchCommand(ss([]string{"bing"}, "moderate", "10.1.0.0/16", "2001:db8::/48"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`saringSafeClients:addMask("2001:db8::/48")`, `saringSafeAll = false`, `"www.bing.com"`, `saringSafeNames = newDNSNameSet()`} {
		if !strings.Contains(cmd, w) {
			t.Errorf("missing %s in %s", w, cmd)
		}
	}
	r := &rec{}
	if err := ApplySafeSearch(context.Background(), r, "c", config.SafeSearch{}, ss(nil, "moderate", `x"); os.execute("id`)); err == nil || len(r.calls) != 0 {
		t.Errorf("bad CIDR: err=%v calls=%v", err, r.calls)
	}
}

func TestApplySafeSearchYouTubeMode(t *testing.T) {
	r := &rec{}
	old, cur := ss([]string{"youtube"}, "moderate"), ss([]string{"youtube"}, "strict")
	if err := ApplySafeSearch(context.Background(), r, "c", old, cur); err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, c := range r.calls {
		all += strings.Join(c, " ") + "\n"
	}
	if !strings.Contains(all, `unbound-control view_local_data safesearch www.youtube.com. 300 IN CNAME restrict.youtube.com.`) {
		t.Errorf("no unbound update:\n%s", all)
	}
	if !strings.Contains(all, `getPool("safesearch"):getCache():expungeByName(newDNSName("www.youtube.com."), DNSQType.ANY, false)`) {
		t.Errorf("no expunge:\n%s", all)
	}
}

func TestApplySafeSearchSubnetOnly(t *testing.T) {
	r := &rec{}
	if err := ApplySafeSearch(context.Background(), r, "c", ss([]string{"google"}, "moderate"), ss([]string{"google"}, "moderate", "10.1.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 1 || r.calls[0][0] != "dnsdist" || strings.Contains(r.calls[0][5], "expunge") {
		t.Errorf("calls %v", r.calls)
	}
}

func TestApplySafeSearchServiceOff(t *testing.T) {
	r := &rec{}
	if err := ApplySafeSearch(context.Background(), r, "c", ss([]string{"google", "bing"}, "moderate"), ss([]string{"google"}, "moderate")); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 2 || !strings.Contains(r.calls[1][5], `newDNSName("www.bing.com.")`) || strings.Contains(r.calls[1][5], "google") {
		t.Errorf("calls %v", r.calls)
	}
}

// failOn menggagalkan panggilan yang argumennya memuat sub.
type failOn struct {
	rec
	sub string
}

func (f *failOn) Run(ctx context.Context, n string, a ...string) ([]byte, error) {
	f.rec.Run(ctx, n, a...)
	if strings.Contains(strings.Join(a, " "), f.sub) {
		return nil, errors.New("gagal")
	}
	return nil, nil
}

func idx(calls [][]string, want string) int {
	for i, c := range calls {
		if strings.Join(c, " ") == want {
			return i
		}
	}
	return -1
}

// unbound menolak menambah CNAME ke nama yang sudah punya data; data lama
// harus dihapus dulu.
func TestApplySafeSearchYouTubeModeRemovesFirst(t *testing.T) {
	r := &rec{}
	if err := ApplySafeSearch(context.Background(), r, "c", ss([]string{"youtube"}, "moderate"), ss([]string{"youtube"}, "strict")); err != nil {
		t.Fatal(err)
	}
	rm := idx(r.calls, "unbound-control view_local_data_remove safesearch www.youtube.com.")
	add := idx(r.calls, "unbound-control view_local_data safesearch www.youtube.com. 300 IN CNAME restrict.youtube.com.")
	if rm < 0 || add < 0 || rm > add {
		t.Errorf("remove %d add %d", rm, add)
	}
}

func TestApplySafeSearchExpungeFailureIsNotError(t *testing.T) {
	r := &failOn{sub: "expungeByName"}
	if err := ApplySafeSearch(context.Background(), r, "c", ss([]string{"youtube"}, "moderate"), ss([]string{"youtube"}, "strict")); err != nil {
		t.Errorf("expunge failure must not fail apply: %v", err)
	}
}

func TestApplySafeSearchRestoresUnboundWhenDnsdistFails(t *testing.T) {
	r := &failOn{sub: "saringSafeNames"}
	if err := ApplySafeSearch(context.Background(), r, "c", ss([]string{"youtube"}, "moderate"), ss([]string{"youtube"}, "strict")); err == nil {
		t.Fatal("want error")
	}
	fail := -1
	for i, c := range r.calls {
		if strings.Contains(strings.Join(c, " "), "saringSafeNames") {
			fail = i
		}
	}
	if restore := idx(r.calls, "unbound-control view_local_data safesearch www.youtube.com. 300 IN CNAME restrictmoderate.youtube.com."); fail < 0 || restore < fail {
		t.Errorf("old mode not restored: %v", r.calls)
	}
}
