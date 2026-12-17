package localdns

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeRunner struct{ calls [][]string }

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return nil, nil
}

func newMgr(t *testing.T) (*Manager, *fakeRunner) {
	dir := t.TempDir()
	fr := &fakeRunner{}
	return &Manager{DataDir: dir, ConfPath: filepath.Join(dir, "saring-local.conf"), Exec: fr}, fr
}

func TestAddRecordCallsUnboundControl(t *testing.T) {
	m, fr := newMgr(t)
	if err := m.Add(context.Background(), Record{Name: "Router.Lan.", Type: "a", Value: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"unbound-control", "local_data", "router.lan. 300 IN A 10.0.0.1"}}
	if !reflect.DeepEqual(fr.calls, want) {
		t.Errorf("calls %v", fr.calls)
	}
	conf, _ := os.ReadFile(m.ConfPath)
	if !strings.Contains(string(conf), `local-data: "router.lan. 300 IN A 10.0.0.1"`) {
		t.Errorf("conf %s", conf)
	}
	rs, _ := m.List()
	if len(rs) != 1 || rs[0].Name != "router.lan" {
		t.Errorf("list %+v", rs)
	}
}

func TestAddRejectsBadValues(t *testing.T) {
	m, fr := newMgr(t)
	bad := []Record{
		{Name: "a.lan", Type: "A", Value: "999.1.1.1"},
		{Name: "a.lan", Type: "A", Value: "::1"},
		{Name: "a.lan", Type: "AAAA", Value: "10.0.0.1"},
		{Name: "a..lan", Type: "A", Value: "10.0.0.1"},
		{Name: "a.lan", Type: "TXT", Value: "x"},
		{Name: "a.lan", Type: "CNAME", Value: "bad host"},
		{Name: "not-ip", Type: "PTR", Value: "a.lan"},
		{Name: "a.lan", Type: "A", Value: "10.0.0.1", TTL: -5},
	}
	for _, r := range bad {
		if err := m.Add(context.Background(), r); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	if len(fr.calls) != 0 {
		t.Errorf("unbound-control called for invalid input: %v", fr.calls)
	}
}

func TestPTR(t *testing.T) {
	r := Record{Name: "10.0.0.1", Type: "PTR", Value: "router.lan"}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.RR() != "1.0.0.10.in-addr.arpa. 300 IN PTR router.lan." {
		t.Errorf("rr %s", r.RR())
	}
	r6 := Record{Name: "2001:db8::1", Type: "PTR", Value: "a.lan"}
	r6.Validate()
	if !strings.HasPrefix(r6.RR(), "1.0.0.0.") || !strings.Contains(r6.RR(), "8.b.d.0.1.0.0.2.ip6.arpa.") {
		t.Errorf("rr6 %s", r6.RR())
	}
}

func TestRemoveReaddsSiblings(t *testing.T) {
	m, fr := newMgr(t)
	ctx := context.Background()
	m.Add(ctx, Record{Name: "a.lan", Type: "A", Value: "10.0.0.1"})
	m.Add(ctx, Record{Name: "a.lan", Type: "AAAA", Value: "fd00::1"})
	fr.calls = nil
	if err := m.Remove(ctx, "a.lan", "A"); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"unbound-control", "local_data_remove", "a.lan."},
		{"unbound-control", "local_data", "a.lan. 300 IN AAAA fd00::1"},
	}
	if !reflect.DeepEqual(fr.calls, want) {
		t.Errorf("calls %v", fr.calls)
	}
	if err := m.Remove(ctx, "zzz.lan", "A"); err == nil {
		t.Error("want not found")
	}
}

func TestCNAMEConflict(t *testing.T) {
	m, _ := newMgr(t)
	ctx := context.Background()
	m.Add(ctx, Record{Name: "a.lan", Type: "A", Value: "10.0.0.1"})
	if err := m.Add(ctx, Record{Name: "a.lan", Type: "CNAME", Value: "b.lan"}); err == nil {
		t.Error("CNAME beside A accepted")
	}
}

// Cache paket dnsdist bisa menyimpan NXDOMAIN lama untuk nama itu sampai 1
// jam; setelah Add/Remove nama itu harus dibuang dari cache.
func TestAddRemoveExpungeDnsdistCache(t *testing.T) {
	m, fr := newMgr(t)
	m.DnsdistConf = "/etc/dnsdist/dnsdist.conf"
	want := []string{"dnsdist", "-c", "-C", "/etc/dnsdist/dnsdist.conf", "-e",
		`getPool(""):getCache():expungeByName(newDNSName("router.lan."), DNSQType.ANY, false)`}
	if err := m.Add(context.Background(), Record{Name: "router.lan", Type: "A", Value: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if got := fr.calls[len(fr.calls)-1]; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("after Add: %q", got)
	}
	fr.calls = nil
	if err := m.Remove(context.Background(), "router.lan", "A"); err != nil {
		t.Fatal(err)
	}
	if got := fr.calls[len(fr.calls)-1]; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("after Remove: %q", got)
	}
}
