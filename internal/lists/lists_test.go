package lists

import (
	"reflect"
	"testing"

	"github.com/bunrarukenzi/SaringDNS/internal/cdbstore"
	"github.com/bunrarukenzi/SaringDNS/internal/render"
)

func mustVerdict(t *testing.T, dir, name string) Verdict {
	t.Helper()
	v, err := Check(dir, name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAddWhitelistWildcard(t *testing.T) {
	dir := t.TempDir()
	if err := Add(dir, Whitelist, "*.A.com"); err != nil {
		t.Fatal(err)
	}
	if err := Add(dir, Whitelist, "b.com"); err != nil {
		t.Fatal(err)
	}
	f := render.CDBFiles(dir)
	if ok, _ := cdbstore.LookupExact(f.WhitelistSuffix, "a.com"); !ok {
		t.Error("a.com missing from suffix CDB")
	}
	if ok, _ := cdbstore.LookupExact(f.WhitelistExact, "b.com"); !ok {
		t.Error("b.com missing from exact CDB")
	}
	if ok, _ := cdbstore.LookupExact(f.WhitelistExact, "a.com"); ok {
		t.Error("a.com leaked into exact CDB")
	}
	got, _ := List(dir, Whitelist)
	if !reflect.DeepEqual(got, []string{"*.a.com", "b.com"}) {
		t.Errorf("list %v", got)
	}
	if v := mustVerdict(t, dir, "x.a.com"); v.List != "whitelist" || v.Match != "suffix" {
		t.Errorf("verdict %+v", v)
	}
	if v := mustVerdict(t, dir, "x.b.com"); v.List != "" {
		t.Errorf("exact whitelist matched subdomain: %+v", v)
	}
}

func TestWhitelistBeatsBlocklist(t *testing.T) {
	dir := t.TempDir()
	cdbstore.BuildAtomic(render.CDBFiles(dir).TrustPositif, "trustpositif", func(add func(string) error) error {
		return add("blocked.test")
	})
	if v := mustVerdict(t, dir, "sub.blocked.test"); v.List != "trustpositif" || !v.Blocked() {
		t.Fatalf("verdict %+v", v)
	}
	Add(dir, Whitelist, "sub.blocked.test")
	if v := mustVerdict(t, dir, "sub.blocked.test"); v.List != "whitelist" {
		t.Errorf("verdict %+v", v)
	}
	if v := mustVerdict(t, dir, "blocked.test"); v.List != "trustpositif" {
		t.Errorf("parent should stay blocked: %+v", v)
	}
	Add(dir, Custom, "*.judi.test")
	if v := mustVerdict(t, dir, "x.judi.test"); v.List != "custom" {
		t.Errorf("custom verdict %+v", v)
	}
}

func TestAddRejectsInvalid(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"", "1.2.3.4", "a..com", "*.", "http://x.com"} {
		if err := Add(dir, Whitelist, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := Add(dir, Kind("evil"), "a.com"); err == nil {
		t.Error("accepted unknown kind")
	}
}

func TestRemove(t *testing.T) {
	dir := t.TempDir()
	Add(dir, Custom, "a.com")
	Add(dir, Custom, "b.com")
	if err := Remove(dir, Custom, "a.com"); err != nil {
		t.Fatal(err)
	}
	if v := mustVerdict(t, dir, "a.com"); v.List != "" {
		t.Errorf("still blocked %+v", v)
	}
	if err := Remove(dir, Custom, "zzz.com"); err == nil {
		t.Error("removing missing entry should error")
	}
	got, _ := List(dir, Custom)
	if !reflect.DeepEqual(got, []string{"b.com"}) {
		t.Errorf("list %v", got)
	}
}

func TestRebuildFromText(t *testing.T) {
	dir := t.TempDir()
	Add(dir, Custom, "a.com")
	f := render.CDBFiles(dir)
	if _, err := cdbstore.BuildAtomic(f.Custom, "x", func(func(string) error) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := Rebuild(dir); err != nil {
		t.Fatal(err)
	}
	if ok, _ := cdbstore.LookupExact(f.Custom, "a.com"); !ok {
		t.Error("rebuild lost entry")
	}
}
