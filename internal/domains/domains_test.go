package domains

import (
	"reflect"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	ok := map[string]string{
		"Example.COM.":             "example.com",
		" www.a.id \r":             "www.a.id",
		"xn--bcher-kva.de":         "xn--bcher-kva.de",
		"_dmarc.a.com":             "_dmarc.a.com",
		"a-b.c0.id":                "a-b.c0.id",
		"mature-sex-.blogspot.com": "mature-sex-.blogspot.com",
		"-slot-77.91n.net":         "-slot-77.91n.net",
	}
	for in, want := range ok {
		got, valid := Normalize(in)
		if !valid || got != want {
			t.Errorf("Normalize(%q) = %q,%v want %q", in, got, valid, want)
		}
	}
	long := strings.Repeat("a", 64) + ".com"
	tooLong := strings.Repeat(strings.Repeat("a", 60)+".", 5) + "com"
	for _, in := range []string{"", "  ", "1.2.3.4", "::1", "http://a.com/x", "a..com", long, "*", "*.a.com", "a com", "com.", tooLong, "a.com/x", "user@a.com"} {
		if got, valid := Normalize(in); valid {
			t.Errorf("Normalize(%q) = %q,true want invalid", in, got)
		}
	}
}

func TestParseList(t *testing.T) {
	var got []string
	st, err := ParseList(strings.NewReader("\ufeffA.com\r\n# c\n\nb.com\na.com\nbad..x\n"), func(d string) { got = append(got, d) })
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"a.com", "b.com"}) {
		t.Errorf("got %v", got)
	}
	if st != (ParseStats{Valid: 2, Invalid: 1, Duplicate: 1}) {
		t.Errorf("stats %+v", st)
	}
}

func TestParseListNoTrailingNewline(t *testing.T) {
	var got []string
	st, err := ParseList(strings.NewReader("a.com\nb.com"), func(d string) { got = append(got, d) })
	if err != nil || st.Valid != 2 || len(got) != 2 {
		t.Fatalf("got %v %+v %v", got, st, err)
	}
}

func TestParseWhitelistEntry(t *testing.T) {
	e, err := ParseWhitelistEntry("*.A.com")
	if err != nil || e != (WhitelistEntry{Domain: "a.com", Suffix: true}) {
		t.Errorf("got %+v %v", e, err)
	}
	e, err = ParseWhitelistEntry("a.com")
	if err != nil || e != (WhitelistEntry{Domain: "a.com", Suffix: false}) {
		t.Errorf("got %+v %v", e, err)
	}
	for _, bad := range []string{"*.", "*", "", "*.*.a.com", "a..com"} {
		if _, err := ParseWhitelistEntry(bad); err == nil {
			t.Errorf("ParseWhitelistEntry(%q) want error", bad)
		}
	}
	if (WhitelistEntry{Domain: "a.com", Suffix: true}).String() != "*.a.com" {
		t.Error("String suffix")
	}
}

// Entri public suffix di daftar yang dicocokkan per suffix akan memblokir
// seluruh zona (mis. semua *.co.id), jadi harus ditolak.
func TestParseListRejectsPublicSuffix(t *testing.T) {
	var got []string
	st, err := ParseList(strings.NewReader("co.id\nblogspot.com\ngithub.io\nmy.id\nexample.co.id\njudi.blogspot.com\n"), func(d string) { got = append(got, d) })
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"example.co.id", "judi.blogspot.com"}) {
		t.Errorf("emitted %v", got)
	}
	if st.PublicSuffix != 4 || st.Valid != 2 {
		t.Errorf("stats %+v", st)
	}
}
