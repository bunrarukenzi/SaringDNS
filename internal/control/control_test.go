package control

import (
	"context"
	"reflect"
	"testing"
)

type rec struct{ calls [][]string }

func (r *rec) Run(_ context.Context, n string, a ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{n}, a...))
	return nil, nil
}

func TestApplyACLCommand(t *testing.T) {
	r := &rec{}
	if err := ApplyACL(context.Background(), r, "/etc/dnsdist/dnsdist.conf", []string{"10.0.0.0/8", "2001:db8::/32"}); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"dnsdist", "-c", "-C", "/etc/dnsdist/dnsdist.conf", "-e", `setACL({"10.0.0.0/8", "2001:db8::/32", "127.0.0.0/8", "::1/128"})`}}
	if !reflect.DeepEqual(r.calls, want) {
		t.Errorf("calls %v", r.calls)
	}
}

func TestApplyACLRejectsInvalid(t *testing.T) {
	r := &rec{}
	for _, bad := range [][]string{{"10.0.0.0/33"}, {`x"); os.execute("id`}, {}} {
		if err := ApplyACL(context.Background(), r, "c", bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if len(r.calls) != 0 {
		t.Error("exec called for invalid ACL")
	}
}
