package querylog

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	dnstap "github.com/dnstap/golang-dnstap"
	framestream "github.com/farsightsec/golang-framestream"
	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"
)

func TestRingWraps(t *testing.T) {
	l := New(3)
	for i := 0; i < 5; i++ {
		l.Add(Entry{Name: fmt.Sprintf("d%d.com", i)})
	}
	r := l.Recent(10, "")
	if len(r) != 3 || r[0].Name != "d4.com" || r[2].Name != "d2.com" {
		t.Errorf("recent %+v", r)
	}
	if got := l.Recent(10, "d3"); len(got) != 1 {
		t.Errorf("filter %+v", got)
	}
	if l.Totals().Total != 5 {
		t.Error("total")
	}
}

func TestTopAndBlocked(t *testing.T) {
	l := New(100)
	c := netip.MustParseAddr("10.0.0.1")
	for i := 0; i < 3; i++ {
		l.Add(Entry{Name: "judi.com", List: "trustpositif", Client: c})
	}
	l.Add(Entry{Name: "x.com", List: "custom", Client: netip.MustParseAddr("10.0.0.2")})
	l.Add(Entry{Name: "ok.com", List: "whitelist", Client: c})
	tb := l.TopBlocked(10)
	if len(tb) != 2 || tb[0] != (Count{"judi.com", 3}) {
		t.Errorf("top blocked %+v", tb)
	}
	tc := l.TopClients(1)
	if len(tc) != 1 || tc[0] != (Count{"10.0.0.1", 4}) {
		t.Errorf("top clients %+v", tc)
	}
	tot := l.Totals()
	if tot.Blocked["trustpositif"] != 3 || tot.Blocked["custom"] != 1 || tot.Blocked["whitelist"] != 0 {
		t.Errorf("totals %+v", tot)
	}
}

func TestKeyBound(t *testing.T) {
	m := map[string]int64{}
	for i := 0; i < maxKeys; i++ {
		m[fmt.Sprint(i)] = int64(i)
	}
	bump(m, "new")
	if len(m) > maxKeys/2+2 || m["new"] != 1 || m[fmt.Sprint(maxKeys-1)] == 0 {
		t.Errorf("len %d", len(m))
	}
}

func frame(t *testing.T, name, list string) []byte {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeA)
	msg.Response = true
	b, _ := msg.Pack()
	typ := dnstap.Message_CLIENT_RESPONSE
	dt := &dnstap.Dnstap{
		Type:    dnstap.Dnstap_MESSAGE.Enum(),
		Extra:   []byte(list),
		Message: &dnstap.Message{Type: &typ, ResponseMessage: b, QueryAddress: net.ParseIP("10.1.2.3").To4()},
	}
	out, err := proto.Marshal(dt)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func send(t *testing.T, sock string, frames ...[]byte) {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	w, err := framestream.NewWriter(conn, &framestream.WriterOptions{ContentTypes: [][]byte{dnstap.FSContentType}, Bidirectional: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		if _, err := w.WriteFrame(f); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout")
}

func TestListenDecodes(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "tap.sock")
	l := New(10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Listen(ctx, sock, l)
	waitFor(t, func() bool {
		c, err := net.Dial("unix", sock)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	send(t, sock, frame(t, "Judi.Example.", "trustpositif"), []byte("garbage-not-proto"))
	waitFor(t, func() bool { return l.Totals().Total == 1 && l.Totals().Dropped == 1 })
	e := l.Recent(1, "")[0]
	if e.Name != "judi.example" || e.List != "trustpositif" || e.QType != "A" || e.Client.String() != "10.1.2.3" {
		t.Errorf("entry %+v", e)
	}
}

func TestListenSurvivesGarbageConnection(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "tap.sock")
	l := New(10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Listen(ctx, sock, l)
	waitFor(t, func() bool {
		c, err := net.Dial("unix", sock)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	c, _ := net.Dial("unix", sock)
	c.Write([]byte("\x00\x00\x00\x05hello random bytes"))
	c.Close()
	send(t, sock, frame(t, "ok.example", ""))
	waitFor(t, func() bool { return l.Totals().Total == 1 })
}
