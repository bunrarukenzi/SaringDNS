package querylog

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	dnstap "github.com/dnstap/golang-dnstap"
	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"
)

// Listen membuka unix socket sockPath dan membaca frame dnstap dari dnsdist
// sampai ctx selesai. Frame rusak dihitung sebagai Dropped, tidak pernah panic.
// dnsdist tidak menunggu konsumen ini, jadi DNS tidak terpengaruh bila lambat.
func Listen(ctx context.Context, sockPath string, l *Log) error {
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	// dnsdist berjalan sebagai user _dnsdist dan harus bisa menulis ke socket.
	_ = os.Chmod(sockPath, 0o666)
	in := dnstap.NewFrameStreamSockInput(ln)
	in.SetTimeout(0)
	frames := make(chan []byte, 4096)
	go in.ReadInto(frames)
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case f := <-frames:
			if e, ok := Decode(f); ok {
				l.Add(e)
			} else if e.Name != "skip" {
				l.AddDropped()
			}
		}
	}
}

// Decode mengubah satu frame dnstap menjadi Entry. Hanya CLIENT_RESPONSE yang
// dicatat; tipe lain dikembalikan dengan Name "skip".
func Decode(frame []byte) (Entry, bool) {
	var dt dnstap.Dnstap
	if err := proto.Unmarshal(frame, &dt); err != nil || dt.Message == nil {
		return Entry{}, false
	}
	m := dt.Message
	if m.GetType() != dnstap.Message_CLIENT_RESPONSE {
		return Entry{Name: "skip"}, false
	}
	var msg dns.Msg
	if err := msg.Unpack(m.GetResponseMessage()); err != nil || len(msg.Question) == 0 {
		return Entry{}, false
	}
	q := msg.Question[0]
	e := Entry{
		Name:  strings.TrimSuffix(strings.ToLower(q.Name), "."),
		QType: dns.TypeToString[q.Qtype],
		RCode: dns.RcodeToString[msg.Rcode],
		List:  string(dt.GetExtra()),
		Time:  time.Now(),
	}
	if a, ok := netip.AddrFromSlice(m.GetQueryAddress()); ok {
		e.Client = a.Unmap()
	}
	if s, ns := m.GetResponseTimeSec(), m.GetResponseTimeNsec(); s != 0 {
		e.Time = time.Unix(int64(s), int64(ns))
	}
	if e.QType == "" {
		e.QType = dns.Type(q.Qtype).String()
	}
	return e, true
}
