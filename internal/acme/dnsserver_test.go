package acme

import (
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsServer is a tiny authoritative DNS server for tests (UDP). Names are
// FQDNs with a trailing dot. A TXT value containing "\x00" is one record
// made of several strings.
type dnsServer struct {
	addr  string
	mu    sync.Mutex
	txt   map[string][]string
	cname map[string]string
	stall bool
}

func newDNSServer(t *testing.T) *dnsServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	d := &dnsServer{addr: pc.LocalAddr().String(), txt: map[string][]string{}, cname: map[string]string{}}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := d.answer(buf[:n]); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	return d
}

func (d *dnsServer) setTXT(name string, values ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.txt[strings.ToLower(name)] = values
}

func (d *dnsServer) setCNAME(name, target string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cname[strings.ToLower(name)] = strings.ToLower(target)
}

func (d *dnsServer) setStall(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stall = on
}

func (d *dnsServer) answer(req []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stall {
		return nil
	}
	name := strings.ToLower(q.Name.String())
	type rr struct {
		owner, cname string
		txt          []string
	}
	var answers []rr
	if target, ok := d.cname[name]; ok {
		answers = append(answers, rr{owner: name, cname: target})
		name = target
	}
	if q.Type == dnsmessage.TypeTXT {
		for _, v := range d.txt[name] {
			answers = append(answers, rr{owner: name, txt: strings.Split(v, "\x00")})
		}
	}
	rcode := dnsmessage.RCodeSuccess
	if len(answers) == 0 {
		if _, ok := d.txt[name]; !ok {
			rcode = dnsmessage.RCodeNameError
		}
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true,
		RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: rcode})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	for _, a := range answers {
		hdr := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(a.owner), Class: dnsmessage.ClassINET}
		if a.cname != "" {
			_ = b.CNAMEResource(hdr, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(a.cname)})
		} else {
			_ = b.TXTResource(hdr, dnsmessage.TXTResource{TXT: a.txt})
		}
	}
	out, _ := b.Finish()
	return out
}
