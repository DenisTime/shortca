package acme

import (
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsServer is a tiny authoritative DNS server for tests, on UDP and TCP
// at one address. Names are FQDNs with a trailing dot. A TXT value
// containing "\x00" is one record made of several strings. Names in
// servfail get SERVFAIL; names in truncate get an empty, truncated (TC=1)
// answer over UDP and the full one over TCP.
type dnsServer struct {
	addr     string
	mu       sync.Mutex
	txt      map[string][]string
	cname    map[string]string
	servfail map[string]bool
	truncate map[string]bool
	stall    bool
	tcpUsed  int
}

func newDNSServer(t *testing.T) *dnsServer {
	t.Helper()
	// UDP and TCP on one port number: a free UDP port may be taken for
	// TCP, so try a few.
	var pc net.PacketConn
	var ln net.Listener
	var err error
	for range 50 {
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	t.Cleanup(func() { _ = ln.Close() })
	d := &dnsServer{addr: pc.LocalAddr().String(), txt: map[string][]string{}, cname: map[string]string{},
		servfail: map[string]bool{}, truncate: map[string]bool{}}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := d.answer(buf[:n], false); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				var n [2]byte
				if _, err := io.ReadFull(c, n[:]); err != nil {
					return
				}
				req := make([]byte, int(n[0])<<8|int(n[1]))
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				d.mu.Lock()
				d.tcpUsed++
				d.mu.Unlock()
				if resp := d.answer(req, true); resp != nil {
					_, _ = c.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
				}
			}()
		}
	}()
	return d
}

func (d *dnsServer) set(f func(d *dnsServer)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d)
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

func (d *dnsServer) answer(req []byte, overTCP bool) []byte {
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
	h.Truncated = false
	if d.servfail[name] {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: dnsmessage.RCodeServerFailure, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		out, _ := b.Finish()
		return out
	}
	if d.truncate[name] && !overTCP {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Truncated: true, Authoritative: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		out, _ := b.Finish()
		return out
	}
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
