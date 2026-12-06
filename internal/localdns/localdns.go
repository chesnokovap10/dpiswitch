// Package localdns resolves link-local host names without consulting unicast
// DNS. NRPT sends even these names to the core, so its local-name policy asks
// this listener instead of Windows' ordinary resolver (which would loop).
package localdns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const Addr = "127.0.0.1:1055"

type address struct {
	ip  net.IP
	ttl uint32
}

type lookupFunc func(string, dnsmessage.Type) ([]address, error)

// Server is independent of the optional persistent direct-path DNS cache.
// Local answers are never saved or served stale across network changes.
type Server struct {
	mu      sync.Mutex
	udp     *net.UDPConn
	tcp     net.Listener
	clients map[net.Conn]bool
	wg      sync.WaitGroup
	slots   chan struct{}
	lookup  lookupFunc
}

func New() *Server { return &Server{lookup: multicastLookup} }

// IsLocal accepts short host names and the mDNS namespace, never public FQDNs.
func IsLocal(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return name != "" && (!strings.Contains(name, ".") || strings.HasSuffix(name, ".local"))
}

func (s *Server) Start() error { return s.listen(Addr) }

func (s *Server) listen(addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udp != nil {
		return nil
	}
	a, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	u, err := net.ListenUDP("udp4", a)
	if err != nil {
		return err
	}
	t, err := net.Listen("tcp4", u.LocalAddr().String())
	if err != nil {
		u.Close()
		return err
	}
	s.udp, s.tcp = u, t
	s.clients = make(map[net.Conn]bool)
	s.slots = make(chan struct{}, 32)
	s.wg.Add(2)
	go s.serveUDP(u)
	go s.serveTCP(t)
	return nil
}

func (s *Server) Close() {
	s.mu.Lock()
	if s.udp == nil {
		s.mu.Unlock()
		return
	}
	s.udp.Close()
	s.tcp.Close()
	s.udp, s.tcp = nil, nil
	for c := range s.clients {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// start bounds both multicast lookups and accepted TCP clients. On overload UDP
// retries naturally; no unbounded goroutine queue builds behind a slow lookup.
func (s *Server) start(f func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udp == nil {
		return false
	}
	select {
	case s.slots <- struct{}{}:
		s.wg.Add(1)
		go func() { defer s.wg.Done(); defer func() { <-s.slots }(); f() }()
		return true
	default:
		return false
	}
}

func (s *Server) serveUDP(c *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // Windows can report an ICMP error from an earlier client.
		}
		q := append([]byte(nil), buf[:n]...)
		s.start(func() {
			if r := s.exchange(q); r != nil {
				_, _ = c.WriteToUDP(r, from)
			}
		})
	}
}

func (s *Server) serveTCP(l net.Listener) {
	defer s.wg.Done()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.udp == nil {
			s.mu.Unlock()
			c.Close()
			return
		}
		s.clients[c] = true
		s.mu.Unlock()
		if !s.start(func() { s.serveConn(c) }) {
			s.mu.Lock()
			delete(s.clients, c)
			s.mu.Unlock()
			c.Close()
		}
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer func() { c.Close(); s.mu.Lock(); delete(s.clients, c); s.mu.Unlock() }()
	for {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		r := s.exchange(q)
		if r == nil {
			return
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(r)))
		if _, err := io.Copy(c, bytes.NewReader(append(size[:], r...))); err != nil {
			return
		}
	}
}

func (s *Server) exchange(q []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || m.Response {
		return nil
	}
	r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: m.RecursionDesired, RecursionAvailable: true}, Questions: m.Questions}
	switch {
	case m.OpCode != 0:
		r.RCode = dnsmessage.RCodeNotImplemented
	case len(m.Questions) != 1:
		r.RCode = dnsmessage.RCodeFormatError
	default:
		question := m.Questions[0]
		if question.Class != dnsmessage.ClassINET || !IsLocal(question.Name.String()) {
			r.RCode = dnsmessage.RCodeRefused
		} else if question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeAAAA {
			addresses, err := s.lookup(strings.TrimSuffix(question.Name.String(), "."), question.Type)
			if err != nil {
				r.RCode = dnsmessage.RCodeServerFailure
			} else {
				for _, a := range addresses {
					h := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: min(a.ttl, 30)}
					if ip := a.ip.To4(); question.Type == dnsmessage.TypeA && ip != nil {
						r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: [4]byte(ip)}})
					} else if ip := a.ip.To16(); question.Type == dnsmessage.TypeAAAA && ip != nil && a.ip.To4() == nil {
						r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: [16]byte(ip)}})
					}
				}
			}
		}
	}
	b, _ := r.Pack()
	return b
}
