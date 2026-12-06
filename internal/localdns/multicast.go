package localdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const multicastTimeout = 1500 * time.Millisecond

type link struct {
	iface   net.Interface
	addr    net.IP
	network *net.IPNet
}

// No system resolver is called here: under NRPT it would ask the core again.
// Legacy unicast mDNS (RFC 6762 section 6.7) uses a private ephemeral socket;
// Windows' own listener on 5353 and its DNS cache are left alone.
func multicastLookup(name string, typ dnsmessage.Type) ([]address, error) {
	ctx, cancel := context.WithTimeout(context.Background(), multicastTimeout)
	defer cancel()
	links, err := localLinks()
	if err != nil {
		return nil, err
	}
	type result struct{ addresses []address }
	ch := make(chan result, len(links)*2)
	count := 0
	for _, l := range links {
		for _, p := range multicastQuestions(name) {
			count++
			go func() { ch <- result{exchangeMulticast(ctx, l, p.name, p.port, typ)} }()
		}
	}
	for range count {
		select {
		case r := <-ch:
			if len(r.addresses) > 0 {
				return r.addresses, nil
			}
		case <-ctx.Done():
			return nil, nil
		}
	}
	return nil, nil
}

type multicastQuestion struct {
	name string
	port int
}

func multicastQuestions(name string) []multicastQuestion {
	if strings.Contains(name, ".") {
		out := []multicastQuestion{{name, 5353}}
		// A flat Windows name receives the TUN's .local search suffix.
		// Retain LLMNR for devices that only publish their short name.
		short := strings.TrimSuffix(strings.ToLower(name), ".local")
		if short != strings.ToLower(name) && short != "" && !strings.Contains(short, ".") {
			out = append(out, multicastQuestion{short, 5355})
		}
		return out
	}
	return []multicastQuestion{{name + ".local", 5353}, {name, 5355}}
}

func localLinks() ([]link, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []link
	for _, iface := range ifs {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		as, err := iface.Addrs()
		if err != nil {
			continue
		}
		var candidates []link
		coreTun := false
		for _, a := range as {
			ip, n, err := net.ParseCIDR(a.String())
			if err != nil {
				continue
			}
			// The core's adapter also claims multicast capability. Never send
			// discovery back into it, whatever the metric or adapter name is.
			if isCoreAddress(ip) {
				coreTun = true
				break
			}
			if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
				continue
			}
			candidates = append(candidates, link{iface, ip, n})
		}
		if !coreTun {
			out = append(out, candidates...)
		}
	}
	return out, nil
}

func isCoreAddress(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 198 && v4[1]&0xfe == 18
	}
	return ip.Equal(net.ParseIP("fdfe:dcba:9876::1"))
}

func exchangeMulticast(ctx context.Context, l link, name string, port int, typ dnsmessage.Type) []address {
	group := "224.0.0.251"
	if port == 5355 {
		group = "224.0.0.252"
	}
	local := &net.UDPAddr{IP: l.addr}
	network := "udp4"
	if l.addr.To4() == nil {
		network = "udp6"
		local.Zone = l.iface.Name
		group = "ff02::fb"
		if port == 5355 {
			group = "ff02::1:3"
		}
	}
	c, err := net.ListenUDP(network, local)
	if err != nil {
		return nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if network == "udp4" {
		p := ipv4.NewPacketConn(c)
		if p.SetMulticastInterface(&l.iface) != nil || p.SetMulticastTTL(255) != nil {
			return nil
		}
	} else {
		p := ipv6.NewPacketConn(c)
		if p.SetMulticastInterface(&l.iface) != nil || p.SetMulticastHopLimit(255) != nil {
			return nil
		}
	}
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:])}, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
	q, err := m.Pack()
	if err != nil {
		return nil
	}
	dest := &net.UDPAddr{IP: net.ParseIP(group), Port: port}
	if network == "udp6" {
		dest.Zone = l.iface.Name
	}
	deadline, _ := ctx.Deadline()
	if _, err = c.WriteToUDP(q, dest); err != nil {
		return nil
	}
	// One retransmission; all sockets are closed on the first useful answer
	// or the shared deadline, including sockets on disconnected interfaces.
	_ = c.SetReadDeadline(minTime(deadline, time.Now().Add(700*time.Millisecond)))
	retried := false
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && !retried && ctx.Err() == nil {
				retried = true
				_, _ = c.WriteToUDP(q, dest)
				_ = c.SetReadDeadline(deadline)
				continue
			}
			return nil
		}
		if from.Port != port || !l.network.Contains(from.IP) {
			continue
		}
		if answers := multicastAnswer(buf[:n], m); len(answers) > 0 {
			return answers
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func multicastAnswer(b []byte, q dnsmessage.Message) []address {
	var m dnsmessage.Message
	if m.Unpack(b) != nil || !m.Response || m.ID != q.ID || m.RCode != dnsmessage.RCodeSuccess || m.Truncated || m.OpCode != 0 {
		return nil
	}
	asked := q.Questions[0]
	var out []address
	for _, r := range m.Answers {
		// The cache-flush bit is part of mDNS class, not a different class.
		if r.Header.Class&0x7fff != dnsmessage.ClassINET || r.Header.TTL == 0 || !strings.EqualFold(r.Header.Name.String(), asked.Name.String()) {
			continue
		}
		switch a := r.Body.(type) {
		case *dnsmessage.AResource:
			if asked.Type == dnsmessage.TypeA {
				out = append(out, address{net.IP(a.A[:]), r.Header.TTL})
			}
		case *dnsmessage.AAAAResource:
			if asked.Type == dnsmessage.TypeAAAA {
				out = append(out, address{net.IP(a.AAAA[:]), r.Header.TTL})
			}
		}
	}
	return out
}
