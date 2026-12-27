// Package dnstest runs a stub DNS server on 127.0.0.1 for tests. It answers TXT questions from
// a fixture zone over UDP and TCP on the same ephemeral port, and can misbehave on purpose.
// Nothing it does leaves the machine.
package dnstest

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/coreyhaines31/go-email-auth/dns"
)

// Mode says how the server answers.
type Mode int

const (
	// Normal answers from the zone, with NXDOMAIN for names it doesn't have.
	Normal Mode = iota
	// TruncateUDP answers UDP with the TC bit and no records, and answers properly over TCP.
	TruncateUDP
	// ServFail answers SERVFAIL.
	ServFail
	// Refused answers REFUSED.
	Refused
	// StrayFirst sends a spoofed reply with the wrong message ID first, then the right one.
	StrayFirst
	// Silent reads queries and never answers.
	Silent
	// HangUpTCP answers UDP with the TC bit, and closes TCP connections without answering.
	HangUpTCP
)

// Server is a running stub DNS server.
type Server struct {
	// Addr is where it listens, for both UDP and TCP.
	Addr netip.AddrPort

	zone map[string][]string
	mode Mode
	udp  net.PacketConn
	tcp  net.Listener
	wg   sync.WaitGroup
	udpN atomic.Int64
	tcpN atomic.Int64
}

// Start starts a server that answers from zone: TXT records by name. A name present with no
// records exists without TXT data (NOERROR); a name missing from zone is NXDOMAIN.
func Start(zone map[string][]string, mode Mode) (*Server, error) {
	var lastErr error
	// The TCP listener picks the port; the UDP socket takes the same one, which can be taken
	// already, so try a few times.
	for range 20 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		addr := netip.MustParseAddrPort(tcp.Addr().String())
		udp, err := net.ListenPacket("udp", addr.String())
		if err != nil {
			tcp.Close()
			lastErr = err
			continue
		}
		s := &Server{Addr: addr, zone: zone, mode: mode, udp: udp, tcp: tcp}
		s.wg.Add(2)
		go s.serveUDP()
		go s.serveTCP()
		return s, nil
	}
	return nil, lastErr
}

// Close stops the server and waits for it to finish.
func (s *Server) Close() {
	s.udp.Close()
	s.tcp.Close()
	s.wg.Wait()
}

// UDPQueries returns how many UDP queries the server has read.
func (s *Server) UDPQueries() int { return int(s.udpN.Load()) }

// TCPQueries returns how many TCP queries the server has read.
func (s *Server) TCPQueries() int { return int(s.tcpN.Load()) }

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, from, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		s.udpN.Add(1)
		q := buf[:n]
		switch s.mode {
		case Silent:
			continue
		case StrayFirst:
			stray := response(q, map[string][]string{questionName(q): {"spoofed"}}, 0, false)
			stray[1] ^= 1
			s.udp.WriteTo(stray, from)
		}
		s.udp.WriteTo(response(q, s.zone, s.rcode(), s.mode == TruncateUDP || s.mode == HangUpTCP), from)
	}
}

func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer conn.Close()
			for {
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				s.tcpN.Add(1)
				switch s.mode {
				case Silent:
					continue
				case HangUpTCP:
					return
				}
				reply := response(q, s.zone, s.rcode(), false)
				framed := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
				if _, err := conn.Write(append(framed, reply...)); err != nil {
					return
				}
			}
		}()
	}
}

func (s *Server) rcode() uint16 {
	switch s.mode {
	case ServFail:
		return 2
	case Refused:
		return 5
	}
	return 0
}

// questionName returns the name asked about in query, which the client sends uncompressed.
func questionName(query []byte) string {
	var labels []string
	for at := 12; at < len(query) && query[at] != 0; {
		n := int(query[at])
		if at+1+n > len(query) {
			break
		}
		labels = append(labels, string(query[at+1:at+1+n]))
		at += 1 + n
	}
	return strings.Join(labels, ".")
}

// response is the reply to query: the question echoed, then one TXT record per zone entry,
// each split into character-strings of at most 255 bytes.
func response(query []byte, zone map[string][]string, rcode uint16, truncate bool) []byte {
	if len(query) < 12 {
		return nil
	}
	name := questionName(query)
	qend, err := dns.SkipName(query, 12)
	if err != nil || qend+4 > len(query) {
		return nil
	}
	records, exists := zone[name]
	if rcode != 0 || truncate {
		records = nil
	}
	code := rcode
	if rcode == 0 && !exists {
		code = 3
	}
	flags := 0x8180 | code
	if truncate {
		flags |= 0x0200
	}
	out := append([]byte{}, query[:2]...)
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint16(out, uint16(len(records)))
	out = append(out, 0, 0, 0, 0)
	out = append(out, query[12:qend+4]...)
	for _, r := range records {
		var rdata []byte
		for rest := []byte(r); ; {
			chunk := rest[:min(len(rest), 255)]
			rdata = append(rdata, byte(len(chunk)))
			rdata = append(rdata, chunk...)
			rest = rest[len(chunk):]
			if len(rest) == 0 {
				break
			}
		}
		// Owner: a pointer to the question name at offset 12; TXT, IN, TTL 60.
		out = append(out, 0xC0, 0x0C, 0, dns.TypeTXT, 0, 1, 0, 0, 0, 60)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		out = append(out, rdata...)
	}
	return out
}
