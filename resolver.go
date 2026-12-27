package emailauth

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/coreyhaines31/go-email-auth/dns"
)

// Resolver looks up the TXT records at a DNS name. The checks depend only on this interface:
// the program uses a WireResolver, and tests answer from in-memory zones.
type Resolver interface {
	// LookupTXT returns the TXT records at name. A name with no records is not an error; it is
	// an empty TxtAnswer. Failures are *LookupError values.
	LookupTXT(ctx context.Context, name string) (TxtAnswer, error)
}

// TxtAnswer holds the TXT records at one name.
type TxtAnswer struct {
	Records []string
	// NXDomain reports that the name does not exist at all, as opposed to existing without TXT
	// records.
	NXDomain bool
}

// LookupError is a lookup that could not be answered: a timeout, a socket error, SERVFAIL,
// REFUSED or a malformed response.
type LookupError struct {
	Name   string
	Reason string
}

func (e *LookupError) Error() string {
	return fmt.Sprintf("could not look up TXT records at %s: %s", e.Name, e.Reason)
}

// WireResolver asks the DNS resolver at Server over UDP, waiting up to Timeout for each of two
// tries, and asks again over TCP when the UDP answer comes back truncated.
type WireResolver struct {
	Server  netip.AddrPort
	Timeout time.Duration
}

// LookupTXT implements Resolver.
func (w WireResolver) LookupTXT(ctx context.Context, name string) (TxtAnswer, error) {
	fail := func(reason string) (TxtAnswer, error) {
		return TxtAnswer{}, &LookupError{Name: name, Reason: reason}
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return fail("no random source for the query ID")
	}
	// A random message ID, so a spoofed answer has to guess it.
	id := binary.BigEndian.Uint16(idBytes[:])
	query := dns.EncodeQuery(id, name)
	answer, err := w.udpExchange(ctx, id, query)
	if err == nil && answer.Truncated {
		answer, err = w.tcpExchange(ctx, id, query)
	}
	if err != nil {
		var bm *dns.BadMessage
		if errors.As(err, &bm) {
			return fail(bm.Reason)
		}
		return fail(fmt.Sprintf("a network error talking to the resolver (%s)", innermost(err)))
	}
	switch answer.RCode {
	case 0, 3:
		return TxtAnswer{Records: answer.Records, NXDomain: answer.NXDomain}, nil
	case 2:
		return fail("the resolver answered SERVFAIL")
	case 5:
		return fail("the resolver refused the query")
	default:
		return fail(fmt.Sprintf("the resolver answered with response code %d", answer.RCode))
	}
}

func (w WireResolver) ms() int64 { return w.Timeout.Milliseconds() }

// udpExchange sends query over UDP up to twice and returns the first answer to it. Datagrams
// that don't parse as an answer to id are ignored, since a resolver might send a late or stray
// reply.
func (w WireResolver) udpExchange(ctx context.Context, id uint16, query []byte) (dns.Answer, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", w.Server.String())
	if err != nil {
		return dns.Answer{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, 65535)
	for range 2 {
		if _, err := conn.Write(query); err != nil {
			return dns.Answer{}, err
		}
		if err := conn.SetReadDeadline(time.Now().Add(w.Timeout)); err != nil {
			return dns.Answer{}, err
		}
		for {
			n, err := conn.Read(buf)
			if isTimeout(err) && ctx.Err() == nil {
				break
			}
			if err != nil {
				return dns.Answer{}, contextErr(ctx, err)
			}
			if answer, err := dns.DecodeAnswer(id, buf[:n]); err == nil {
				return answer, nil
			}
		}
	}
	return dns.Answer{}, &dns.BadMessage{Reason: fmt.Sprintf("no answer from the resolver within %d ms (tried twice)", w.ms())}
}

// tcpExchange sends query over TCP with its two-byte length prefix and reads one
// length-prefixed answer.
func (w WireResolver) tcpExchange(ctx context.Context, id uint16, query []byte) (dns.Answer, error) {
	deadline := time.Now().Add(w.Timeout)
	d := net.Dialer{Deadline: deadline}
	conn, err := d.DialContext(ctx, "tcp", w.Server.String())
	if err != nil {
		if isTimeout(err) && ctx.Err() == nil {
			return dns.Answer{}, &dns.BadMessage{Reason: fmt.Sprintf("no TCP connection to the resolver within %d ms", w.ms())}
		}
		return dns.Answer{}, contextErr(ctx, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return dns.Answer{}, err
	}
	framed := binary.BigEndian.AppendUint16(make([]byte, 0, len(query)+2), uint16(len(query)))
	if _, err := conn.Write(append(framed, query...)); err != nil {
		return dns.Answer{}, contextErr(ctx, err)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return dns.Answer{}, w.tcpReadErr(ctx, err)
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, msg); err != nil {
		return dns.Answer{}, w.tcpReadErr(ctx, err)
	}
	return dns.DecodeAnswer(id, msg)
}

func (w WireResolver) tcpReadErr(ctx context.Context, err error) error {
	switch {
	case isTimeout(err) && ctx.Err() == nil:
		return &dns.BadMessage{Reason: fmt.Sprintf("no TCP answer from the resolver within %d ms", w.ms())}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return &dns.BadMessage{Reason: "the resolver closed the TCP connection before answering"}
	}
	return contextErr(ctx, err)
}

func isTimeout(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded)
}

// contextErr prefers the context's error once it is done, since a cancelled lookup surfaces
// as a deadline error on the socket.
func contextErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// innermost returns the text of the deepest wrapped error, such as "connection refused" for a
// *net.OpError around a syscall error.
func innermost(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err.Error()
		}
		err = next
	}
}

// ParseServer reads the --resolver address: IP, IP:PORT or [IPv6]:PORT, port 53 by default.
func ParseServer(text string) (netip.AddrPort, error) {
	t := strings.TrimSpace(text)
	if ip, err := netip.ParseAddr(t); err == nil {
		return netip.AddrPortFrom(ip, 53), nil
	}
	return netip.ParseAddrPort(t)
}

// FirstNameserver returns the first usable nameserver address in resolv.conf text, as the
// system resolver would use it.
func FirstNameserver(conf string) (netip.AddrPort, bool) {
	for _, line := range strings.Split(conf, "\n") {
		words := strings.Fields(line)
		if len(words) >= 2 && words[0] == "nameserver" {
			if ip, err := netip.ParseAddr(words[1]); err == nil {
				return netip.AddrPortFrom(ip, 53), true
			}
		}
	}
	return netip.AddrPort{}, false
}
