// Package dns implements the small part of the DNS wire format (RFC 1035) that TXT lookups
// need: it builds one recursive TXT query and reads the TXT answers out of a response. The
// functions work on bytes only, so tests can feed them hand-built packets.
package dns

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	// TypeTXT is the TXT record type.
	TypeTXT = 16
	// TypeCNAME is the CNAME record type, which resolvers put ahead of the TXT answers they
	// followed it to.
	TypeCNAME = 5
	// TypeOPT is the EDNS(0) OPT pseudo-record type.
	TypeOPT = 41
	// EDNSUDPSize is the UDP payload size this client advertises through EDNS(0): the size DNS
	// Flag Day 2020 recommends, small enough to avoid IP fragmentation.
	EDNSUDPSize = 1232
)

// BadMessage says why a name or a response was refused.
type BadMessage struct {
	Reason string
}

func (e *BadMessage) Error() string { return e.Reason }

func bad(format string, args ...any) error {
	return &BadMessage{Reason: fmt.Sprintf(format, args...)}
}

// Answer is what a response said about one TXT question.
type Answer struct {
	// Records holds the TXT records, one string per record, with each record's
	// character-strings joined.
	Records []string
	// NXDomain reports that the name does not exist.
	NXDomain bool
	// Truncated reports that the server cut the answer short (TC bit); ask again over TCP.
	Truncated bool
	// RCode is the response code: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED, and so on.
	RCode int
}

// NormalizeName returns name lowercased, without surrounding space or a trailing dot, after
// checking that it is a DNS name this client can send: 1 to 253 bytes, labels of 1 to 63
// letters, digits, '-' or '_'.
func NormalizeName(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".")
	if n == "" {
		return "", bad("the name is empty")
	}
	if len(n) > 253 {
		return "", bad("'%s' is longer than 253 bytes", n)
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" {
			return "", bad("'%s' has an empty label", n)
		}
		if len(label) > 63 {
			return "", bad("'%s' has a label longer than 63 bytes", n)
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			ok := b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_'
			if !ok {
				return "", bad("'%s' has a character DNS names can't hold", n)
			}
		}
	}
	return n, nil
}

// EncodeQuery returns a recursive TXT query for name (already normalized) with message ID id,
// advertising EDNS(0) so answers up to EDNSUDPSize bytes fit in one UDP datagram.
func EncodeQuery(id uint16, name string) []byte {
	out := make([]byte, 0, len(name)+29)
	// ID; flags: a standard query with Recursion Desired; QD 1, AN 0, NS 0, AR 1.
	out = binary.BigEndian.AppendUint16(out, id)
	out = append(out, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1)
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	out = binary.BigEndian.AppendUint16(out, TypeTXT)
	out = binary.BigEndian.AppendUint16(out, 1)
	// OPT: root owner, the UDP size in CLASS, extended RCODE and flags zero, no options.
	out = append(out, 0)
	out = binary.BigEndian.AppendUint16(out, TypeOPT)
	out = binary.BigEndian.AppendUint16(out, EDNSUDPSize)
	out = append(out, 0, 0, 0, 0, 0, 0)
	return out
}

// DecodeAnswer reads the response to query id. It fails when msg is not a well-formed
// response to it.
func DecodeAnswer(id uint16, msg []byte) (Answer, error) {
	if len(msg) < 12 {
		return Answer{}, bad("the response is shorter than a DNS header")
	}
	if binary.BigEndian.Uint16(msg) != id {
		return Answer{}, bad("the response answers a different query ID")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return Answer{}, bad("the message is a query, not a response")
	}
	rcode := int(flags & 0x000F)
	answer := Answer{
		Records:   []string{},
		NXDomain:  rcode == 3,
		Truncated: flags&0x0200 != 0,
		RCode:     rcode,
	}
	if answer.Truncated {
		return answer, nil
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:]))
	ancount := int(binary.BigEndian.Uint16(msg[6:]))
	at := 12
	for range qdcount {
		end, err := SkipName(msg, at)
		if err != nil {
			return Answer{}, err
		}
		at = end + 4
	}
	for range ancount {
		var err error
		if at, err = SkipName(msg, at); err != nil {
			return Answer{}, err
		}
		// TYPE, CLASS, TTL and RDLENGTH take 10 bytes.
		rdlen, err := U16At(msg, at+8)
		if err != nil {
			return Answer{}, err
		}
		rtype := binary.BigEndian.Uint16(msg[at:])
		class := binary.BigEndian.Uint16(msg[at+2:])
		start := at + 10
		end := start + int(rdlen)
		if end > len(msg) {
			return Answer{}, bad("a record runs past the end of the response")
		}
		if rtype == TypeTXT && class == 1 {
			text, err := TXTText(msg[start:end])
			if err != nil {
				return Answer{}, err
			}
			answer.Records = append(answer.Records, text)
		}
		at = end
	}
	return answer, nil
}

// TXTText returns the text of one TXT RDATA: its character-strings joined with nothing between
// them (RFC 7208 §3.3). Bytes outside printable ASCII appear as \DDD, as dig shows them.
func TXTText(rdata []byte) (string, error) {
	var out strings.Builder
	for at := 0; at < len(rdata); {
		n := int(rdata[at])
		if at+1+n > len(rdata) {
			return "", bad("a TXT string runs past its record")
		}
		for _, b := range rdata[at+1 : at+1+n] {
			if b >= 0x20 && b < 0x7f && b != '\\' {
				out.WriteByte(b)
			} else {
				fmt.Fprintf(&out, "\\%03d", b)
			}
		}
		at += 1 + n
	}
	return out.String(), nil
}

// SkipName returns the offset just past the (possibly compressed) name that starts at at.
func SkipName(msg []byte, at int) (int, error) {
	pos := at
	for {
		if pos >= len(msg) {
			return 0, bad("a name runs past the end of the response")
		}
		n := int(msg[pos])
		switch {
		case n == 0:
			return pos + 1, nil
		case n&0xC0 == 0xC0:
			if pos+2 > len(msg) {
				return 0, bad("a name pointer runs past the end of the response")
			}
			return pos + 2, nil
		case n&0xC0 != 0:
			return 0, bad("a name uses an unknown label type")
		}
		pos += 1 + n
	}
}

// U16At returns the big-endian 16-bit number at msg[at:at+2].
func U16At(msg []byte, at int) (uint16, error) {
	if at < 0 || at+2 > len(msg) {
		return 0, bad("the response ends in the middle of a field")
	}
	return binary.BigEndian.Uint16(msg[at:]), nil
}
