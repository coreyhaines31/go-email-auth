package dns

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// packet decodes hex written in readable groups; spaces are ignored.
func packet(t *testing.T, parts ...string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(strings.Join(parts, ""), " ", ""))
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// cnameThenTXT is a response to query 0xBEEF for s1._domainkey.ex.com TXT, as a recursive
// resolver sends it: a CNAME to key.ex.com (compressed against the question), then the TXT
// record at that target (compressed against the CNAME's data), split into two
// character-strings.
func cnameThenTXT(t *testing.T) []byte {
	return packet(t,
		"BEEF 8180 0001 0002 0000 0000",
		// Question at offset 12: 2"s1" 10"_domainkey" 2"ex" 3"com" 0, TXT, IN.
		"02 7331 0A 5F646F6D61696E6B6579 02 6578 03 636F6D 00 0010 0001",
		// CNAME at offset 38: owner -> 12; data at offset 50 is 3"key" then -> 26 ("ex.com").
		"C00C 0005 0001 0000012C 0006 03 6B6579 C01A",
		// TXT: owner -> 50 ("key.ex.com"), TTL 60, 16 bytes: 11"v=DKIM1; p=" 3"ABC".
		"C032 0010 0001 0000003C 0010 0B 763D444B494D313B20703D 03 414243",
	)
}

func TestEncodeQueryIsRecursiveTXTWithEDNS(t *testing.T) {
	got := EncodeQuery(0x1234, "_dmarc.ex.com")
	want := packet(t,
		"1234 0100 0001 0000 0000 0001",
		" 06 5F646D617263 02 6578 03 636F6D 00 0010 0001",
		" 00 0029 04D0 00000000 0000")
	if !bytes.Equal(got, want) {
		t.Fatalf("query\n got %x\nwant %x", got, want)
	}
}

func TestTXTBehindCompressedCNAMEIsJoined(t *testing.T) {
	a, err := DecodeAnswer(0xBEEF, cnameThenTXT(t))
	if err != nil {
		t.Fatal(err)
	}
	if a.RCode != 0 || a.NXDomain || a.Truncated {
		t.Fatalf("flags: %+v", a)
	}
	if !slices.Equal(a.Records, []string{"v=DKIM1; p=ABC"}) {
		t.Fatalf("records: %q", a.Records)
	}
}

func TestEachTXTRecordStaysSeparate(t *testing.T) {
	a, err := DecodeAnswer(7, packet(t, "0007 8180 0001 0002 0000 0000",
		" 02 6578 03 636F6D 00 0010 0001",
		" C00C 0010 0001 00000E10 0004 03 613D31",
		" C00C 0010 0001 00000E10 0007 06 763D73706631"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.Records, []string{"a=1", "v=spf1"}) {
		t.Fatalf("records: %q", a.Records)
	}
}

func TestNXDomainAndNoData(t *testing.T) {
	nx, err := DecodeAnswer(9, packet(t, "0009 8183 0001 0000 0000 0000 02 6578 03 636F6D 00 0010 0001"))
	if err != nil {
		t.Fatal(err)
	}
	if len(nx.Records) != 0 || !nx.NXDomain || nx.RCode != 3 {
		t.Fatalf("nxdomain: %+v", nx)
	}
	nodata, err := DecodeAnswer(9, packet(t, "0009 8180 0001 0000 0000 0000 02 6578 03 636F6D 00 0010 0001"))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodata.Records) != 0 || nodata.NXDomain || nodata.RCode != 0 {
		t.Fatalf("nodata: %+v", nodata)
	}
}

func TestServFailIsReportedThroughRCode(t *testing.T) {
	a, err := DecodeAnswer(9, packet(t, "0009 8182 0001 0000 0000 0000 02 6578 03 636F6D 00 0010 0001"))
	if err != nil {
		t.Fatal(err)
	}
	if a.RCode != 2 {
		t.Fatalf("rcode %d", a.RCode)
	}
}

func TestTruncatedAnswerIsNotParsed(t *testing.T) {
	// TC set and an answer count the body doesn't hold: a TC answer must not be parsed.
	a, err := DecodeAnswer(9, packet(t, "0009 8380 0001 0005 0000 0000 02 6578 03 636F6D 00 0010 0001"))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Truncated || len(a.Records) != 0 {
		t.Fatalf("%+v", a)
	}
}

func TestOtherTypesAndClassesAreSkipped(t *testing.T) {
	// An A record (type 1), then a TXT in class CH (3), then the IN TXT.
	a, err := DecodeAnswer(1, packet(t, "0001 8180 0001 0003 0000 0000 02 6578 00 0010 0001",
		" C00C 0001 0001 0000003C 0004 7F000001",
		" C00C 0010 0003 0000003C 0002 01 78",
		" C00C 0010 0001 0000003C 0002 01 79"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.Records, []string{"y"}) {
		t.Fatalf("records: %q", a.Records)
	}
}

func TestNonPrintableBytesAreEscaped(t *testing.T) {
	a, err := DecodeAnswer(1, packet(t, "0001 8180 0001 0001 0000 0000 02 6578 00 0010 0001",
		" C00C 0010 0001 0000003C 0005 04 41 00 5C FF"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Records[0] != `A\000\092\255` {
		t.Fatalf("got %q", a.Records[0])
	}
}

func TestOtherIDsAndQueriesAreRefused(t *testing.T) {
	if _, err := DecodeAnswer(0xBEEE, cnameThenTXT(t)); err == nil {
		t.Error("a response to another ID was accepted")
	}
	if _, err := DecodeAnswer(0x1234, EncodeQuery(0x1234, "ex.com")); err == nil {
		t.Error("a query was accepted as a response")
	}
}

func TestMalformedPacketsFail(t *testing.T) {
	cases := map[string]string{
		"short header":           "BEEF 81",
		"question name runs off": "BEEF 8180 0001 0000 0000 0000 05 6578",
		"rdlength too long":      "BEEF 8180 0000 0001 0000 0000 00 0010 0001 0000003C 0020 01 78",
		"string past rdata":      "BEEF 8180 0000 0001 0000 0000 00 0010 0001 0000003C 0002 05 78",
		"unknown label type":     "BEEF 8180 0001 0000 0000 0000 41 00 0010 0001",
		"answer count no answer": "BEEF 8180 0000 0001 0000 0000",
		"pointer cut short":      "BEEF 8180 0001 0000 0000 0000 C0",
		"record header cut":      "BEEF 8180 0000 0001 0000 0000 00 0010 0001 0000",
	}
	for name, c := range cases {
		if a, err := DecodeAnswer(0xBEEF, packet(t, c)); err == nil {
			t.Errorf("%s: accepted as %+v", name, a)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{
		"  Example.COM. ":       "example.com",
		"_dmarc.mail-1.ex.com":  "_dmarc.mail-1.ex.com",
		strings.Repeat("a", 63): strings.Repeat("a", 63),
	} {
		got, err := NormalizeName(in)
		if err != nil || got != want {
			t.Errorf("NormalizeName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeName(strings.Repeat("abcdefghi.", 25) + "com"); err != nil {
		t.Errorf("a 253-byte name was refused: %v", err)
	}
	tooLong := strings.Repeat("abcdefghi.", 25) + "comx" // 254 bytes
	for _, in := range []string{"", ".", "a..b", "ex ample.com", "ex/ample.com", strings.Repeat("a", 64) + ".com", tooLong, "é.com"} {
		if got, err := NormalizeName(in); err == nil {
			t.Errorf("NormalizeName(%q) = %q, want an error", in, got)
		}
	}
}
