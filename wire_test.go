package emailauth

// End-to-end tests of the real DNS client (WireResolver) against a stub DNS server on
// 127.0.0.1 with an ephemeral port. Nothing here leaves the machine.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreyhaines31/go-email-auth/internal/dnstest"
)

// longKey is a DKIM record long enough (about 600 bytes) that it doesn't fit a 512-byte DNS
// message and needs more than one character-string.
var longKey = "v=DKIM1; k=rsa; p=" + strings.Repeat("QUJD", 148)

func stubZone() map[string][]string {
	return map[string][]string{
		"ex.com":               {"v=spf1 mx +all", "google-site-verification=abc"},
		"_dmarc.ex.com":        {"v=DMARC1; p=none; rua=mailto:d@ex.com"},
		"s1._domainkey.ex.com": {longKey},
		"empty.ex.com":         {},
	}
}

func startStub(t *testing.T, mode dnstest.Mode) (*dnstest.Server, WireResolver) {
	t.Helper()
	srv, err := dnstest.Start(stubZone(), mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, WireResolver{Server: srv.Addr, Timeout: 2 * time.Second}
}

func lookupReason(t *testing.T, err error) string {
	t.Helper()
	var le *LookupError
	if !errors.As(err, &le) {
		t.Fatalf("error %v (%T) is not a *LookupError", err, err)
	}
	return le.Reason
}

func TestWireFullCheck(t *testing.T) {
	srv, res := startStub(t, dnstest.Normal)
	r := CheckDomain(context.Background(), res, "ex.com", []string{"s1", "s2"}, false)
	if r.Errors != 0 {
		t.Fatalf("errors: %s", RenderText(r))
	}
	if !slices.Equal(r.SPF.Records, []string{"v=spf1 mx +all"}) {
		t.Errorf("spf records %q", r.SPF.Records)
	}
	wantCodes(t, r.SPF, Problem, "spf_pass_all")
	if r.DMARC.Policy != "none" {
		t.Errorf("dmarc policy %q", r.DMARC.Policy)
	}
	wantCodes(t, r.DMARC, Problem, "dmarc_policy_none")
	if r.DKIM[0].Status != StatusFound || !slices.Equal(r.DKIM[0].Records, []string{longKey}) {
		t.Errorf("s1: %+v", r.DKIM[0])
	}
	wantCodes(t, r.DKIM[1], Problem, "dkim_missing")
	if r.Problems != 3 || ExitCode(r, false) != 1 {
		t.Errorf("problems=%d exit=%d", r.Problems, ExitCode(r, false))
	}
	// SPF, DMARC and the two selectors, one UDP query each.
	if srv.UDPQueries() != 4 || srv.TCPQueries() != 0 {
		t.Errorf("queries: udp %d, tcp %d", srv.UDPQueries(), srv.TCPQueries())
	}
}

func TestWireTruncatedAnswerRetriesOverTCP(t *testing.T) {
	srv, res := startStub(t, dnstest.TruncateUDP)
	got, err := res.LookupTXT(context.Background(), "s1._domainkey.ex.com")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Records, []string{longKey}) {
		t.Errorf("records %q", got.Records)
	}
	if srv.UDPQueries() != 1 || srv.TCPQueries() != 1 {
		t.Errorf("queries: udp %d, tcp %d", srv.UDPQueries(), srv.TCPQueries())
	}
}

func TestWireTCPHangUpIsALookupError(t *testing.T) {
	_, res := startStub(t, dnstest.HangUpTCP)
	_, err := res.LookupTXT(context.Background(), "ex.com")
	if got := lookupReason(t, err); got != "the resolver closed the TCP connection before answering" {
		t.Errorf("reason %q", got)
	}
}

func TestWireServFailAndRefusedAreErrors(t *testing.T) {
	for mode, want := range map[dnstest.Mode]string{
		dnstest.ServFail: "the resolver answered SERVFAIL",
		dnstest.Refused:  "the resolver refused the query",
	} {
		_, res := startStub(t, mode)
		_, err := res.LookupTXT(context.Background(), "ex.com")
		if got := lookupReason(t, err); got != want {
			t.Errorf("reason %q, want %q", got, want)
		}
	}
}

func TestWireNXDomainAndNoDataAreEmptyAnswers(t *testing.T) {
	_, res := startStub(t, dnstest.Normal)
	nx, err := res.LookupTXT(context.Background(), "nothing.ex.com")
	if err != nil || len(nx.Records) != 0 || !nx.NXDomain {
		t.Errorf("nxdomain: %+v, %v", nx, err)
	}
	nodata, err := res.LookupTXT(context.Background(), "empty.ex.com")
	if err != nil || len(nodata.Records) != 0 || nodata.NXDomain {
		t.Errorf("nodata: %+v, %v", nodata, err)
	}
}

func TestWireStrayReplyIsIgnored(t *testing.T) {
	_, res := startStub(t, dnstest.StrayFirst)
	got, err := res.LookupTXT(context.Background(), "_dmarc.ex.com")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Records, []string{"v=DMARC1; p=none; rua=mailto:d@ex.com"}) {
		t.Errorf("records %q", got.Records)
	}
}

func TestWireSilentResolverTimesOut(t *testing.T) {
	srv, res := startStub(t, dnstest.Silent)
	res.Timeout = 100 * time.Millisecond
	start := time.Now()
	_, err := res.LookupTXT(context.Background(), "ex.com")
	if got := lookupReason(t, err); got != "no answer from the resolver within 100 ms (tried twice)" {
		t.Errorf("reason %q", got)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond || elapsed > 2*time.Second {
		t.Errorf("took %v, want about 200ms", elapsed)
	}
	if srv.UDPQueries() != 2 {
		t.Errorf("udp queries %d, want 2", srv.UDPQueries())
	}
	// The whole check reports every lookup as failed and exits 2.
	r := CheckDomain(context.Background(), res, "ex.com", []string{"s1"}, false)
	if r.Errors != 3 || ExitCode(r, false) != 2 || r.SPF.Status != StatusError {
		t.Errorf("report: %s", RenderText(r))
	}
}

func TestWireCancelledContextStopsTheLookup(t *testing.T) {
	_, res := startStub(t, dnstest.Silent)
	res.Timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := res.LookupTXT(ctx, "ex.com")
	if err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("err %v after %v", err, time.Since(start))
	}
	if !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Errorf("err %v", err)
	}
}
