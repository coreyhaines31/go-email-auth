package main

// End-to-end tests of the command against a stub DNS server on 127.0.0.1. Nothing here
// leaves the machine.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/coreyhaines31/go-email-auth/internal/dnstest"
)

func startStub(t *testing.T, zone map[string][]string, mode dnstest.Mode) string {
	t.Helper()
	srv, err := dnstest.Start(zone, mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv.Addr.String()
}

func runCLI(t *testing.T, argv ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(argv, &out, &errOut)
	return code, out.String(), errOut.String()
}

var passingZone = map[string][]string{
	"ex.com":        {"v=spf1 -all"},
	"_dmarc.ex.com": {"v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s;rua=mailto:d@ex.com"},
}

func TestCLIPassingDomainExits0(t *testing.T) {
	addr := startStub(t, passingZone, dnstest.Normal)
	code, out, errOut := runCLI(t, "postmaster@Ex.com", "--resolver", addr)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q\n%s", code, errOut, out)
	}
	want := "Email authentication for ex.com\nResolver: " + addr + "\n\n" +
		"SPF     ex.com\n  status   found\n  record   v=spf1 -all\n  ok       no problems found\n\n" +
		"DMARC   _dmarc.ex.com\n  status   found, policy reject\n  record   v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s;rua=mailto:d@ex.com\n  ok       no problems found\n\n" +
		"DKIM    not checked: pass --selector NAME (the s= value in a DKIM-Signature header)\n\n" +
		"Result: PASS (0 problems, 0 warnings)\n"
	if out != want {
		t.Errorf("report\n got:\n%s\nwant:\n%s", out, want)
	}
}

func TestCLIProblemsExit1(t *testing.T) {
	zone := map[string][]string{
		"ex.com":                    {"v=spf1 -all"},
		"_dmarc.ex.com":             {"v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s"},
		"default._domainkey.ex.com": {"v=DKIM1; p="},
	}
	addr := startStub(t, zone, dnstest.Normal)
	code, out, _ := runCLI(t, "ex.com", "--selector", "default", "--resolver", addr)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"  WARNING  dmarc_no_rua: The DMARC record has no rua= address",
		"DKIM    default._domainkey.ex.com (selector default)\n  status   found\n  record   v=DKIM1; p=\n  PROBLEM  dkim_revoked: The DKIM key for selector 'default' is revoked (p= is empty). Mail signed with it fails DKIM.\n",
		"\nResult: FAIL (1 problem, 1 warning)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestCLIStrictFailsOnWarnings(t *testing.T) {
	zone := map[string][]string{"ex.com": {"v=spf1 mx ?all"}, "_dmarc.ex.com": {"v=DMARC1; p=reject; rua=mailto:d@ex.com"}}
	addr := startStub(t, zone, dnstest.Normal)
	if code, out, _ := runCLI(t, "ex.com", "-r", addr); code != 0 || !strings.Contains(out, "Result: PASS (0 problems, 1 warning)") {
		t.Errorf("without --strict: exit %d\n%s", code, out)
	}
	if code, out, _ := runCLI(t, "ex.com", "-r", addr, "--strict"); code != 1 || !strings.Contains(out, "Result: FAIL (0 problems, 1 warning)") {
		t.Errorf("with --strict: exit %d\n%s", code, out)
	}
}

func TestCLIJSON(t *testing.T) {
	addr := startStub(t, passingZone, dnstest.TruncateUDP)
	code, out, _ := runCLI(t, "ex.com", "--json", "-r", addr, "-s", "s1")
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var report struct {
		Domain   string `json:"domain"`
		Resolver string `json:"resolver"`
		OK       bool   `json:"ok"`
		Problems int    `json:"problems"`
		DMARC    struct {
			Records []string `json:"records"`
			Policy  string   `json:"policy"`
		} `json:"dmarc"`
		DKIM []struct {
			Selector string `json:"selector"`
			Findings []struct {
				Code string `json:"code"`
			} `json:"findings"`
		} `json:"dkim"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if report.Domain != "ex.com" || report.Resolver != addr || report.OK || report.Problems != 1 ||
		report.DMARC.Policy != "reject" || len(report.DMARC.Records) != 1 ||
		len(report.DKIM) != 1 || report.DKIM[0].Selector != "s1" || report.DKIM[0].Findings[0].Code != "dkim_missing" {
		t.Errorf("report: %s", out)
	}
}

func TestCLIFailedLookupsExit2(t *testing.T) {
	addr := startStub(t, nil, dnstest.Silent)
	code, out, _ := runCLI(t, "ex.com", "-r", addr, "--timeout-ms", "50", "--json")
	if code != 2 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, `"errors": 2`) || !strings.Contains(out, "no answer from the resolver within 50 ms (tried twice)") {
		t.Errorf("report: %s", out)
	}
	srvFail := startStub(t, passingZone, dnstest.ServFail)
	if code, out, _ := runCLI(t, "ex.com", "-r", srvFail); code != 2 || !strings.HasSuffix(out, "Result: INCOMPLETE (0 problems, 0 warnings, 2 failed lookups)\n") {
		t.Errorf("SERVFAIL: exit %d\n%s", code, out)
	}
}
