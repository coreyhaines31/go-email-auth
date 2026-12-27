package emailauth

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	goodSPF   = "v=spf1 include:_spf.mail.example -all"
	goodDMARC = "v=DMARC1; p=reject; rua=mailto:dmarc@ex.com"
	goodKey   = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx7ZBp9Kq1sKfR3vJm6k0yTgQbW5uHn0J4oE2XcLr8aF1dVwP3tZs6Y9iHqUeMlN7bK0gRjS2cOvXa5yTfWpQ1nLhE8rDzG4mB6sVkJ3uCwN9oPiYtA7lHx2eQ0fRgSbKzUjM5aV1Lq8nWcTdF3yXo6Ip4hE7vB9rGs2NkZuP0mJtQaLwY1eC5DxO8iHfS3bRlVg6nKo4zTpW7jMcA2qUyE9dXv0sNhB5rIuG1tFeK8wLmQ3aZoP6cJyR4gD7nVxH2bSiO9kT0lUe5MfA1pWjN3qYtC8hBsLrE6vKdG4xZoIwAQIDAQAB"
)

// goodZone is a zone where every check passes, for tests to break one thing at a time.
func goodZone() *zone {
	return newZone().
		with("ex.com", goodSPF).
		with("ex.com", "google-site-verification=abc").
		with("_dmarc.ex.com", goodDMARC).
		with("s1._domainkey.ex.com", goodKey)
}

func run(z *zone, domain string, selectors ...string) Report {
	return CheckDomain(context.Background(), z, domain, selectors, false)
}

// codes returns the codes of c's findings with severity, in order.
func codes(c Check, severity string) []string {
	out := []string{}
	for _, f := range c.Findings {
		if f.Severity == severity {
			out = append(out, f.Code)
		}
	}
	return out
}

func wantCodes(t *testing.T, c Check, severity string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if got := codes(c, severity); !slices.Equal(got, want) {
		t.Errorf("%s %s codes = %q, want %q", c.Name, severity, got, want)
	}
}

func TestGoodDomainPasses(t *testing.T) {
	r := run(goodZone(), "ex.com", "s1")
	if !r.OK || r.Problems != 0 || r.Warnings != 0 || r.Errors != 0 || ExitCode(r, true) != 0 {
		t.Fatalf("report: %+v", r)
	}
	if r.SPF.Status != StatusFound || !slices.Equal(r.SPF.Records, []string{goodSPF}) {
		t.Errorf("spf: %+v", r.SPF)
	}
	if r.DMARC.Status != StatusFound || r.DMARC.Policy != "reject" {
		t.Errorf("dmarc: %+v", r.DMARC)
	}
	if len(r.DKIM) != 1 || r.DKIM[0].Status != StatusFound || r.DKIM[0].Selector != "s1" {
		t.Errorf("dkim: %+v", r.DKIM)
	}
}

func TestMissingSPFIsAProblem(t *testing.T) {
	z := newZone().
		with("ex.com", "google-site-verification=abc").
		with("ex.com", "v=spf10 not really").
		with("_dmarc.ex.com", goodDMARC)
	r := run(z, "ex.com")
	if r.SPF.Status != StatusMissing || len(r.SPF.Records) != 0 {
		t.Errorf("spf: %+v", r.SPF)
	}
	wantCodes(t, r.SPF, Problem, "spf_missing")
	if r.OK || ExitCode(r, false) != 1 {
		t.Errorf("ok=%v exit=%d", r.OK, ExitCode(r, false))
	}
}

func TestNonexistentDomainSaysSo(t *testing.T) {
	r := run(newZone(), "nowhere.example")
	if !strings.Contains(r.SPF.Findings[0].Message, "does not exist") {
		t.Errorf("message: %s", r.SPF.Findings[0].Message)
	}
	wantCodes(t, r.DMARC, Problem, "dmarc_missing")
}

func TestTwoSPFRecordsAreAProblem(t *testing.T) {
	r := run(goodZone().with("ex.com", "v=spf1 include:other.example ~all"), "ex.com")
	if len(r.SPF.Records) != 2 {
		t.Errorf("records: %q", r.SPF.Records)
	}
	wantCodes(t, r.SPF, Problem, "spf_multiple")
	if r.Problems != 1 {
		t.Errorf("problems = %d", r.Problems)
	}
}

func spfZone(record string) *zone {
	return goodZone().withEmpty("ex.com").with("ex.com", record)
}

func TestSPFPassAllIsAProblem(t *testing.T) {
	for _, rec := range []string{"v=spf1 mx +all", "v=spf1 mx all", "V=SPF1 MX +ALL"} {
		wantCodes(t, run(spfZone(rec), "ex.com").SPF, Problem, "spf_pass_all")
	}
}

func TestSPFStrictEndingsPass(t *testing.T) {
	for _, rec := range []string{"v=spf1 mx -all", "v=spf1 ip4:192.0.2.0/24 ~all", "v=spf1 redirect=_spf.ex.com"} {
		if f := run(spfZone(rec), "ex.com").SPF.Findings; len(f) != 0 {
			t.Errorf("%q: %+v", rec, f)
		}
	}
}

func TestSPFWarningsFailOnlyWithStrict(t *testing.T) {
	neutral := run(spfZone("v=spf1 mx ?all"), "ex.com")
	wantCodes(t, neutral.SPF, Warning, "spf_neutral_all")
	if !neutral.OK {
		t.Error("a warning failed the check without strict")
	}
	open := run(spfZone("v=spf1 ptr mx"), "ex.com")
	wantCodes(t, open.SPF, Warning, "spf_ptr", "spf_no_all")
	if ExitCode(open, false) != 0 || ExitCode(open, true) != 1 {
		t.Errorf("exit codes %d, %d", ExitCode(open, false), ExitCode(open, true))
	}
	strict := CheckDomain(context.Background(), spfZone("v=spf1 mx ?all"), "ex.com", nil, true)
	if strict.OK {
		t.Error("strict report with a warning is ok")
	}
}

func TestFirstSPFAllDecides(t *testing.T) {
	if f := run(spfZone("v=spf1 -all +all"), "ex.com").SPF.Findings; len(f) != 0 {
		t.Errorf("findings: %+v", f)
	}
}

func TestSPFLookupLimit(t *testing.T) {
	rec := "v=spf1"
	for i := range 11 {
		rec += fmt.Sprintf(" include:s%d.example", i)
	}
	r := run(spfZone(rec+" -all"), "ex.com")
	wantCodes(t, r.SPF, Warning, "spf_too_many_lookups")
	if !strings.Contains(r.SPF.Findings[0].Message, "has 11 terms") {
		t.Errorf("message: %s", r.SPF.Findings[0].Message)
	}
	ten := "v=spf1 a mx"
	for i := range 8 {
		ten += fmt.Sprintf(" include:s%d.example", i)
	}
	if f := run(spfZone(ten+" ip4:192.0.2.1 -all"), "ex.com").SPF.Findings; len(f) != 0 {
		t.Errorf("ten lookups: %+v", f)
	}
}

func TestMissingDMARCIsAProblem(t *testing.T) {
	r := run(newZone().with("ex.com", goodSPF).with("_dmarc.ex.com", "some other text"), "ex.com")
	if r.DMARC.Status != StatusMissing || r.DMARC.Name != "_dmarc.ex.com" {
		t.Errorf("dmarc: %+v", r.DMARC)
	}
	wantCodes(t, r.DMARC, Problem, "dmarc_missing")
}

func dmarcZone(record string) *zone {
	return goodZone().withEmpty("_dmarc.ex.com").with("_dmarc.ex.com", record)
}

func TestDMARCPolicyNoneIsAProblem(t *testing.T) {
	r := run(dmarcZone("v=DMARC1; p=none; rua=mailto:d@ex.com"), "ex.com")
	if r.DMARC.Policy != "none" {
		t.Errorf("policy %q", r.DMARC.Policy)
	}
	wantCodes(t, r.DMARC, Problem, "dmarc_policy_none")
	if ExitCode(r, false) != 1 {
		t.Errorf("exit %d", ExitCode(r, false))
	}
}

func TestBadDMARCRecordsAreProblems(t *testing.T) {
	two := run(goodZone().with("_dmarc.ex.com", "v=DMARC1; p=none"), "ex.com")
	wantCodes(t, two.DMARC, Problem, "dmarc_multiple")
	for _, rec := range []string{"v=DMARC1; rua=mailto:d@ex.com", "v=DMARC1; p=block"} {
		r := run(dmarcZone(rec), "ex.com")
		wantCodes(t, r.DMARC, Problem, "dmarc_invalid")
		if r.DMARC.Policy != "" {
			t.Errorf("%q: policy %q", rec, r.DMARC.Policy)
		}
	}
}

func TestDMARCWarnings(t *testing.T) {
	r := run(dmarcZone("v=DMARC1;p=quarantine;sp=none;pct=25"), "ex.com")
	if r.DMARC.Policy != "quarantine" {
		t.Errorf("policy %q", r.DMARC.Policy)
	}
	wantCodes(t, r.DMARC, Problem)
	wantCodes(t, r.DMARC, Warning, "dmarc_subdomain_none", "dmarc_partial_pct", "dmarc_no_rua")
	// A pct that isn't a number counts as 100.
	wantCodes(t, run(dmarcZone("v=DMARC1; p=reject; pct=all; rua=mailto:d@ex.com"), "ex.com").DMARC, Warning)
}

func TestSubdomainInheritsParentDMARC(t *testing.T) {
	z := goodZone().
		with("mail.ex.com", goodSPF).
		withEmpty("_dmarc.ex.com").
		with("_dmarc.ex.com", "v=DMARC1; p=reject; sp=none; rua=mailto:d@ex.com")
	r := run(z, "mail.ex.com")
	if r.DMARC.Name != "_dmarc.ex.com" || r.DMARC.Policy != "none" {
		t.Errorf("dmarc: %+v", r.DMARC)
	}
	wantCodes(t, r.DMARC, Info, "dmarc_inherited")
	wantCodes(t, r.DMARC, Problem, "dmarc_policy_none")
	deep := run(goodZone().with("a.b.ex.com", goodSPF), "a.b.ex.com")
	if deep.DMARC.Name != "_dmarc.ex.com" || deep.DMARC.Policy != "reject" || !deep.OK {
		t.Errorf("deep: %+v", deep)
	}
}

func TestDMARCClimbStopsAboveTLD(t *testing.T) {
	// A record at _dmarc.com must never be used for ex.com.
	r := run(newZone().with("ex.com", goodSPF).with("_dmarc.com", goodDMARC), "ex.com")
	wantCodes(t, r.DMARC, Problem, "dmarc_missing")
}

func TestDMARCClimbIsLimited(t *testing.T) {
	// a.b.c.d.e.ex.com would need 5 climbs to reach ex.com; the check stops after 4.
	r := run(newZone().with("_dmarc.ex.com", goodDMARC), "a.b.c.d.e.ex.com")
	wantCodes(t, r.DMARC, Problem, "dmarc_missing")
	if !strings.Contains(r.DMARC.Findings[0].Message, "_dmarc.a.b.c.d.e.ex.com or its 4 parent domains.") {
		t.Errorf("message: %s", r.DMARC.Findings[0].Message)
	}
	if r.DMARC.Name != "_dmarc.a.b.c.d.e.ex.com" {
		t.Errorf("name %q", r.DMARC.Name)
	}
	four := run(newZone().with("_dmarc.ex.com", goodDMARC), "b.c.d.e.ex.com")
	if four.DMARC.Name != "_dmarc.ex.com" {
		t.Errorf("four climbs: %+v", four.DMARC)
	}
}

func TestMissingDKIMIsPerSelector(t *testing.T) {
	r := run(goodZone(), "ex.com", "s1", "s2")
	if len(r.DKIM) != 2 || len(r.DKIM[0].Findings) != 0 {
		t.Fatalf("dkim: %+v", r.DKIM)
	}
	if r.DKIM[1].Name != "s2._domainkey.ex.com" || r.DKIM[1].Status != StatusMissing {
		t.Errorf("s2: %+v", r.DKIM[1])
	}
	wantCodes(t, r.DKIM[1], Problem, "dkim_missing")
	if r.Problems != 1 {
		t.Errorf("problems = %d", r.Problems)
	}
}

func TestTXTWithoutKeyIsNotDKIM(t *testing.T) {
	r := run(goodZone().with("s3._domainkey.ex.com", "hello"), "ex.com", "s3")
	wantCodes(t, r.DKIM[0], Problem, "dkim_missing")
	if !strings.Contains(r.DKIM[0].Findings[0].Message, "none of them a DKIM key") {
		t.Errorf("message: %s", r.DKIM[0].Findings[0].Message)
	}
}

func TestNoSelectorsSkipsDKIM(t *testing.T) {
	r := run(goodZone(), "ex.com")
	if len(r.DKIM) != 0 || !r.OK {
		t.Errorf("report: %+v", r)
	}
}

func TestBadDKIMKeys(t *testing.T) {
	z := goodZone().
		with("gone._domainkey.ex.com", "v=DKIM1; k=rsa; p=").
		with("v2._domainkey.ex.com", "v=DKIM2; p=AAAA").
		with("weak._domainkey.ex.com", "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC").
		with("ed._domainkey.ex.com", "v=DKIM1; k=ed25519; t=y; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=").
		with("nokey._domainkey.ex.com", "v=DKIM1; k=rsa").
		with("two._domainkey.ex.com", goodKey).
		with("two._domainkey.ex.com", goodKey)
	r := run(z, "ex.com", "gone", "v2", "weak", "ed", "nokey", "two")
	wantCodes(t, r.DKIM[0], Problem, "dkim_revoked")
	wantCodes(t, r.DKIM[1], Problem, "dkim_invalid")
	wantCodes(t, r.DKIM[2], Warning, "dkim_weak_key")
	wantCodes(t, r.DKIM[2], Problem)
	// A short Ed25519 key is normal, so only t=y is flagged.
	wantCodes(t, r.DKIM[3], Warning, "dkim_testing")
	wantCodes(t, r.DKIM[4], Problem, "dkim_invalid")
	wantCodes(t, r.DKIM[5], Problem, "dkim_multiple")
	if r.Problems != 4 || r.Warnings != 2 {
		t.Errorf("problems=%d warnings=%d", r.Problems, r.Warnings)
	}
}

func TestFailedLookupIsAnError(t *testing.T) {
	r := run(goodZone().withFailure("_dmarc.ex.com", "the resolver answered SERVFAIL"), "ex.com", "s1")
	if r.DMARC.Status != StatusError {
		t.Errorf("status %q", r.DMARC.Status)
	}
	wantCodes(t, r.DMARC, Error, "lookup_failed")
	wantCodes(t, r.DMARC, Problem)
	if r.Errors != 1 || r.OK || ExitCode(r, false) != 2 {
		t.Errorf("errors=%d ok=%v exit=%d", r.Errors, r.OK, ExitCode(r, false))
	}
	dkim := run(goodZone().withFailure("s1._domainkey.ex.com", "timed out"), "ex.com", "s1").DKIM[0]
	if dkim.Status != StatusError || dkim.Selector != "s1" {
		t.Errorf("dkim: %+v", dkim)
	}
}

func TestParseTags(t *testing.T) {
	tags := ParseTags(" V = DMARC1 ;P=reject; p=none; ; rua=mailto:a@b.c;")
	want := map[string]string{"v": "DMARC1", "p": "reject", "rua": "mailto:a@b.c"}
	if len(tags) != len(want) {
		t.Fatalf("tags %q", tags)
	}
	for k, v := range want {
		if tags[k] != v {
			t.Errorf("tags[%q] = %q, want %q", k, tags[k], v)
		}
	}
}
