package emailauth

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func sampleReport() Report {
	z := newZone().
		with("ex.com", "v=spf1 mx +all").
		with("_dmarc.ex.com", "v=DMARC1; p=none; rua=mailto:d@ex.com")
	r := CheckDomain(context.Background(), z, "ex.com", []string{"s1"}, false)
	r.Resolver = "127.0.0.1:53"
	return r
}

func mustContain(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("missing %q in:\n%s", p, text)
		}
	}
}

func TestTextReportShowsRecordsFindingsAndVerdict(t *testing.T) {
	text := RenderText(sampleReport())
	if !strings.HasPrefix(text, "Email authentication for ex.com\nResolver: 127.0.0.1:53\n") {
		t.Errorf("header:\n%s", text)
	}
	mustContain(t, text,
		"\nSPF     ex.com\n  status   found\n  record   v=spf1 mx +all\n  PROBLEM  spf_pass_all: ",
		"\nDMARC   _dmarc.ex.com\n  status   found, policy none\n",
		"  PROBLEM  dmarc_policy_none: ",
		"\nDKIM    s1._domainkey.ex.com (selector s1)\n  status   missing\n  PROBLEM  dkim_missing: ")
	if !strings.HasSuffix(text, "\nResult: FAIL (3 problems, 0 warnings)\n") {
		t.Errorf("summary:\n%s", text)
	}
}

func TestPassingTextReport(t *testing.T) {
	z := newZone().with("ex.com", "v=spf1 -all").with("_dmarc.ex.com", "v=DMARC1; p=reject; rua=mailto:d@ex.com")
	text := RenderText(CheckDomain(context.Background(), z, "ex.com", nil, false))
	mustContain(t, text, "  ok       no problems found\n", "DKIM    not checked: pass --selector NAME")
	if strings.Contains(text, "Resolver:") {
		t.Error("an empty resolver was printed")
	}
	if !strings.HasSuffix(text, "Result: PASS (0 problems, 0 warnings)\n") {
		t.Errorf("summary:\n%s", text)
	}
}

func TestTextReportCountsRecordsAndWarnings(t *testing.T) {
	z := newZone().
		with("ex.com", "v=spf1 -all").
		with("ex.com", "v=spf1 ~all").
		with("_dmarc.ex.com", "v=DMARC1; p=reject")
	text := RenderText(CheckDomain(context.Background(), z, "ex.com", nil, true))
	mustContain(t, text, "  status   found 2 records\n", "  WARNING  dmarc_no_rua: ")
	if !strings.HasSuffix(text, "Result: FAIL (1 problem, 1 warning)\n") {
		t.Errorf("summary:\n%s", text)
	}
}

func TestFailedLookupMakesResultIncomplete(t *testing.T) {
	z := newZone().with("ex.com", "v=spf1 -all").withFailure("_dmarc.ex.com", "timed out")
	text := RenderText(CheckDomain(context.Background(), z, "ex.com", nil, false))
	mustContain(t, text, "  status   lookup failed\n  ERROR    lookup_failed: Could not look up TXT records at _dmarc.ex.com: timed out.\n")
	if !strings.HasSuffix(text, "Result: INCOMPLETE (0 problems, 0 warnings, 1 failed lookup)\n") {
		t.Errorf("summary:\n%s", text)
	}
}

func TestJSONReportHasDocumentedShape(t *testing.T) {
	out := RenderJSON(sampleReport())
	if !strings.HasSuffix(out, "}\n") {
		t.Errorf("no trailing newline: %q", out[len(out)-5:])
	}
	var got struct {
		Domain   string `json:"domain"`
		Resolver string `json:"resolver"`
		OK       *bool  `json:"ok"`
		Problems int    `json:"problems"`
		Warnings *int   `json:"warnings"`
		Errors   *int   `json:"errors"`
		SPF      struct {
			Status   string `json:"status"`
			Findings []struct {
				Severity, Code, Message string
			} `json:"findings"`
		} `json:"spf"`
		DMARC struct {
			Policy string `json:"policy"`
		} `json:"dmarc"`
		DKIM []struct {
			Selector string   `json:"selector"`
			Status   string   `json:"status"`
			Records  []string `json:"records"`
		} `json:"dkim"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Domain != "ex.com" || got.Resolver != "127.0.0.1:53" || got.OK == nil || *got.OK || got.Problems != 3 || got.Errors == nil || *got.Errors != 0 || got.Warnings == nil {
		t.Errorf("top level: %s", out)
	}
	if got.SPF.Status != "found" || got.SPF.Findings[0].Code != "spf_pass_all" || got.SPF.Findings[0].Severity != "problem" {
		t.Errorf("spf: %+v", got.SPF)
	}
	if got.DMARC.Policy != "none" {
		t.Errorf("dmarc policy %q", got.DMARC.Policy)
	}
	if len(got.DKIM) != 1 || got.DKIM[0].Selector != "s1" || got.DKIM[0].Status != "missing" || got.DKIM[0].Records == nil {
		t.Errorf("dkim: %+v", got.DKIM)
	}
	// Empty selector and policy fields are left out rather than printed as "", and empty lists
	// are [] rather than null.
	for _, bad := range []string{`"selector": ""`, `"policy": ""`, "null"} {
		if strings.Contains(out, bad) {
			t.Errorf("JSON contains %s:\n%s", bad, out)
		}
	}
	// Fields appear in the documented order.
	keys := []string{`"domain"`, `"resolver"`, `"ok"`, `"problems"`, `"warnings"`, `"errors"`, `"spf"`, `"dmarc"`, `"dkim"`}
	last := -1
	for _, k := range keys {
		at := strings.Index(out, k)
		if at < last {
			t.Errorf("%s is out of order", k)
		}
		last = at
	}
}

func TestJSONKeepsRecordTextUnescaped(t *testing.T) {
	z := newZone().with("ex.com", "v=spf1 include:a&b.example -all").with("_dmarc.ex.com", "v=DMARC1; p=reject; rua=mailto:<d@ex.com>")
	out := RenderJSON(CheckDomain(context.Background(), z, "ex.com", nil, false))
	mustContain(t, out, "include:a&b.example", "mailto:<d@ex.com>")
}
