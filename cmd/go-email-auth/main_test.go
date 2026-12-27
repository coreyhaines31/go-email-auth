package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func mustParse(t *testing.T, argv ...string) args {
	t.Helper()
	a, err := parseArgs(argv)
	if err != nil {
		t.Fatalf("parseArgs(%q): %v", argv, err)
	}
	return a
}

func TestFlagsParse(t *testing.T) {
	a := mustParse(t, "Ex.com", "--selector", "s1", "-s", "S2,s3", "--json", "--resolver", "127.0.0.1:5353", "--timeout-ms", "500", "--strict")
	if a.domain != "Ex.com" || !a.json || !a.strict || a.timeoutMS != 500 || a.resolver != "127.0.0.1:5353" {
		t.Fatalf("args: %+v", a)
	}
	domain, selectors, err := plan(a)
	if err != nil || domain != "ex.com" || !slices.Equal(selectors, []string{"s1", "s2", "s3"}) {
		t.Fatalf("plan: %q %q %v", domain, selectors, err)
	}
}

func TestOtherOptionForms(t *testing.T) {
	a := mustParse(t, "--selector=s1", "-ss2", "-s=s3", "-r", "10.0.0.1", "--resolver=10.0.0.2", "--timeout-ms=10", "--timeout-ms", "20", "--", "-weird.ex.com")
	if !slices.Equal(a.selectors, []string{"s1", "s2", "s3"}) || a.resolver != "10.0.0.2" || a.timeoutMS != 20 || a.domain != "-weird.ex.com" {
		t.Fatalf("args: %+v", a)
	}
}

func TestDefaults(t *testing.T) {
	a := mustParse(t, "ex.com")
	if a.json || a.strict || a.timeoutMS != 2000 || a.resolver != "" || len(a.selectors) != 0 {
		t.Fatalf("args: %+v", a)
	}
}

func TestEmailAddressMeansItsDomain(t *testing.T) {
	domain, selectors, err := plan(mustParse(t, "Someone@Mail.Ex.com.", "-s", "s1,,s1", "-s", "s1"))
	if err != nil || domain != "mail.ex.com" || !slices.Equal(selectors, []string{"s1"}) {
		t.Fatalf("plan: %q %q %v", domain, selectors, err)
	}
}

func TestBadDomainsAndSelectorsAreRefused(t *testing.T) {
	cases := [][]string{
		{"localhost"},
		{"ex..com"},
		{"exa mple.com"},
		{"ex.com", "-s", "bad/selector"},
		{"ex.com", "-s", strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60)},
	}
	for _, argv := range cases {
		if d, s, err := plan(mustParse(t, argv...)); err == nil {
			t.Errorf("%q: planned %q %q", argv, d, s)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string][]string{
		"missing DOMAIN":              {},
		"unexpected argument 'b.com'": {"a.com", "b.com"},
		"unknown option '--nope'":     {"a.com", "--nope"},
		"--selector needs a value":    {"a.com", "--selector"},
		"invalid value 'soon'":        {"a.com", "--timeout-ms", "soon"},
		"invalid value '-1'":          {"a.com", "--timeout-ms=-1"},
		"--json takes no value":       {"a.com", "--json=yes"},
		"--resolver needs a value":    {"a.com", "--resolver="},
	}
	for want, argv := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(argv, &stdout, &stderr); code != 2 {
			t.Errorf("%q: exit %d, want 2", argv, code)
		}
		if !strings.Contains(stderr.String(), want) || stdout.Len() != 0 {
			t.Errorf("%q: stderr %q, stdout %q; want %q", argv, stderr.String(), stdout.String(), want)
		}
	}
}

func TestHelpAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Usage: go-email-auth [OPTIONS] DOMAIN") || !strings.Contains(stdout.String(), "Exit status: 0 no problems") {
		t.Errorf("--help: exit %d, %q", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"-V"}, &stdout, &stderr); code != 0 || stdout.String() != "go-email-auth 0.1.0\n" {
		t.Errorf("-V: exit %d, %q", code, stdout.String())
	}
}

func TestBadDomainExits2BeforeAnyLookup(t *testing.T) {
	var stdout, stderr bytes.Buffer
	// Nothing listens on 127.0.0.1:9; a lookup would fail differently.
	code := run([]string{"localhost", "--resolver", "127.0.0.1:9"}, &stdout, &stderr)
	if code != 2 || stderr.String() != "go-email-auth: 'localhost' is not a domain name: it has no dot\n" {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}

func TestBadResolverExits2(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"ex.com", "--resolver", "dns.example"}, &stdout, &stderr)
	if code != 2 || stderr.String() != "go-email-auth: --resolver 'dns.example' is not an IP address or IP:PORT\n" {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}

func TestResolvConfWithoutNameserverExits2(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("search ex.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := resolvConf
	resolvConf = conf
	t.Cleanup(func() { resolvConf = old })
	var stdout, stderr bytes.Buffer
	code := run([]string{"ex.com"}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "no nameserver in "+conf+"; pass --resolver IP") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}
