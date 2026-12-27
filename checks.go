package emailauth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Finding severities.
const (
	// Problem fails the check (the program exits 1).
	Problem = "problem"
	// Warning is worth fixing but fails the check only in strict mode.
	Warning = "warning"
	// Info explains the result.
	Info = "info"
	// Error is a lookup that could not be answered (the program exits 2).
	Error = "error"
)

// Check statuses.
const (
	StatusFound   = "found"
	StatusMissing = "missing"
	StatusError   = "error"
)

// Finding is one thing the checker noticed about a record.
type Finding struct {
	// Severity is Problem, Warning, Info or Error.
	Severity string `json:"severity"`
	// Code is a stable identifier, such as spf_missing, for scripts to match on.
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Check is the result for one record kind at one DNS name.
type Check struct {
	// Name is the DNS name that holds (or should hold) the record.
	Name string `json:"name"`
	// Selector is the DKIM selector; empty for SPF and DMARC.
	Selector string `json:"selector,omitempty"`
	// Status is StatusFound, StatusMissing or StatusError.
	Status string `json:"status"`
	// Records holds the matching records, as published.
	Records []string `json:"records"`
	// Policy is, for DMARC, the policy that applies to the domain: none, quarantine or reject.
	Policy   string    `json:"policy,omitempty"`
	Findings []Finding `json:"findings"`
}

// Report is everything the checker found for one domain.
type Report struct {
	Domain string `json:"domain"`
	// Resolver is the resolver that answered; CheckDomain leaves it for the caller to set.
	Resolver string `json:"resolver"`
	// OK reports no problems and no lookup errors (and, in strict mode, no warnings).
	OK       bool  `json:"ok"`
	Problems int   `json:"problems"`
	Warnings int   `json:"warnings"`
	Errors   int   `json:"errors"`
	SPF      Check `json:"spf"`
	DMARC    Check `json:"dmarc"`
	// DKIM has one entry per selector, in the order given.
	DKIM []Check `json:"dkim"`
}

// ExitCode returns the exit status for r: 2 when a lookup failed (the result is incomplete), 1
// when a problem was found (or, with strict, a warning), else 0.
func ExitCode(r Report, strict bool) int {
	if r.Errors > 0 {
		return 2
	}
	if r.Problems > 0 || strict && r.Warnings > 0 {
		return 1
	}
	return 0
}

// CheckDomain checks domain (already normalized) and each DKIM selector in selectors.
func CheckDomain(ctx context.Context, res Resolver, domain string, selectors []string, strict bool) Report {
	r := Report{
		Domain: domain,
		SPF:    CheckSPF(ctx, res, domain),
		DMARC:  CheckDMARC(ctx, res, domain),
		DKIM:   []Check{},
	}
	for _, s := range selectors {
		r.DKIM = append(r.DKIM, CheckDKIM(ctx, res, domain, s))
	}
	for _, c := range append([]Check{r.SPF, r.DMARC}, r.DKIM...) {
		for _, f := range c.Findings {
			switch f.Severity {
			case Problem:
				r.Problems++
			case Warning:
				r.Warnings++
			case Error:
				r.Errors++
			}
		}
	}
	r.OK = ExitCode(r, strict) == 0
	return r
}

func newCheck(name string) Check {
	return Check{Name: name, Status: StatusMissing, Records: []string{}, Findings: []Finding{}}
}

func (c *Check) add(severity, code, format string, args ...any) {
	c.Findings = append(c.Findings, Finding{Severity: severity, Code: code, Message: fmt.Sprintf(format, args...)})
}

// failedCheck is the check for a lookup that failed.
func failedCheck(name string, err error) Check {
	c := newCheck(name)
	c.Status = StatusError
	le := &LookupError{Name: name, Reason: err.Error()}
	errors.As(err, &le)
	c.add(Error, "lookup_failed", "Could not look up TXT records at %s: %s.", le.Name, le.Reason)
	return c
}

// startsWithTag reports whether record starts with prefix followed by a space or nothing,
// ignoring ASCII case.
func startsWithTag(record, prefix string) bool {
	t := strings.ToLower(strings.TrimSpace(record))
	return t == prefix || strings.HasPrefix(t, prefix+" ")
}

// startsWithTagSemicolon reports whether record starts with prefix followed by ';', a space or
// nothing, ignoring ASCII case.
func startsWithTagSemicolon(record, prefix string) bool {
	t := strings.ToLower(strings.TrimSpace(record))
	return t == prefix || strings.HasPrefix(t, prefix+";") || strings.HasPrefix(t, prefix+" ")
}

// ---------------------------------------------------------------------------------------------
// SPF (RFC 7208)

// isLookupTerm reports whether an SPF mechanism or modifier costs a DNS lookup toward SPF's
// limit of 10.
func isLookupTerm(name string) bool {
	switch name {
	case "include", "a", "mx", "ptr", "exists", "redirect":
		return true
	}
	return false
}

// CheckSPF checks the SPF record published at domain.
func CheckSPF(ctx context.Context, res Resolver, domain string) Check {
	answer, err := res.LookupTXT(ctx, domain)
	if err != nil {
		return failedCheck(domain, err)
	}
	c := newCheck(domain)
	for _, r := range answer.Records {
		if startsWithTag(r, "v=spf1") {
			c.Records = append(c.Records, r)
		}
	}
	if len(c.Records) == 0 {
		why := ""
		if answer.NXDomain {
			why = " The domain does not exist in DNS."
		}
		c.add(Problem, "spf_missing", "No SPF record (a TXT record starting with v=spf1) at %s.%s Receivers can't tell which servers may send mail for it.", domain, why)
		return c
	}
	c.Status = StatusFound
	if len(c.Records) > 1 {
		c.add(Problem, "spf_multiple", "%d SPF records at %s. SPF allows one, so receivers return a permanent error (RFC 7208 §4.5). Merge them into one record.", len(c.Records), domain)
		return c
	}
	spfTerms(&c, c.Records[0])
	return c
}

// spfTerms adds the findings for the terms of the single SPF record to c.
func spfTerms(c *Check, record string) {
	all := ""
	redirect := false
	lookups := 0
	terms := strings.Fields(record)
	for _, term := range terms[1:] {
		term = strings.ToLower(term)
		q, body := "+", term
		if strings.ContainsAny(term[:1], "+-~?") {
			q, body = term[:1], term[1:]
		}
		// The term's name ends at the first ':', '/' or '='.
		name := body
		if at := strings.IndexAny(name, ":/="); at >= 0 {
			name = name[:at]
		}
		if name == "all" && all == "" {
			all = q
		}
		if name == "redirect" && strings.Contains(body, "=") {
			redirect = true
		}
		if isLookupTerm(name) {
			lookups++
		}
		if name == "ptr" {
			c.add(Warning, "spf_ptr", "The SPF record uses the ptr mechanism, which RFC 7208 §5.5 says not to use: it is slow and many receivers skip it.")
		}
	}
	switch {
	case all == "+":
		c.add(Problem, "spf_pass_all", "The SPF record ends in +all, which lets any server on the internet send mail as this domain. Use ~all or -all.")
	case all == "?":
		c.add(Warning, "spf_neutral_all", "The SPF record ends in ?all, which says nothing about servers it doesn't list. Use ~all or -all.")
	case all == "" && !redirect:
		c.add(Warning, "spf_no_all", "The SPF record has no all mechanism or redirect, so servers it doesn't list get a neutral result. End it with ~all or -all.")
	}
	if lookups > 10 {
		c.add(Warning, "spf_too_many_lookups", "The SPF record has %d terms that need a DNS lookup, more than SPF's limit of 10 (RFC 7208 §4.6.4), before counting nested includes. Receivers return a permanent error.", lookups)
	}
}

// ---------------------------------------------------------------------------------------------
// DMARC (RFC 7489)

// dmarcMaxClimb is the most parent domains the DMARC check climbs when the domain itself has
// no record.
const dmarcMaxClimb = 4

// CheckDMARC checks the DMARC record for domain. When _dmarc.<domain> has none, it tries each
// parent domain in turn (stopping above the top-level domain), since a subdomain inherits the
// policy of the organizational domain, and reports the policy that applies to domain.
func CheckDMARC(ctx context.Context, res Resolver, domain string) Check {
	labels := strings.Split(domain, ".")
	for climb := 0; ; climb++ {
		name := "_dmarc." + strings.Join(labels[climb:], ".")
		answer, err := res.LookupTXT(ctx, name)
		if err != nil {
			return failedCheck(name, err)
		}
		var records []string
		for _, r := range answer.Records {
			if startsWithTagSemicolon(r, "v=dmarc1") {
				records = append(records, r)
			}
		}
		if len(records) > 0 {
			return dmarcRecords(domain, name, records, climb > 0)
		}
		if climb+2 >= len(labels) || climb >= dmarcMaxClimb {
			c := newCheck("_dmarc." + domain)
			c.add(Problem, "dmarc_missing", "No DMARC record (a TXT record starting with v=DMARC1) at _dmarc.%s%s. Receivers apply no policy to mail that fails SPF and DKIM, and you get no reports.", domain, parentsNote(climb))
			return c
		}
	}
}

func parentsNote(climb int) string {
	switch climb {
	case 0:
		return ""
	case 1:
		return " or its parent domain"
	}
	return fmt.Sprintf(" or its %d parent domains", climb)
}

// ParseTags reads the tags of a "tag=value; tag=value" record (DMARC and DKIM), with names
// lowercased and values trimmed. When a tag repeats, the first value wins.
func ParseTags(record string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if _, seen := tags[key]; !seen {
			tags[key] = strings.TrimSpace(value)
		}
	}
	return tags
}

func dmarcRecords(domain, name string, records []string, inherited bool) Check {
	c := newCheck(name)
	c.Status = StatusFound
	c.Records = records
	if len(records) > 1 {
		c.add(Problem, "dmarc_multiple", "%d DMARC records at %s. Receivers ignore DMARC when there is more than one (RFC 7489 §6.6.3). Keep one.", len(records), name)
		return c
	}
	tags := ParseTags(records[0])
	p := strings.ToLower(tags["p"])
	if p != "none" && p != "quarantine" && p != "reject" {
		got := "p=" + p
		if p == "" {
			got = "no p= tag"
		}
		c.add(Problem, "dmarc_invalid", "The DMARC record at %s has %s; it needs p=none, p=quarantine or p=reject.", name, got)
		return c
	}
	sp := strings.ToLower(tags["sp"])
	applied := p
	if inherited && sp != "" {
		applied = sp
	}
	c.Policy = applied
	if inherited {
		which := "p=" + p
		if sp != "" {
			which = "sp=" + sp
		}
		c.add(Info, "dmarc_inherited", "%s has no DMARC record of its own, so the record at %s applies, with %s.", domain, name, which)
	}
	if applied == "none" {
		c.add(Problem, "dmarc_policy_none", "The DMARC policy for %s is none, so receivers deliver mail that fails authentication as usual. Move to p=quarantine, then p=reject, once reports show your mail passes.", domain)
	} else if !inherited && sp == "none" {
		c.add(Warning, "dmarc_subdomain_none", "The DMARC record sets sp=none, so mail from subdomains of %s that fails authentication is delivered as usual.", domain)
	}
	if pct, ok := tags["pct"]; ok {
		n, err := strconv.ParseUint(pct, 10, 64)
		if err == nil && n < 100 {
			c.add(Warning, "dmarc_partial_pct", "The DMARC record sets pct=%s, so the policy applies to only part of the mail that fails.", pct)
		}
	}
	if _, ok := tags["rua"]; !ok {
		c.add(Warning, "dmarc_no_rua", "The DMARC record has no rua= address, so no one receives aggregate reports about mail sent as this domain.")
	}
	return c
}

// ---------------------------------------------------------------------------------------------
// DKIM (RFC 6376)

// dkimWeakRSAChars is the base64 length below which an RSA public key is about 1024 bits or
// smaller: a 1024-bit key is 216 characters and a 2048-bit key 392.
const dkimWeakRSAChars = 300

// CheckDKIM checks the DKIM key published for selector at <selector>._domainkey.<domain>.
func CheckDKIM(ctx context.Context, res Resolver, domain, selector string) Check {
	name := selector + "._domainkey." + domain
	answer, err := res.LookupTXT(ctx, name)
	if err != nil {
		c := failedCheck(name, err)
		c.Selector = selector
		return c
	}
	c := newCheck(name)
	c.Selector = selector
	for _, r := range answer.Records {
		if _, ok := ParseTags(r)["p"]; ok || startsWithTagSemicolon(r, "v=dkim1") {
			c.Records = append(c.Records, r)
		}
	}
	if len(c.Records) == 0 {
		other := ""
		if len(answer.Records) > 0 {
			other = fmt.Sprintf(" (it has %d TXT record(s), none of them a DKIM key)", len(answer.Records))
		}
		c.add(Problem, "dkim_missing", "No DKIM key for selector '%s' at %s%s. Mail signed with this selector fails DKIM.", selector, name, other)
		return c
	}
	c.Status = StatusFound
	if len(c.Records) > 1 {
		c.add(Problem, "dkim_multiple", "%d DKIM records at %s. Receivers may use either one, so signatures can fail at random. Keep one.", len(c.Records), name)
		return c
	}
	tags := ParseTags(c.Records[0])
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		c.add(Problem, "dkim_invalid", "The DKIM record at %s has v=%s; it must be v=DKIM1 or leave v= out.", name, v)
		return c
	}
	p, ok := tags["p"]
	if !ok {
		c.add(Problem, "dkim_invalid", "The DKIM record at %s has no p= tag, so it holds no public key.", name)
		return c
	}
	key := strings.ReplaceAll(p, " ", "")
	if key == "" {
		c.add(Problem, "dkim_revoked", "The DKIM key for selector '%s' is revoked (p= is empty). Mail signed with it fails DKIM.", selector)
		return c
	}
	k := "rsa"
	if v, ok := tags["k"]; ok {
		k = strings.ToLower(v)
	}
	if k == "rsa" && len(key) < dkimWeakRSAChars {
		c.add(Warning, "dkim_weak_key", "The RSA key for selector '%s' looks 1024 bits or smaller. Use a 2048-bit key.", selector)
	}
	if t, ok := tags["t"]; ok && slices.Contains(strings.Split(strings.ToLower(t), ":"), "y") {
		c.add(Warning, "dkim_testing", "The DKIM record for selector '%s' sets t=y (testing), so receivers may treat failures as if the mail were unsigned.", selector)
	}
	return c
}
