# go-email-auth

`go-email-auth` checks whether a domain publishes the DNS records that let receivers trust its email: SPF, DMARC and DKIM. It looks up the TXT records, flags the common mistakes, prints a readable report or JSON, and exits non-zero when it finds a problem, so you can run it by hand or in CI.

This is the Go version of [blood-email-auth](https://github.com/coreyhaines31/blood-email-auth), with the same checks, flags, output and exit status. There is also a Rust version, [`rust-email-auth`](https://github.com/coreyhaines31/rust-email-auth).

It only reads DNS. It never sends email, has no accounts or hosted service, and sends nothing anywhere except DNS queries to the resolver you choose.

## What it checks

| Record | Looked up at | Problems (exit 1) | Warnings |
|---|---|---|---|
| SPF | `example.com` | no SPF record, more than one SPF record, ends in `+all` (or a bare `all`) | `?all`, no `all` or `redirect=`, `ptr`, more than 10 lookup terms |
| DMARC | `_dmarc.example.com`, then parent domains | no DMARC record, more than one, no valid `p=`, policy `none` | `pct` below 100, no `rua=`, `sp=none` |
| DKIM | `SELECTOR._domainkey.example.com`, per `--selector` | no key for the selector, more than one record, revoked key (empty `p=`), no `p=`, `v=` other than `DKIM1` | RSA key about 1024 bits or smaller, `t=y` testing mode |

A lookup that fails (timeout, SERVFAIL, REFUSED, a malformed answer) is reported as an error rather than a missing record, and the exit status is 2, because the result is incomplete.

When a subdomain such as `mail.example.com` has no DMARC record of its own, the check walks up to its parent domains (stopping above the top-level domain) and reports the policy that applies, using `sp=` when the parent sets it.

## Build

You need Go 1.24 or newer. There are no third-party dependencies; it uses only the Go standard library.

```sh
git clone https://github.com/coreyhaines31/go-email-auth.git
cd go-email-auth
go test ./...                       # no network needed
go build ./cmd/go-email-auth        # one static binary: ./go-email-auth
```

Or install it straight into `$(go env GOPATH)/bin`:

```sh
go install github.com/coreyhaines31/go-email-auth/cmd/go-email-auth@latest
```

## Run

```sh
./go-email-auth example.com --selector default
```

```text
Email authentication for example.com
Resolver: 8.8.8.8:53

SPF     example.com
  status   found
  record   v=spf1 -all
  ok       no problems found

DMARC   _dmarc.example.com
  status   found, policy reject
  record   v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
  WARNING  dmarc_no_rua: The DMARC record has no rua= address, so no one receives aggregate reports about mail sent as this domain.

DKIM    default._domainkey.example.com (selector default)
  status   found
  record   v=DKIM1; p=
  PROBLEM  dkim_revoked: The DKIM key for selector 'default' is revoked (p= is empty). Mail signed with it fails DKIM.

Result: FAIL (1 problem, 1 warning)
```

More examples:

```sh
./go-email-auth example.com -s s1 -s s2          # two DKIM selectors
./go-email-auth example.com -s s1,s2 --json      # the same, as JSON
./go-email-auth someone@example.com              # an address means its domain
./go-email-auth example.com --resolver 1.1.1.1   # ask a specific resolver
./go-email-auth example.com --strict || echo "fix the warnings too"
```

Options:

| Option | Meaning |
|---|---|
| `-s`, `--selector NAME` | DKIM selector to check. Repeat it (`-s s1 -s s2`) or separate with commas (`-s s1,s2`). Find it in the `s=` tag of a `DKIM-Signature` header on mail you sent. Without one, DKIM is not checked. |
| `--json` | Print the report as JSON. |
| `-r`, `--resolver IP[:PORT]` | DNS resolver to ask. Default: the first `nameserver` in `/etc/resolv.conf`. IPv6 works as `[::1]:53`. |
| `--timeout-ms MS` | How long to wait for each answer (default 2000). Each UDP query is tried twice. |
| `--strict` | Exit 1 on warnings too. |
| `-h`, `--help` | Print help. |
| `-V`, `--version` | Print the version. |

Options can come before or after the domain, and take their value as the next argument or after `=` (`--selector=s1`).

Exit status: `0` no problems, `1` at least one problem (or, with `--strict`, a warning), `2` a lookup failed or the command line is wrong.

### JSON

`--json` prints the same report. Each finding has a stable `code` (such as `spf_pass_all` or `dmarc_policy_none`) for scripts to match on, and a `severity` of `problem`, `warning`, `info` or `error`.

```json
{
  "domain": "example.com",
  "resolver": "8.8.8.8:53",
  "ok": false,
  "problems": 1,
  "warnings": 1,
  "errors": 0,
  "spf": { "name": "example.com", "status": "found", "records": ["v=spf1 -all"], "findings": [] },
  "dmarc": { "name": "_dmarc.example.com", "status": "found", "records": ["..."], "policy": "reject", "findings": [ { "severity": "warning", "code": "dmarc_no_rua", "message": "..." } ] },
  "dkim": [ { "name": "default._domainkey.example.com", "selector": "default", "status": "found", "records": ["v=DKIM1; p="], "findings": [ { "severity": "problem", "code": "dkim_revoked", "message": "..." } ] } ]
}
```

`status` is `found`, `missing` or `error`. `policy` appears on DMARC when a valid policy was found, and `selector` only on DKIM checks.

### As a library

The checks are also a Go package. `CheckDomain` takes any `Resolver`, so you can pass the built-in `WireResolver` or your own:

```go
res := emailauth.WireResolver{Server: netip.MustParseAddrPort("1.1.1.1:53"), Timeout: 2 * time.Second}
report := emailauth.CheckDomain(ctx, res, "example.com", []string{"default"}, false)
fmt.Print(emailauth.RenderText(report))
os.Exit(emailauth.ExitCode(report, false))
```

## How it works

Go's `net.Resolver.LookupTXT` hides the details this tool reports on (NXDOMAIN versus no records, SERVFAIL, truncation, which server answered), so this project includes a small DNS client:

- `dns/` builds a recursive TXT query with an EDNS(0) OPT record (1232-byte UDP payload) and parses the answer: compression pointers, CNAME chains, multi-string TXT records, NXDOMAIN, SERVFAIL and truncation.
- `resolver.go` sends it over UDP with a random query ID, ignores replies to other IDs, tries twice, and asks again over TCP when the answer is truncated.
- `checks.go` holds the SPF, DMARC and DKIM rules. They depend only on the `Resolver` interface, which the command provides with the real client and tests replace.
- `render.go` writes the text and JSON reports, and `cmd/go-email-auth` is the command line.

## How the tests stub DNS

No test touches the public internet. There are two kinds of stub:

- **Fixture zones.** `fixture_test.go` defines a `zone` type that implements `Resolver` from an in-memory map (records by name, names that should fail, everything else NXDOMAIN). The rule and report tests run `CheckDomain` against it.
- **A local DNS server.** `internal/dnstest` starts a stub DNS server on `127.0.0.1` with an ephemeral port, serving UDP and TCP, and the tests point the real client at it. `wire_test.go` covers a full check, TCP fallback after a truncated UDP answer, a TCP hang-up, SERVFAIL, REFUSED, NXDOMAIN, a spoofed reply with the wrong ID, a resolver that never answers, and cancellation. `cmd/go-email-auth/e2e_test.go` runs the whole command against it and checks its output and exit status.

The wire-format tests in `dns/dns_test.go` use packets written out byte by byte.

## Limits of v1

- **SPF is checked one level deep.** It doesn't follow `include:` or `redirect=`, so the lookup count covers the top-level record only and nested problems aren't seen. Macros aren't evaluated.
- **DKIM needs the selector.** DNS can't list a domain's selectors, so it checks only the ones you pass. RSA key size is estimated from the key's length, not decoded.
- **The DMARC parent walk doesn't use the Public Suffix List.** It climbs at most 4 parents and never asks a top-level domain, which matches the organizational domain for common names but can differ for registries like `co.uk`. External report addresses (`rua=` at another domain) aren't verified.
- **The resolver is trusted.** There's no DNSSEC validation. Only the first `nameserver` in `/etc/resolv.conf` is used, with no fallback to the others.
- **Only TXT records.** MTA-STS, TLS-RPT, BIMI, MX and reverse DNS aren't checked, and no mail is sent or analyzed.
- Built and tested on Linux x86-64. macOS should work; on Windows there is no `/etc/resolv.conf`, so pass `--resolver`.

## Related

To check whether individual email addresses can receive mail, rather than a domain's DNS setup, see [Truelist](https://truelist.io/), a hosted email verification service.

## Other Go primitives

Other small open-source tools in the same set of Go primitives:

- [go-analytics](https://github.com/coreyhaines31/go-analytics): a small self-hosted collector for pageviews and custom events
- [go-seo-crawler](https://github.com/coreyhaines31/go-seo-crawler): crawls a site and reports SEO problems
- [go-forms](https://github.com/coreyhaines31/go-forms): a single-binary endpoint that stores HTML form submissions
- [go-links](https://github.com/coreyhaines31/go-links): a short-link and UTM redirector with click reports
- [go-email-verifier](https://github.com/coreyhaines31/go-email-verifier): checks whether an email address can receive mail
- [go-sitemap](https://github.com/coreyhaines31/go-sitemap): checks sitemaps and robots.txt, and generates sitemaps
- [go-structured-data](https://github.com/coreyhaines31/go-structured-data): checks a page's JSON-LD structured data
- [go-og-image](https://github.com/coreyhaines31/go-og-image): writes 1200x630 Open Graph PNG images
- [go-link-preview](https://github.com/coreyhaines31/go-link-preview): reads a page's title, description, and Open Graph and Twitter tags
- [go-uptime](https://github.com/coreyhaines31/go-uptime): checks a site's status, response time, and TLS certificate expiry
- [go-webhooks](https://github.com/coreyhaines31/go-webhooks): stores incoming webhooks and forwards them with retries
- [go-invoice](https://github.com/coreyhaines31/go-invoice): renders an invoice PDF from JSON
- [go-llms-txt](https://github.com/coreyhaines31/go-llms-txt): checks that a site's llms.txt exists and has the usual shape

## License

[MIT](LICENSE)
