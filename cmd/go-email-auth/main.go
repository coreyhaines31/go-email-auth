// Command go-email-auth looks up a domain's SPF, DMARC and DKIM records and reports what is
// missing or wrong. It only reads DNS; it never sends email.
//
//	go-email-auth DOMAIN [--selector NAME]... [--json] [--resolver IP[:PORT]] [--timeout-ms MS] [--strict]
package main

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	emailauth "github.com/coreyhaines31/go-email-auth"
	"github.com/coreyhaines31/go-email-auth/dns"
)

const (
	name    = "go-email-auth"
	version = "0.1.0"
)

const usage = `Usage: go-email-auth [OPTIONS] DOMAIN`

const help = `Check a domain's SPF, DMARC and DKIM DNS records

` + usage + `

Arguments:
  DOMAIN                      Domain to check, such as example.com

Options:
  -s, --selector SELECTOR     DKIM selector to check; repeat it or separate selectors with commas
      --json                  Print the report as JSON
  -r, --resolver IP[:PORT]    DNS resolver to ask [default: the first nameserver in /etc/resolv.conf]
      --timeout-ms MS         How long to wait for each DNS answer, in milliseconds [default: 2000]
      --strict                Fail on warnings too
  -h, --help                  Print help
  -V, --version               Print version

Exit status: 0 no problems, 1 problems found, 2 a lookup failed or the command line is wrong.
`

// resolvConf is where the default resolver comes from; tests point it elsewhere.
var resolvConf = "/etc/resolv.conf"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// args is the parsed command line.
type args struct {
	domain    string
	selectors []string
	json      bool
	resolver  string // empty: use resolv.conf
	timeoutMS uint64
	strict    bool
	help      bool
	version   bool
}

// usageError is a command line that can't be run.
type usageError string

func (e usageError) Error() string { return string(e) }

// parseArgs reads argv (without the program name). Options may come before or after DOMAIN,
// take their value as the next argument or after '=' (or, for short options, joined, as in
// -ss1), and "--" ends the options. --resolver and --timeout-ms may repeat; the last one wins.
func parseArgs(argv []string) (args, error) {
	a := args{timeoutMS: 2000}
	var positional []string
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			positional = append(positional, argv[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		opt, value, hasValue := arg, "", false
		if strings.HasPrefix(arg, "--") {
			opt, value, hasValue = strings.Cut(arg, "=")
		} else if len(arg) > 2 {
			opt, value, hasValue = arg[:2], strings.TrimPrefix(arg[2:], "="), true
		}
		takeValue := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if i+1 >= len(argv) {
				return "", usageError(fmt.Sprintf("%s needs a value", opt))
			}
			i++
			return argv[i], nil
		}
		noValue := func() error {
			if hasValue {
				return usageError(fmt.Sprintf("%s takes no value", opt))
			}
			return nil
		}
		var err error
		switch opt {
		case "-s", "--selector":
			var v string
			if v, err = takeValue(); err == nil {
				a.selectors = append(a.selectors, v)
			}
		case "-r", "--resolver":
			a.resolver, err = takeValue()
			if err == nil && strings.TrimSpace(a.resolver) == "" {
				err = usageError("--resolver needs a value")
			}
		case "--timeout-ms":
			var v string
			if v, err = takeValue(); err == nil {
				a.timeoutMS, err = strconv.ParseUint(v, 10, 64)
				if err != nil || a.timeoutMS > uint64(time.Duration(1<<62)/time.Millisecond) {
					err = usageError(fmt.Sprintf("invalid value '%s' for --timeout-ms: expected a whole number of milliseconds", v))
				}
			}
		case "--json":
			a.json, err = true, noValue()
		case "--strict":
			a.strict, err = true, noValue()
		case "-h", "--help":
			a.help, err = true, noValue()
		case "-V", "--version":
			a.version, err = true, noValue()
		default:
			err = usageError(fmt.Sprintf("unknown option '%s'", opt))
		}
		if err != nil {
			return a, err
		}
	}
	if a.help || a.version {
		return a, nil
	}
	switch len(positional) {
	case 0:
		return a, usageError("missing DOMAIN")
	case 1:
		a.domain = positional[0]
	default:
		return a, usageError(fmt.Sprintf("unexpected argument '%s'", positional[1]))
	}
	return a, nil
}

// plan returns the normalized domain and DKIM selectors to check. A domain given as an email
// address (someone@example.com) means its domain part.
func plan(a args) (domain string, selectors []string, err error) {
	raw := strings.TrimSpace(a.domain)
	if _, after, ok := strings.Cut(raw, "@"); ok {
		raw = after
	}
	domain, err = dns.NormalizeName(raw)
	if err != nil {
		return "", nil, fmt.Errorf("'%s' is not a domain name: %v", a.domain, err)
	}
	if !strings.Contains(domain, ".") {
		return "", nil, fmt.Errorf("'%s' is not a domain name: it has no dot", a.domain)
	}
	selectors = []string{}
	for _, given := range a.selectors {
		for _, part := range strings.Split(given, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			s, err := dns.NormalizeName(part)
			if err != nil {
				return "", nil, fmt.Errorf("'%s' is not a DKIM selector: %v", part, err)
			}
			if !slices.Contains(selectors, s) {
				selectors = append(selectors, s)
			}
		}
	}
	// "<selector>._domainkey.<domain>" must fit in 253 bytes.
	for _, s := range selectors {
		if len(s)+len(domain)+len("._domainkey.") > 253 {
			return "", nil, fmt.Errorf("selector '%s' makes the DKIM name longer than 253 bytes", s)
		}
	}
	return domain, selectors, nil
}

// run parses argv, runs the checks against the real resolver, prints the report and returns
// the exit status.
func run(argv []string, stdout, stderr io.Writer) int {
	a, err := parseArgs(argv)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n\n%s\n\nFor more information, try '--help'.\n", name, err, usage)
		return 2
	}
	if a.help {
		fmt.Fprint(stdout, help)
		return 0
	}
	if a.version {
		fmt.Fprintf(stdout, "%s %s\n", name, version)
		return 0
	}
	domain, selectors, err := plan(a)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 2
	}
	var server netip.AddrPort
	if a.resolver != "" {
		if server, err = emailauth.ParseServer(a.resolver); err != nil {
			fmt.Fprintf(stderr, "%s: --resolver '%s' is not an IP address or IP:PORT\n", name, a.resolver)
			return 2
		}
	} else {
		conf, _ := os.ReadFile(resolvConf)
		var ok bool
		if server, ok = emailauth.FirstNameserver(string(conf)); !ok {
			fmt.Fprintf(stderr, "%s: no nameserver in %s; pass --resolver IP\n", name, resolvConf)
			return 2
		}
	}
	res := emailauth.WireResolver{Server: server, Timeout: time.Duration(a.timeoutMS) * time.Millisecond}
	report := emailauth.CheckDomain(context.Background(), res, domain, selectors, a.strict)
	report.Resolver = server.String()
	text := emailauth.RenderText(report)
	if a.json {
		text = emailauth.RenderJSON(report)
	}
	if _, err := io.WriteString(stdout, text); err != nil {
		fmt.Fprintf(stderr, "%s: could not write the report: %v\n", name, err)
		return 2
	}
	return emailauth.ExitCode(report, a.strict)
}
