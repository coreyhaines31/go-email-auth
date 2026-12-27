package emailauth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// RenderJSON returns r as indented JSON, ending in a newline.
func RenderJSON(r Report) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	// A Report holds only strings, numbers, booleans and slices, so encoding can't fail.
	_ = enc.Encode(r)
	return buf.String()
}

// RenderText returns r as a plain-text report for a terminal.
func RenderText(r Report) string {
	var out strings.Builder
	fmt.Fprintf(&out, "Email authentication for %s\n", r.Domain)
	if r.Resolver != "" {
		fmt.Fprintf(&out, "Resolver: %s\n", r.Resolver)
	}
	writeCheck(&out, "SPF", r.SPF)
	writeCheck(&out, "DMARC", r.DMARC)
	if len(r.DKIM) == 0 {
		out.WriteString("\nDKIM    not checked: pass --selector NAME (the s= value in a DKIM-Signature header)\n")
	}
	for _, c := range r.DKIM {
		writeCheck(&out, "DKIM", c)
	}
	fmt.Fprintf(&out, "\n%s\n", summary(r))
	return out.String()
}

func writeCheck(out *strings.Builder, kind string, c Check) {
	sel := ""
	if c.Selector != "" {
		sel = " (selector " + c.Selector + ")"
	}
	fmt.Fprintf(out, "\n%-8s%s%s\n", kind, c.Name, sel)
	status := "missing"
	switch c.Status {
	case StatusFound:
		status = "found"
		if len(c.Records) != 1 {
			status = fmt.Sprintf("found %d records", len(c.Records))
		}
	case StatusError:
		status = "lookup failed"
	}
	if c.Policy != "" {
		status += ", policy " + c.Policy
	}
	fmt.Fprintf(out, "  status   %s\n", status)
	for _, rec := range c.Records {
		fmt.Fprintf(out, "  record   %s\n", rec)
	}
	if len(c.Findings) == 0 {
		out.WriteString("  ok       no problems found\n")
	}
	for _, f := range c.Findings {
		fmt.Fprintf(out, "  %-8s %s: %s\n", strings.ToUpper(f.Severity), f.Code, f.Message)
	}
}

func summary(r Report) string {
	parts := []string{plural(r.Problems, "problem"), plural(r.Warnings, "warning")}
	if r.Errors > 0 {
		parts = append(parts, plural(r.Errors, "failed lookup"))
	}
	verdict := "FAIL"
	switch {
	case r.Errors > 0:
		verdict = "INCOMPLETE"
	case r.OK:
		verdict = "PASS"
	}
	return fmt.Sprintf("Result: %s (%s)", verdict, strings.Join(parts, ", "))
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
