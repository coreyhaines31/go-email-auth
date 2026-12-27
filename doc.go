// Package emailauth checks whether a domain publishes the DNS records that let receivers trust
// its email: SPF, DMARC and DKIM. It looks up TXT records through a Resolver, flags the common
// mistakes as Findings, and renders a Report as text or JSON.
//
// It only reads DNS. It never sends email.
package emailauth
