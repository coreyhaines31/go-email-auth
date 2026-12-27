package emailauth

import (
	"context"
	"slices"
)

// zone is fixture DNS data that answers TXT lookups without a network: TXT records by name,
// and names whose lookup fails. Names missing from both are NXDOMAIN. It implements Resolver.
type zone struct {
	records  map[string][]string
	failures map[string]string
}

func newZone() *zone {
	return &zone{records: map[string][]string{}, failures: map[string]string{}}
}

// with adds txt to the records at name.
func (z *zone) with(name, txt string) *zone {
	z.records[name] = append(z.records[name], txt)
	return z
}

// withEmpty makes name exist with no TXT records (NOERROR, no data).
func (z *zone) withEmpty(name string) *zone {
	z.records[name] = []string{}
	return z
}

// withFailure makes every lookup of name fail for reason.
func (z *zone) withFailure(name, reason string) *zone {
	z.failures[name] = reason
	return z
}

func (z *zone) LookupTXT(_ context.Context, name string) (TxtAnswer, error) {
	if reason, ok := z.failures[name]; ok {
		return TxtAnswer{}, &LookupError{Name: name, Reason: reason}
	}
	records, ok := z.records[name]
	if !ok {
		return TxtAnswer{Records: []string{}, NXDomain: true}, nil
	}
	return TxtAnswer{Records: slices.Clone(records)}, nil
}
