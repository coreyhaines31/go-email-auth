package emailauth

import "testing"

func TestParseServer(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.53":     "192.0.2.53:53",
		"127.0.0.1:5353": "127.0.0.1:5353",
		" 10.0.0.1 ":     "10.0.0.1:53",
		"[::1]:5300":     "[::1]:5300",
		"::1":            "[::1]:53",
	} {
		got, err := ParseServer(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseServer(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"dns.example", "", "1.2.3.4:99999", "::1:53x"} {
		if got, err := ParseServer(in); err == nil {
			t.Errorf("ParseServer(%q) = %v, want an error", in, got)
		}
	}
}

func TestFirstNameserver(t *testing.T) {
	conf := "# generated\nsearch ex.com\nnameserver not-an-ip\nnameserver   10.0.0.2\nnameserver 10.0.0.3\n"
	if got, ok := FirstNameserver(conf); !ok || got.String() != "10.0.0.2:53" {
		t.Errorf("got %v, %v; want 10.0.0.2:53", got, ok)
	}
	if got, ok := FirstNameserver("nameserver fe80::1%eth0\n"); !ok || got.Addr().Zone() != "eth0" || got.Port() != 53 {
		t.Errorf("IPv6 with a zone: got %v, %v", got, ok)
	}
	if _, ok := FirstNameserver("search ex.com\n"); ok {
		t.Error("found a nameserver in a file without one")
	}
}
