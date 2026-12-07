package pseudo

import (
	"crypto/rand"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func randPublic(t *testing.T, v4 bool) netip.Addr {
	t.Helper()
	for {
		var b [16]byte
		rand.Read(b[:])
		a := netip.AddrFrom16(b)
		if v4 {
			a = netip.AddrFrom4([4]byte(b[:4]))
		} else {
			b[0] = 0x20 | b[0]&0x1f // 2000::/3
			a = netip.AddrFrom16(b)
		}
		if pub, err := classify(a); err == nil && pub {
			return a
		}
	}
}

func TestAddrProperties(t *testing.T) {
	m, _ := Open("")
	seen := map[netip.Addr]netip.Addr{}
	for i := range 5000 {
		a := randPublic(t, i%2 == 0)
		p, err := m.Addr(a)
		if err != nil {
			t.Fatal(err)
		}
		if !pool4.Contains(p) && !pool6.Contains(p) {
			t.Fatalf("%s -> %s outside pseudonym pools", a, p)
		}
		if q, _ := m.Addr(a); q != p {
			t.Fatalf("inconsistent: %s -> %s, then %s", a, p, q)
		}
		if r, dup := seen[p]; dup && r != a {
			t.Fatalf("collision: %s and %s -> %s", r, a, p)
		}
		seen[p] = a
		if got := m.Reveal(p.String()); got != a.String() {
			t.Fatalf("reveal(%s) = %s, want %s", p, got, a)
		}
	}
}

func TestKeptUnchanged(t *testing.T) {
	m, _ := Open("")
	for _, s := range []string{"10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.1.1", "127.0.0.1",
		"169.254.1.1", "224.0.0.5", "255.255.255.255", "0.0.0.0", "192.0.2.10", "::1", "fe80::1%eth0",
		"fd00::1", "ff02::1", "2001:db8::1"} {
		a := netip.MustParseAddr(s)
		if p, err := m.Addr(a); err != nil || p != a {
			t.Errorf("Addr(%s) = %s, %v; want unchanged", s, p, err)
		}
	}
}

func TestUnsafe(t *testing.T) {
	m, _ := Open("")
	for _, s := range []string{"240.1.2.3", "3fff::1", "2002:5909:a0b::1", "2001:0:5909:a0b::1"} {
		if _, err := m.Addr(netip.MustParseAddr(s)); !errors.Is(err, ErrUnsafe) {
			t.Errorf("Addr(%s): want ErrUnsafe, got %v", s, err)
		}
	}
	if _, err := m.Prefix(netip.MustParsePrefix("5.9.10.11/6")); !errors.Is(err, ErrUnsafe) {
		t.Errorf("host address behind a short mask must be refused, got %v", err)
	}
	if p, err := m.Prefix(netip.MustParsePrefix("128.0.0.0/1")); err != nil || p.String() != "128.0.0.0/1" {
		t.Errorf("aggregate must be kept, got %s %v", p, err)
	}
}

func TestNesting(t *testing.T) {
	m, _ := Open("")
	m.Learn("route 5.9.10.0/26", "block 5.9.0.0/16") // order must not matter
	p16, _ := m.Prefix(netip.MustParsePrefix("5.9.0.0/16"))
	p26, _ := m.Prefix(netip.MustParsePrefix("5.9.10.0/26"))
	ifc, _ := m.Prefix(netip.MustParsePrefix("5.9.10.11/26"))
	gw, _ := m.Addr(netip.MustParseAddr("5.9.10.1"))
	if !p16.Contains(p26.Addr()) || ifc.Masked() != p26 || !p26.Contains(gw) {
		t.Fatalf("nesting lost: /16 %s, /26 %s, ifc %s, gw %s", p16, p26, ifc, gw)
	}
	if ifc.Addr().As4()[3]&63 != 11 || gw.As4()[3]&63 != 1 {
		t.Fatalf("host bits lost: %s %s", ifc, gw)
	}
}

// An address seen alone (e.g. in ss output) before its prefix (ip addr) must keep
// its pseudonym once the prefix is learned.
func TestAdoption(t *testing.T) {
	m, _ := Open("")
	a, _ := m.Addr(netip.MustParseAddr("5.9.10.11"))
	a6, _ := m.Addr(netip.MustParseAddr("2a01:4f8:10a:1::2"))
	m.Learn("5.9.10.11/26 2a01:4f8:10a:1::2/64")
	p, _ := m.Prefix(netip.MustParsePrefix("5.9.10.11/26"))
	p6, _ := m.Prefix(netip.MustParsePrefix("2a01:4f8:10a:1::2/64"))
	gw, _ := m.Addr(netip.MustParseAddr("5.9.10.1"))
	if p.Addr() != a || p6.Addr() != a6 || !p.Masked().Contains(gw) {
		t.Fatalf("adoption failed: %s vs %s, %s vs %s, gw %s", p, a, p6, a6, gw)
	}
}

func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m, _ := Open(path)
	m.Learn("5.9.10.0/26")
	a, _ := m.Addr(netip.MustParseAddr("5.9.10.11"))
	b, _ := m.Addr(netip.MustParseAddr("91.198.174.192"))
	tok := m.Token("host", "vpn.example.net")
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	m2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := m2.Addr(netip.MustParseAddr("5.9.10.11"))
	b2, _ := m2.Addr(netip.MustParseAddr("91.198.174.192"))
	c2, _ := m2.Addr(netip.MustParseAddr("5.9.10.12"))
	if a != a2 || b != b2 || m2.Token("host", "vpn.example.net") != tok {
		t.Fatal("mapping changed after reload")
	}
	if c2.As4()[0] != a.As4()[0] || c2.As4()[2] != a.As4()[2] {
		t.Fatalf("new address in known prefix not nested after reload: %s vs %s", c2, a)
	}
	if m2.Reveal(tok) != "vpn.example.net" {
		t.Fatal("token not revealed after reload")
	}
}

func TestReplaceIPsForms(t *testing.T) {
	m, _ := Open("")
	for in, real := range map[string]string{
		"Endpoint = [2a01:4f8:10a:1::2]:51820": "2a01:4f8:10a:1::2",
		"peer 91.198.174.192:51820":            "91.198.174.192",
		"src ::ffff:91.198.174.192 ok":         "91.198.174.192",
		"addr:2a01:4f8::1,":                    "2a01:4f8::1",
		"ip=91.198.174.193;":                   "91.198.174.193",
		"via 2a01:4f8::1.":                     "2a01:4f8::1",
	} {
		out, err := m.ReplaceIPs(in)
		if err != nil || strings.Contains(out, real) || m.Leaks(out) != 0 {
			t.Errorf("ReplaceIPs(%q) = %q, %v", in, out, err)
		}
	}
	for _, s := range []string{"std::string", "12:30:45", "aa:bb:cc:dd:ee:ff", "v1.2.3.4.5", "10.0.0.1/24", "::"} {
		if out, err := m.ReplaceIPs(s); err != nil || out != s {
			t.Errorf("ReplaceIPs(%q) = %q, %v; want unchanged", s, out, err)
		}
	}
}

func TestLeaksEncodings(t *testing.T) {
	m, _ := Open("")
	m.Addr(netip.MustParseAddr("91.198.174.192"))
	for _, s := range []string{"x 91.198.174.192 y", "192.174.198.91.in-addr.arpa", "ec2-91-198-174-192", "0x5bc6aec0"} {
		if m.Leaks(s) == 0 {
			t.Errorf("Leaks(%q) = 0", s)
		}
	}
	if m.Leaks("91.198.174.1920 191.198.174.192") != 0 {
		t.Error("false positive on longer numbers")
	}
}
