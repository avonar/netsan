package redact

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sanitizer/pseudo"
)

// Everything real in testdata/*. None of it may survive sanitization.
var forbidden = []string{
	// WireGuard keys (private, preshared, public)
	"Hp5IROs0WdrVHCYN", "MPbz6l0+NmLQmK4K", "PNcA+DAqV64W7Lkv", "/KLjA6mkpjR4mBSr", "kiftWnBYMH3TsTOw",
	// passwords, PSKs, community, tokens, hashes, ssh key
	"Summer2024!", "IspPass123", "s3cr3tCommunity", "psk with spaces", "hunter2",
	"ghp_aBcDeFg", "$6$Qx1n2yHf", "AAAAC3NzaC1lZDI1NTE5",
	// public addresses in any form
	"5.9.10.1", "5-9-10-11", "91.198.174.192", "185.12.64.", "2a01:4f8",
	// names that resolve to or identify the servers and people
	"example-home.net", "example-dns.com", "bob@laptop", "bob@isp", "Bob", "bob:",
}

func sanitizeFile(t *testing.T, e *Engine, name string) string {
	t.Helper()
	in, err := os.ReadFile(filepath.Join("..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.Sanitize(Detect(in), in)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(out)
}

func TestSamplesDoNotLeak(t *testing.T) {
	m, _ := pseudo.Open("")
	e := New(m, DefaultRules())
	cases := map[string][]string{ // file -> values that must survive
		"usg-config.gateway.json": {"10.16.1.1/24", `"51820"`, "LAN_IN", "0.0.0.0/0", `"ssh-ed25519"`},
		"edgeos-set.txt":          {"10.16.1.1/24", "192.168.1.1/24", "/config/auth/wg.key", "authorization ro"},
		"edgeos-config.boot":      {"10.16.1.50/32", "listen-port 51820", "route-allowed-ips true"},
		"unifi-networkconf.json":  {"10.50.0.0/16", "wireguard-server", "5f8c2d1e9a3b4c0012345678"},
		"wg0.conf":                {"fd00:16::50/128", "0.0.0.0/1, 128.0.0.0/1", "PersistentKeepalive = 25"},
	}
	for name, keep := range cases {
		out := sanitizeFile(t, e, name)
		for _, f := range forbidden {
			if strings.Contains(out, f) {
				t.Errorf("%s: leaked %q", name, f)
			}
		}
		for _, k := range keep {
			if !strings.Contains(out, k) {
				t.Errorf("%s: lost %q", name, k)
			}
		}
	}
}

// The same real value must get the same pseudonym in every format.
func TestConsistentAcrossFormats(t *testing.T) {
	m, _ := pseudo.Open("")
	e := New(m, DefaultRules())
	wan, _ := m.Addr(netip.MustParseAddr("5.9.10.11"))
	peer := m.Token("wgkey", "PNcA+DAqV64W7LkvHyE6UFzWac146qZHnwzLcRb8ePw=")
	for _, name := range []string{"usg-config.gateway.json", "edgeos-set.txt", "edgeos-config.boot", "unifi-networkconf.json"} {
		out := sanitizeFile(t, e, name)
		if !strings.Contains(out, wan.String()) || !strings.Contains(out, peer) {
			t.Errorf("%s: WAN %s or peer %s missing", name, wan, peer)
		}
	}
}

func TestKeyClassification(t *testing.T) {
	r := DefaultRules()
	for k, want := range map[string]kind{
		"PrivateKey": kindSecret, "private-key": kindSecret, "preshared-key": kindSecret,
		"pre-shared-secret": kindSecret, "encrypted-password": kindSecret, "x_passphrase": kindSecret,
		"community": kindSecret, "md5-key": kindSecret, "key": kindSecret,
		"PublicKey": kindIdent, "public-keys": kindIdent, "host-name": kindIdent, "user": kindIdent,
		"description": kindText, "comment": kindText,
		"persistent-keepalive": kindPlain, "listen-port": kindPlain, "allowed-ips": kindPlain,
		"route-allowed-ips": kindPlain, "passive-interface": kindPlain,
	} {
		if got := r.kind(k); got != want {
			t.Errorf("kind(%q) = %d, want %d", k, got, want)
		}
	}
}

func TestScanner(t *testing.T) {
	m, _ := pseudo.Open("")
	e := New(m, DefaultRules())
	for in, bad := range map[string]string{
		"state=0x6a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d":           "6a1b2c3d4e5f",
		"-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXk=":       "b3BlbnNzaC1",
		"see https://u:pw-123@10.0.0.1/x":                            "pw-123",
		"auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl": "eyJhbGci",
		"blob Zk3jQ9xLp2Rt7Vw4Ns8Bc1Md6Hy0Ga5E":                      "Zk3jQ9xLp2",
		"ptr ec2-91-198-174-192.compute.amazonaws.com":               "91-198-174-192",
		"mail bob@example.org now":                                   "bob@",
	} {
		if out := e.Value("", in); strings.Contains(out, bad) {
			t.Errorf("Value(%q) = %q, still contains %q", in, out, bad)
		}
	}
	for _, ok := range []string{"/config/auth/wireguard/wg_private.key", "LAN_IN", "eth0.100", "5f8c2d1e9a3b4c0012345678"} {
		if out := e.Value("", ok); out != ok {
			t.Errorf("Value(%q) = %q, want unchanged", ok, out)
		}
	}
}

func FuzzSanitizeLines(f *testing.F) {
	f.Add("set x endpoint ", ":51820", byte(91), byte(198))
	f.Add("description '", "'", byte(5), byte(9))
	f.Add("ip", ".5", byte(8), byte(8))
	f.Fuzz(func(t *testing.T, pre, post string, a, b byte) {
		m, _ := pseudo.Open("")
		real := netip.AddrFrom4([4]byte{a, b, 10, 11})
		if _, err := m.Addr(real); err != nil {
			return
		}
		e := New(m, DefaultRules())
		out, err := e.Sanitize(Lines{}, []byte(pre+real.String()+post))
		if err != nil {
			return // refusing is always allowed
		}
		if m.Leaks(string(out)) != 0 {
			t.Fatalf("leak in %q", out)
		}
	})
}

// iproute2 JSON keeps address and mask apart; the interface prefix must still be
// learned so that the gateway lands in the same pseudo subnet.
func TestIprouteJSONPrefix(t *testing.T) {
	m, _ := pseudo.Open("")
	e := New(m, DefaultRules())
	in := `[{"ifname":"eth0","addr_info":[{"local":"5.9.10.11","prefixlen":26}]},{"gateway":"5.9.10.1"}]`
	if _, err := e.Sanitize(JSON{}, []byte(in)); err != nil {
		t.Fatal(err)
	}
	ifc, _ := m.Prefix(netip.MustParsePrefix("5.9.10.11/26"))
	gw, _ := m.Addr(netip.MustParseAddr("5.9.10.1"))
	if !ifc.Masked().Contains(gw) {
		t.Fatalf("gateway %s outside interface prefix %s", gw, ifc)
	}
}

// Command output lines often start with an address (ip route get, ip neigh).
func TestLinesFirstToken(t *testing.T) {
	m, _ := pseudo.Open("")
	e := New(m, DefaultRules())
	out, err := e.Sanitize(Lines{}, []byte("5.9.10.11 via 5.9.10.1 dev eth0\n91.198.174.192 dev wg0 lladdr x"))
	if err != nil || strings.Contains(string(out), "5.9.10") || strings.Contains(string(out), "91.198") {
		t.Fatalf("got %q, %v", out, err)
	}
}
