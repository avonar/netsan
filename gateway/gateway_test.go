package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sanitizer/pseudo"
	"sanitizer/redact"
)

// fakeSSH stands in for ssh: "-O check" succeeds while $FAKE_DIR/up exists, a
// command run prints $FAKE_DIR/out and records the remote command.
const fakeSSH = `#!/bin/sh
for a; do last=$a; done
case " $* " in
*" -O check "*) [ -e "$FAKE_DIR/up" ]; exit $? ;;
*" -O exit "*) rm -f "$FAKE_DIR/up"; exit 0 ;;
esac
printf '%s' "$last" > "$FAKE_DIR/cmd"
cat "$FAKE_DIR/out"
echo "debug1: Connecting to router.example-home.net [5.9.10.11] port 22." >&2
`

const wgShow = `interface: wg0
  public key: PNcA+DAqV64W7LkvHyE6UFzWac146qZHnwzLcRb8ePw=
  private key: (hidden)
  listening port: 51820

peer: Hp5IROs0WdrVHCYN+nbiVaveBZvZ90+b/XlKe+F1Pcc=
  preshared key: (hidden)
  endpoint: 91.198.174.192:51820
  allowed ips: 10.8.0.2/32, 185.12.64.0/22
  latest handshake: 1 minute, 2 seconds ago
`

const wgConf = `[Interface]
PrivateKey = Hp5IROs0WdrVHCYN+nbiVaveBZvZ90+b/XlKe+F1Pcc=
ListenPort = 51820
`

func setup(t *testing.T) (*Server, string) {
	t.Helper()
	fake := t.TempDir()
	t.Setenv("FAKE_DIR", fake)
	bin := filepath.Join(fake, "ssh")
	if err := os.WriteFile(bin, []byte(fakeSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	ctl, err := os.MkdirTemp("", "ns")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(ctl) })
	os.Chmod(ctl, 0o700)
	cfg := map[string]any{
		"ssh": bin, "control_dir": ctl,
		"targets": map[string]any{
			"vps-fra": map[string]any{"host": "vps-fra", "kind": "linux", "description": "Hetzner box 5.9.10.11"},
		},
		"checks": map[string]any{"linux": map[string]any{
			"wg":     map[string]any{"argv": []string{"sudo", "wg", "show", "all"}, "format": "lines"},
			"wgconf": map[string]any{"argv": []string{"cat", "/etc/wireguard/wg0.conf"}, "format": "ini"},
			"route-get": map[string]any{"argv": []string{"ip", "route", "get", "{dst}", "from", "{src}"}, "format": "lines",
				"params": map[string]any{"dst": map[string]any{"type": "addr"}, "src": map[string]any{"type": "addr"}}},
			"ping": map[string]any{"argv": []string{"ping", "-c", "{count}", "-I", "{dev}", "{dst}"}, "format": "lines",
				"params": map[string]any{"count": map[string]any{"type": "int", "min": 1, "max": 10},
					"dev": map[string]any{"type": "iface"}, "dst": map[string]any{"type": "addr"}}},
		}},
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(fake, "config.json")
	os.WriteFile(path, data, 0o600)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := pseudo.Open("")
	return &Server{C: c, M: m, Rules: redact.DefaultRules()}, fake
}

// call sends one request through Serve and returns the tool result.
func call(t *testing.T, s *Server, method string, params any) (text string, isErr bool) {
	t.Helper()
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	pr, pw := io.Pipe()
	go func() {
		pw.Write(append(req, '\n'))
		pw.Close()
	}()
	var out strings.Builder
	if err := s.Serve(context.Background(), pr, &out); err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
			Tools   []struct{ Name string }
		}
		Error *rpcError
	}
	if err := json.NewDecoder(bufio.NewReader(strings.NewReader(out.String()))).Decode(&resp); err != nil {
		t.Fatalf("bad response %q: %v", out.String(), err)
	}
	if resp.Error != nil {
		return resp.Error.Message, true
	}
	if method == "tools/list" {
		for _, tl := range resp.Result.Tools {
			text += tl.Name + " "
		}
		return text, false
	}
	return resp.Result.Content[0].Text, resp.Result.IsError
}

var forbidden = []string{"5.9.10.11", "91.198.174.192", "185.12.64.0", "example-home.net",
	"Hp5IROs0WdrVHCYN", "PNcA+DAqV64W7Lkv"}

func assertClean(t *testing.T, text string) {
	t.Helper()
	for _, f := range forbidden {
		if strings.Contains(text, f) {
			t.Errorf("leaked %q in:\n%s", f, text)
		}
	}
}

func TestServe(t *testing.T) {
	s, fake := setup(t)
	run := func(target, check string) (string, bool) {
		return call(t, s, "tools/call", map[string]any{"name": "run",
			"arguments": map[string]any{"target": target, "check": check}})
	}

	if text, _ := call(t, s, "tools/list", nil); text != "list_targets run " {
		t.Fatalf("tools/list = %q", text)
	}
	text, isErr := call(t, s, "tools/call", map[string]any{"name": "list_targets"})
	if isErr || !strings.Contains(text, `"connected": false`) || !strings.Contains(text, "Hetzner box 24") {
		t.Fatalf("list_targets = %q", text)
	}
	assertClean(t, text)

	text, isErr = run("vps-fra", "wg")
	if !isErr || !strings.Contains(text, "netsan connect vps-fra") {
		t.Fatalf("run without a connection = %q", text)
	}

	os.WriteFile(filepath.Join(fake, "up"), nil, 0o600)
	os.WriteFile(filepath.Join(fake, "out"), []byte(wgShow), 0o600)
	text, isErr = run("vps-fra", "wg")
	if isErr || !strings.Contains(text, "wgkey#") || !strings.Contains(text, "10.8.0.2/32") ||
		!strings.Contains(text, "--- stderr ---") {
		t.Fatalf("run wg = %q", text)
	}
	if testing.Verbose() {
		t.Log(text)
	}
	assertClean(t, text)
	if cmd, _ := os.ReadFile(filepath.Join(fake, "cmd")); string(cmd) != "sudo wg show all" {
		t.Fatalf("remote command = %q", cmd)
	}

	os.WriteFile(filepath.Join(fake, "out"), []byte(wgConf), 0o600)
	text, isErr = run("vps-fra", "wgconf")
	if isErr || !strings.Contains(text, "PrivateKey = [redacted]") {
		t.Fatalf("run wgconf = %q", text)
	}
	assertClean(t, text)

	for _, args := range [][2]string{{"nope", "wg"}, {"vps-fra", "rm"}, {"vps-fra", "wg; id"}} {
		if text, isErr := run(args[0], args[1]); !isErr || !strings.Contains(text, "list_targets") {
			t.Errorf("run(%q, %q) = %q, want refusal", args[0], args[1], text)
		}
	}
}

func TestLoadRejectsOpenControlDir(t *testing.T) {
	s, fake := setup(t)
	os.Chmod(s.C.ControlDir, 0o755)
	if _, err := Load(filepath.Join(fake, "config.json")); err == nil {
		t.Fatal("control_dir readable by others must be rejected")
	}
}

func TestRemoteCommand(t *testing.T) {
	for argv, want := range map[string]string{
		"ip -j addr":      "ip -j addr",
		"echo a b|it's":   "echo 'a b|it'\\''s'",
		"cat /etc/x.conf": "cat /etc/x.conf",
	} {
		var a []string
		if argv == "echo a b|it's" {
			a = []string{"echo", "a b|it's"}
		} else {
			a = strings.Fields(argv)
		}
		if got := remoteCommand(a); got != want {
			t.Errorf("remoteCommand(%q) = %q, want %q", a, got, want)
		}
	}
}

func TestParams(t *testing.T) {
	s, fake := setup(t)
	os.WriteFile(filepath.Join(fake, "up"), nil, 0o600)
	os.WriteFile(filepath.Join(fake, "out"), []byte("5.9.10.11 via 5.9.10.1 dev eth0 src 10.77.0.5\n"), 0o600)
	pseudoOf := func(real string) string {
		a, err := s.M.Addr(netip.MustParseAddr(real))
		if err != nil {
			t.Fatal(err)
		}
		return a.String()
	}
	run := func(check string, args map[string]string) (string, bool) {
		return call(t, s, "tools/call", map[string]any{"name": "run",
			"arguments": map[string]any{"target": "vps-fra", "check": check, "args": args}})
	}
	lastCmd := func() string { b, _ := os.ReadFile(filepath.Join(fake, "cmd")); return string(b) }

	// A pseudonym goes out as the real address; the output comes back pseudonymized.
	text, isErr := run("route-get", map[string]string{"dst": pseudoOf("5.9.10.11"), "src": "10.77.0.5"})
	if isErr || lastCmd() != "ip route get 5.9.10.11 from 10.77.0.5" || !strings.Contains(text, pseudoOf("5.9.10.11")) {
		t.Fatalf("route-get: %q, cmd %q", text, lastCmd())
	}
	assertClean(t, text)

	if text, isErr = run("ping", map[string]string{"count": "3", "dev": "wg3", "dst": "192.168.3.3"}); isErr ||
		lastCmd() != "ping -c 3 -I wg3 192.168.3.3" {
		t.Fatalf("ping: %q, cmd %q", text, lastCmd())
	}

	for _, args := range []map[string]string{
		{"dst": "91.198.174.192", "src": "10.77.0.5"},    // real public address
		{"dst": "240.255.255.1", "src": "10.77.0.5"},     // pseudonym never issued
		{"dst": "10.0.0.1; id", "src": "10.77.0.5"},      // not an address
		{"dst": "10.0.0.1"},                              // missing param
		{"dst": "10.0.0.1", "src": "10.0.0.2", "x": "1"}, // unknown param
	} {
		before := lastCmd()
		if text, isErr := run("route-get", args); !isErr || lastCmd() != before || strings.Contains(text, "91.198.174.192") {
			t.Errorf("route-get %v = %q, want refusal without running", args, text)
		}
	}
	for _, args := range []map[string]string{
		{"count": "3", "dev": "-f", "dst": "10.0.0.1"},
		{"count": "1000", "dev": "wg3", "dst": "10.0.0.1"},
		{"count": "3", "dev": "wg3 eth0", "dst": "10.0.0.1"},
	} {
		if text, isErr := run("ping", args); !isErr {
			t.Errorf("ping %v = %q, want refusal", args, text)
		}
	}
}

func TestCheckValidation(t *testing.T) {
	for _, ch := range []Check{
		{Argv: []string{"ping", "{dst}"}}, // no param
		{Argv: []string{"ping", "x{dst}"}, Params: map[string]Param{"dst": {Type: "addr"}}}, // partial
		{Argv: []string{"ping"}, Params: map[string]Param{"dst": {Type: "addr"}}},           // unused
		{Argv: []string{"ping", "{dst}"}, Params: map[string]Param{"dst": {Type: "shell"}}}, // bad type
	} {
		if err := ch.validate(); err == nil {
			t.Errorf("validate(%v) passed", ch.Argv)
		}
	}
}

func TestTimeDateParams(t *testing.T) {
	m, _ := pseudo.Open("")
	s := &Server{M: m, Rules: redact.DefaultRules()}
	ch := Check{Argv: []string{"atopsar", "-r", "{day}", "-b", "{from}"},
		Params: map[string]Param{"day": {Type: "date"}, "from": {Type: "time"}}}
	if argv, err := s.argv(ch, map[string]string{"day": "20261201", "from": "03:00"}); err != nil ||
		strings.Join(argv, " ") != "atopsar -r 20261201 -b 03:00" {
		t.Fatalf("argv = %v, %v", argv, err)
	}
	for _, args := range []map[string]string{
		{"day": "2026120", "from": "03:00"}, {"day": "20261301", "from": "03:00"},
		{"day": "-1", "from": "03:00"}, {"day": "20261201", "from": "3:00"},
		{"day": "20261201", "from": "25:00"}, {"day": "20261201", "from": "03:00:00"},
	} {
		if _, err := s.argv(ch, args); err == nil {
			t.Errorf("argv(%v) accepted", args)
		}
	}
}
