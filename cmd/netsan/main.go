// Command netsan sanitizes network configs before they reach an LLM agent.
//
//	netsan sanitize [-f auto|json|lines|ini] [-state FILE] [-keep-text] < in > out
//	netsan reveal   [-state FILE] < agent-output > for-human
//	netsan serve    [-config FILE] [-state FILE]      MCP server over stdio, for the agent
//	netsan connect  [-config FILE] TARGET             human only, in a real terminal
//	netsan disconnect [-config FILE] TARGET|all
//	netsan status   [-config FILE]
//
// sanitize writes nothing to stdout unless the whole document passed; exit code 2
// means it refused. reveal is for the human only: never pipe it back to the agent.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"

	"sanitizer/gateway"
	"sanitizer/pseudo"
	"sanitizer/redact"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	statePath := fs.String("state", defaultPath("NETSAN_STATE", "state.json"), "mapping state file (trusted zone, 0600)")
	configPath := fs.String("config", defaultPath("NETSAN_CONFIG", "config.json"), "gateway config")
	format := fs.String("f", "auto", "input format: auto, json, lines (EdgeOS set/config.boot), ini (wg-quick)")
	keepText := fs.Bool("keep-text", false, "keep descriptions/comments (still IP- and secret-scanned)")
	quiet := fs.Bool("q", false, "do not print the findings summary to stderr")
	fs.Parse(args)

	switch cmd {
	case "sanitize":
		m := openState(*statePath)
		in := readStdin()
		rules := redact.DefaultRules()
		rules.KeepText = *keepText
		e := redact.New(m, rules)
		f := redact.Detect(in)
		if *format != "auto" {
			var err error
			if f, err = redact.ByName(*format); err != nil {
				fail(1, "%v", err)
			}
		}
		out, err := e.Sanitize(f, in)
		if err != nil {
			fail(2, "%v", err) // generic: never echo input
		}
		if err := m.Save(); err != nil {
			fail(1, "state: %v", err)
		}
		os.Stdout.Write(out)
		if !*quiet {
			report(f.Name(), e.Findings)
		}
	case "reveal":
		m := openState(*statePath)
		os.Stdout.WriteString(m.Reveal(string(readStdin())))
	case "serve":
		c := loadConfig(*configPath)
		m := openState(*statePath)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		s := &gateway.Server{C: c, M: m, Rules: redact.DefaultRules()}
		if err := s.Serve(ctx, os.Stdin, os.Stdout); err != nil {
			fail(1, "serve: %v", err)
		}
	case "connect":
		// Only a human at a terminal may open a connection: the agent's shell has no
		// TTY, and the password goes from the keyboard straight to ssh.
		if !interactive() {
			fail(1, "connect must be run by a human in a terminal")
		}
		c := loadConfig(*configPath)
		target := oneArg(fs)
		if err := c.Connect(target); err != nil {
			fail(1, "connect %s: %v", target, err)
		}
		fmt.Fprintf(os.Stderr, "netsan: %s connected\n", target)
	case "disconnect":
		c := loadConfig(*configPath)
		target := oneArg(fs)
		names := []string{target}
		if target == "all" {
			names = sortedTargets(c)
		}
		for _, n := range names {
			if err := c.Disconnect(n); err != nil {
				fail(1, "disconnect %s: %v", n, err)
			}
		}
	case "status":
		c := loadConfig(*configPath)
		for _, n := range sortedTargets(c) {
			state := "not connected"
			if c.Connected(n) {
				state = "connected"
			}
			fmt.Printf("%-16s %-8s %s\n", n, c.Targets[n].Kind, state)
		}
	default:
		usage()
	}
}

// interactive reports whether stdin is a real terminal and the process has a
// controlling terminal. /dev/null is a character device too, so it is excluded.
func interactive() bool {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if null, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, null) {
		return false
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	tty.Close()
	return true
}

func sortedTargets(c *gateway.Config) []string {
	names := make([]string, 0, len(c.Targets))
	for n := range c.Targets {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func oneArg(fs *flag.FlagSet) string {
	if fs.NArg() != 1 {
		usage()
	}
	return fs.Arg(0)
}

func openState(path string) *pseudo.Mapper {
	m, err := pseudo.Open(path)
	if err != nil {
		fail(1, "state: %v", err)
	}
	return m
}

func loadConfig(path string) *gateway.Config {
	c, err := gateway.Load(path)
	if err != nil {
		fail(1, "%v", err)
	}
	return c
}

func readStdin() []byte {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fail(1, "read: %v", err)
	}
	return in
}

func report(format string, f map[string]int) {
	reasons := make([]string, 0, len(f))
	for r := range f {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	fmt.Fprintf(os.Stderr, "netsan: format=%s", format)
	for _, r := range reasons {
		fmt.Fprintf(os.Stderr, " %s=%d", r, f[r])
	}
	fmt.Fprintln(os.Stderr)
}

func defaultPath(env, name string) string {
	if s := os.Getenv(env); s != "" {
		return s
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "netsan", name)
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  netsan sanitize [-state FILE] [-f FORMAT] [-keep-text] < input
  netsan reveal [-state FILE] < input
  netsan serve [-config FILE] [-state FILE]
  netsan connect [-config FILE] TARGET
  netsan disconnect [-config FILE] TARGET|all
  netsan status [-config FILE]`)
	os.Exit(1)
}

func fail(code int, format string, a ...any) {
	fmt.Fprintf(os.Stderr, "netsan: "+format+"\n", a...)
	os.Exit(code)
}
