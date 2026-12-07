// Package gateway runs a fixed catalog of read-only commands on remote hosts over
// SSH and returns only sanitized output. It is meant to run as a dedicated OS user
// that alone can read the SSH keys, the control sockets and the mapping state.
//
// Authentication happens out of band: the human runs "netsan connect <target>" in
// their own terminal, types the password or passphrase into ssh, and leaves an SSH
// master connection behind. The gateway only multiplexes over that connection and
// never asks for, reads or stores a credential.
package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Check is one allowed command. The agent picks a check by id; an argv element
// "{name}" is replaced by the value of param name, validated by its type. All
// params are required, and a placeholder is always a whole argument.
type Check struct {
	Argv        []string         `json:"argv"`
	Format      string           `json:"format"` // json, lines, ini or auto
	Description string           `json:"description"`
	Params      map[string]Param `json:"params,omitempty"`
}

// Param types: iface (interface name), addr (IP address: internal ones as is,
// public ones only as pseudonyms), name (table or chain name), int (Min..Max),
// enum (one of Values), time (HH:MM), date (YYYYMMDD).
type Param struct {
	Type   string   `json:"type"`
	Values []string `json:"values,omitempty"`
	Min    int      `json:"min,omitempty"`
	Max    int      `json:"max,omitempty"`
}

var paramTypes = map[string]bool{"iface": true, "addr": true, "name": true, "int": true, "enum": true,
	"time": true, "date": true}

var placeholder = regexp.MustCompile(`^\{([a-z][a-z0-9_]*)\}$`)

func (ch *Check) validate() error {
	used := map[string]bool{}
	for _, a := range ch.Argv {
		if m := placeholder.FindStringSubmatch(a); m != nil {
			if _, ok := ch.Params[m[1]]; !ok {
				return fmt.Errorf("placeholder %s has no param", a)
			}
			used[m[1]] = true
		} else if strings.ContainsAny(a, "{}") {
			return fmt.Errorf("argument %q: a placeholder must be a whole argument", a)
		}
	}
	for name, p := range ch.Params {
		switch {
		case !used[name]:
			return fmt.Errorf("param %s is not used in argv", name)
		case !paramTypes[p.Type]:
			return fmt.Errorf("param %s: unknown type %q", name, p.Type)
		case p.Type == "enum" && len(p.Values) == 0:
			return fmt.Errorf("param %s: enum without values", name)
		case p.Type == "int" && p.Min > p.Max:
			return fmt.Errorf("param %s: min > max", name)
		}
	}
	return nil
}

// Target is a host the agent may query, by alias only.
type Target struct {
	Host        string `json:"host"` // Host entry in SSHConfig; never shown to the agent
	Kind        string `json:"kind"` // selects the check set
	Description string `json:"description"`
}

type Config struct {
	SSH        string                      `json:"ssh"`        // ssh binary, default "ssh"
	SSHConfig  string                      `json:"ssh_config"` // passed as -F; empty uses ssh defaults
	ControlDir string                      `json:"control_dir"`
	Persist    string                      `json:"persist"`    // master lifetime, default 8h
	Timeout    string                      `json:"timeout"`    // per check, default 30s
	MaxOutput  int64                       `json:"max_output"` // bytes per stream, default 4 MiB
	Targets    map[string]Target           `json:"targets"`
	Checks     map[string]map[string]Check `json:"checks"` // kind -> id -> check

	timeout time.Duration
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

var formats = map[string]bool{"json": true, "lines": true, "ini": true, "auto": true}

// Load reads and validates the config. The control directory must exist and be
// private to its owner: whoever can reach a master socket can run anything on the target.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.SSH == "" {
		c.SSH = "ssh"
	}
	if c.Persist == "" {
		c.Persist = "8h"
	}
	if c.Timeout == "" {
		c.Timeout = "30s"
	}
	if c.MaxOutput == 0 {
		c.MaxOutput = 4 << 20
	}
	if c.timeout, err = time.ParseDuration(c.Timeout); err != nil || c.timeout <= 0 {
		return nil, errors.New("config: bad timeout")
	}
	if _, err := time.ParseDuration(c.Persist); err != nil {
		return nil, errors.New("config: bad persist")
	}
	if !filepath.IsAbs(c.ControlDir) {
		return nil, errors.New("config: control_dir must be an absolute path")
	}
	fi, err := os.Stat(c.ControlDir)
	if err != nil || !fi.IsDir() {
		return nil, errors.New("config: control_dir must exist")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("config: control_dir must not be accessible to group or others (chmod 700)")
	}
	if len(c.Targets) == 0 {
		return nil, errors.New("config: no targets")
	}
	for name, t := range c.Targets {
		if !nameRe.MatchString(name) {
			return nil, fmt.Errorf("config: target %q: name must match %s", name, nameRe)
		}
		if t.Host == "" {
			return nil, fmt.Errorf("config: target %q: no host", name)
		}
		if len(c.Checks[t.Kind]) == 0 {
			return nil, fmt.Errorf("config: target %q: no checks for kind %q", name, t.Kind)
		}
		if len(c.socket(name)) > 100 { // sun_path is 104 bytes on macOS
			return nil, errors.New("config: control_dir path too long for a unix socket")
		}
	}
	for kind, checks := range c.Checks {
		for id, ch := range checks {
			if !nameRe.MatchString(id) || len(ch.Argv) == 0 || !formats[ch.Format] {
				return nil, fmt.Errorf("config: check %s/%s: need a valid id, argv and format", kind, id)
			}
			if err := ch.validate(); err != nil {
				return nil, fmt.Errorf("config: check %s/%s: %w", kind, id, err)
			}
		}
	}
	return &c, nil
}

func (c *Config) socket(target string) string { return filepath.Join(c.ControlDir, target) }
