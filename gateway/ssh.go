package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// base returns the ssh options shared by every invocation for target.
func (c *Config) base(target string) []string {
	args := []string{"-o", "ControlPath=" + c.socket(target)}
	if c.SSHConfig != "" {
		args = append(args, "-F", c.SSHConfig)
	}
	return args
}

// Connect starts the master connection for target in the foreground of the
// caller's terminal: ssh itself prompts for the password, passphrase or second
// factor on /dev/tty, then backgrounds (-f). Nothing is read or stored by netsan.
func (c *Config) Connect(target string) error {
	t, ok := c.Targets[target]
	if !ok {
		return errors.New("unknown target")
	}
	if c.Connected(target) {
		return nil
	}
	args := append(c.base(target),
		"-o", "ControlMaster=yes", "-o", "ControlPersist="+c.Persist,
		"-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
		"-N", "-f", t.Host)
	cmd := exec.Command(c.SSH, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// Connected reports whether a live master connection exists for target.
func (c *Config) Connected(target string) bool {
	t, ok := c.Targets[target]
	if !ok {
		return false
	}
	args := append(c.base(target), "-O", "check", t.Host)
	return exec.Command(c.SSH, args...).Run() == nil
}

// Disconnect closes the master connection for target, if any.
func (c *Config) Disconnect(target string) error {
	t, ok := c.Targets[target]
	if !ok {
		return errors.New("unknown target")
	}
	if !c.Connected(target) {
		return nil
	}
	args := append(c.base(target), "-O", "exit", t.Host)
	return exec.Command(c.SSH, args...).Run()
}

var (
	ErrNotConnected = errors.New("not connected")
	ErrTooLarge     = errors.New("output too large")
	ErrTimeout      = errors.New("timed out")
)

// Result is raw, unsanitized command output: it must not leave the gateway as is.
type Result struct {
	Stdout, Stderr []byte
	Exit           int
}

// Run executes check on target over the existing master connection only.
// BatchMode forbids any prompt, so a dead master fails instead of asking.
func (c *Config) Run(ctx context.Context, target string, ch Check) (*Result, error) {
	t, ok := c.Targets[target]
	if !ok {
		return nil, errors.New("unknown target")
	}
	if !c.Connected(target) {
		return nil, ErrNotConnected
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	args := append(c.base(target), "-o", "ControlMaster=no", "-o", "BatchMode=yes", "-T",
		t.Host, "--", remoteCommand(ch.Argv))
	cmd := exec.CommandContext(ctx, c.SSH, args...)
	stdout := &capped{max: c.MaxOutput}
	stderr := &capped{max: c.MaxOutput}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	switch {
	case ctx.Err() != nil:
		return nil, ErrTimeout
	case stdout.over || stderr.over:
		return nil, ErrTooLarge
	}
	res := &Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		res.Exit = exit.ExitCode()
	} else if err != nil {
		return nil, fmt.Errorf("ssh: %w", err)
	}
	return res, nil
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./:=,@%+-]+$`)

// remoteCommand joins argv for the remote shell. A forced command on the target
// sees this exact string in SSH_ORIGINAL_COMMAND, so plain words stay unquoted.
func remoteCommand(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		if plainWord.MatchString(a) {
			q[i] = a
		} else {
			q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(q, " ")
}

// capped buffers up to max bytes and then discards, remembering that it overflowed.
type capped struct {
	bytes.Buffer
	max  int64
	over bool
}

func (w *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := w.max - int64(w.Len()); int64(n) > room {
		w.over = true
		p = p[:max(room, 0)]
	}
	w.Buffer.Write(p)
	return n, nil
}
