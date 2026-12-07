package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"sanitizer/pseudo"
	"sanitizer/redact"
)

// Server speaks MCP (JSON-RPC 2.0, one message per line) over stdio. Every text it
// returns is either fixed by this code or has passed redact.Engine.Sanitize.
//
// Requests run concurrently (a capture and a ping at the same time); the mapper is
// guarded by mu, and only the SSH round trips run outside it.
type Server struct {
	C     *Config
	M     *pseudo.Mapper
	Rules *redact.Rules

	mu sync.Mutex
}

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

const protocolVersion = "2025-06-18"

var tools = []map[string]any{
	{
		"name": "list_targets",
		"description": "List hosts you may query, their connection state and the checks available on each, " +
			"with the parameters each check takes. Public IPs, keys and host names in all outputs are " +
			"pseudonyms; internal IPs are real.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		"name": "run",
		"description": "Run one read-only check on a target and return its sanitized output. Pass the check's " +
			"parameters in args, all as strings. Addresses: internal ones as is, public ones only as the " +
			"pseudonyms seen in outputs. Several runs may be issued in parallel (e.g. a capture and a ping). " +
			"If the target is not connected, ask the user to run `netsan connect <target>` in their own " +
			"terminal; never ask them for a password.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target": map[string]any{"type": "string"},
				"check":  map[string]any{"type": "string"},
				"args":   map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			},
			"required": []string{"target", "check"},
		},
	},
}

// Serve handles requests until r is closed, then waits for those in flight.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	enc := json.NewEncoder(w)
	var wmu sync.Mutex
	var werr error
	send := func(resp response) {
		wmu.Lock()
		defer wmu.Unlock()
		if err := enc.Encode(resp); err != nil && werr == nil {
			werr = err
		}
	}
	var wg sync.WaitGroup
	for sc.Scan() {
		var req request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			send(response{JSONRPC: "2.0", Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if len(req.ID) == 0 { // notification
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := response{JSONRPC: "2.0", ID: req.ID}
			resp.Result, resp.Error = s.handle(ctx, req)
			send(resp)
		}()
	}
	wg.Wait()
	if werr != nil {
		return werr
	}
	return sc.Err()
}

func (s *Server) handle(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &p)
		v := p.ProtocolVersion
		if v == "" {
			v = protocolVersion
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "netsan", "version": "0.3"},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		var p struct {
			Name      string `json:"name"`
			Arguments struct {
				Target string            `json:"target"`
				Check  string            `json:"check"`
				Args   map[string]string `json:"args"`
			} `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params (args values must be strings)"}
		}
		var text string
		var err error
		switch p.Name {
		case "list_targets":
			text, err = s.listTargets()
		case "run":
			text, err = s.run(ctx, p.Arguments.Target, p.Arguments.Check, p.Arguments.Args)
		default:
			return nil, &rpcError{-32602, "unknown tool"}
		}
		s.mu.Lock()
		serr := s.M.Save()
		s.mu.Unlock()
		if serr != nil && err == nil {
			err = errors.New("state could not be saved")
		}
		if err != nil {
			return toolResult(err.Error(), true), nil
		}
		return toolResult(text, false), nil
	}
	return nil, &rpcError{-32601, "method not found"}
}

func toolResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

// sanitize runs one stream through the engine; the caller holds mu. On refusal
// only a fixed message is returned.
func (s *Server) sanitize(format string, data []byte) (string, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return "", nil
	}
	e := redact.New(s.M, s.Rules)
	f := redact.Detect(data)
	if format != "auto" {
		var err error
		if f, err = redact.ByName(format); err != nil {
			return "", err
		}
	}
	out, err := e.Sanitize(f, data)
	if err != nil {
		return "", errors.New("refused: output contained values that could not be sanitized")
	}
	return string(out), nil
}

func (s *Server) listTargets() (string, error) {
	type checkInfo struct {
		ID          string           `json:"id"`
		Description string           `json:"description,omitempty"`
		Params      map[string]Param `json:"params,omitempty"`
	}
	type targetInfo struct {
		Name        string      `json:"name"`
		Kind        string      `json:"kind"`
		Connected   bool        `json:"connected"`
		Description string      `json:"description,omitempty"`
		Checks      []checkInfo `json:"checks"`
	}
	connected := map[string]bool{}
	for name := range s.C.Targets {
		connected[name] = s.C.Connected(name)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Descriptions are written by the operator but may still name hosts or addresses:
	// they get the plain-value treatment (IPs, names, secrets), not text tokens.
	e := redact.New(s.M, s.Rules)
	var list []targetInfo
	for name, t := range s.C.Targets {
		ti := targetInfo{Name: name, Kind: t.Kind, Connected: connected[name], Description: e.Value("", t.Description)}
		for id, ch := range s.C.Checks[t.Kind] {
			ti.Checks = append(ti.Checks, checkInfo{id, e.Value("", ch.Description), ch.Params})
		}
		sort.Slice(ti.Checks, func(i, j int) bool { return ti.Checks[i].ID < ti.Checks[j].ID })
		list = append(list, ti)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return "", err
	}
	if s.M.Leaks(string(data)) > 0 {
		return "", errors.New("refused: target list contained values that could not be sanitized")
	}
	return string(data), nil
}

var (
	// Neither may start with "-": a value must never be read as an option.
	ifaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,14}$`)
	identRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// argv fills the check's placeholders. Errors name the parameter, never echo a
// resolved address. The caller holds mu (addresses are resolved via the mapper).
func (s *Server) argv(ch Check, args map[string]string) ([]string, error) {
	for name := range args {
		if _, ok := ch.Params[name]; !ok {
			return nil, fmt.Errorf("unexpected parameter %q", name)
		}
	}
	vals := map[string]string{}
	for name, p := range ch.Params {
		v, ok := args[name]
		if !ok {
			return nil, fmt.Errorf("missing parameter %q", name)
		}
		bad := fmt.Errorf("parameter %q: invalid %s", name, p.Type)
		switch p.Type {
		case "iface":
			if !ifaceRe.MatchString(v) {
				return nil, bad
			}
		case "name":
			if !identRe.MatchString(v) {
				return nil, bad
			}
		case "enum":
			if !slices.Contains(p.Values, v) {
				return nil, fmt.Errorf("parameter %q: must be one of %s", name, strings.Join(p.Values, ", "))
			}
		case "int":
			n, err := strconv.Atoi(v)
			if err != nil || n < p.Min || n > p.Max {
				return nil, fmt.Errorf("parameter %q: must be an integer %d..%d", name, p.Min, p.Max)
			}
			v = strconv.Itoa(n)
		case "time":
			if _, err := time.Parse("15:04", v); err != nil || len(v) != 5 {
				return nil, fmt.Errorf("parameter %q: must be HH:MM", name)
			}
		case "date":
			if _, err := time.Parse("20060102", v); err != nil || len(v) != 8 {
				return nil, fmt.Errorf("parameter %q: must be YYYYMMDD", name)
			}
		case "addr":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return nil, bad
			}
			if a, err = s.M.Resolve(a); err != nil {
				return nil, fmt.Errorf("parameter %q: %v", name, err)
			}
			v = a.String()
		}
		vals[name] = v
	}
	out := make([]string, len(ch.Argv))
	for i, a := range ch.Argv {
		if m := placeholder.FindStringSubmatch(a); m != nil {
			out[i] = vals[m[1]]
		} else {
			out[i] = a
		}
	}
	return out, nil
}

func (s *Server) run(ctx context.Context, target, check string, args map[string]string) (string, error) {
	t, ok := s.C.Targets[target]
	if !ok {
		return "", errors.New("unknown target; call list_targets")
	}
	ch, ok := s.C.Checks[t.Kind][check]
	if !ok {
		return "", errors.New("unknown check for this target; call list_targets")
	}
	s.mu.Lock()
	argv, err := s.argv(ch, args)
	s.mu.Unlock()
	if err != nil {
		return "", fmt.Errorf("%s/%s: %v", target, check, err)
	}
	ch.Argv = argv
	res, err := s.C.Run(ctx, target, ch)
	switch {
	case errors.Is(err, ErrNotConnected):
		return "", fmt.Errorf("%s: not connected. Ask the user to run `netsan connect %s` in their own terminal "+
			"(not through you); do not ask for a password", target, target)
	case errors.Is(err, ErrTimeout), errors.Is(err, ErrTooLarge):
		return "", fmt.Errorf("%s/%s: %v", target, check, err)
	case err != nil:
		return "", fmt.Errorf("%s/%s: ssh failed", target, check)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	out, err := s.sanitize(ch.Format, res.Stdout)
	if err != nil {
		return "", err
	}
	errOut, err := s.sanitize("lines", res.Stderr)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "exit=%d\n", res.Exit)
	b.WriteString(out)
	if errOut != "" {
		b.WriteString("\n--- stderr ---\n")
		b.WriteString(errOut)
	}
	return b.String(), nil
}
