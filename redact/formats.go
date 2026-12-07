package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// Format adapts one input syntax to the key/value pipeline.
type Format interface {
	Name() string
	Sanitize(e *Engine, input []byte) ([]byte, error)
}

// Detect picks a format from the input's shape.
func Detect(input []byte) Format {
	t := bytes.TrimSpace(input)
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		return JSON{}
	}
	if iniHeader.Match(t) {
		return INI{}
	}
	return Lines{}
}

func ByName(name string) (Format, error) {
	switch name {
	case "json":
		return JSON{}, nil
	case "lines", "vyatta", "edgeos":
		return Lines{}, nil
	case "ini", "wg":
		return INI{}, nil
	}
	return nil, errors.New("unknown format " + name)
}

// JSON handles any JSON document, plus // and /* */ comments (config.gateway.json
// examples often carry them; comments are dropped). Output keys are sorted.
type JSON struct{}

func (JSON) Name() string { return "json" }

func (JSON) Sanitize(e *Engine, input []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(stripComments(input)))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("invalid JSON") // the parser error may quote input
	}
	if dec.More() {
		return nil, errors.New("trailing data after JSON value")
	}
	var strs []string
	collect(doc, &strs)
	e.M.Learn(strs...)

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(e.walk(doc, "")); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func collect(v any, out *[]string) {
	switch v := v.(type) {
	case map[string]any:
		// iproute2 JSON splits interface prefixes: {"local": "5.9.10.11", "prefixlen": 26}.
		if l, ok := v["local"].(string); ok {
			if n, ok := v["prefixlen"].(json.Number); ok {
				*out = append(*out, l+"/"+n.String())
			}
		}
		for k, c := range v {
			*out = append(*out, k)
			collect(c, out)
		}
	case []any:
		for _, c := range v {
			collect(c, out)
		}
	case string:
		*out = append(*out, v)
	}
}

func (e *Engine) walk(v any, key string) any {
	switch v := v.(type) {
	case map[string]any:
		// Under an identifier key, child keys are the identifiers: "user": {"admin": ...}.
		named := e.R.kind(key) == kindIdent
		out := make(map[string]any, len(v))
		for k, c := range v {
			nk := e.Key(k)
			if named && !e.R.isKeyword(k) {
				nk = e.M.Token("id", k)
			}
			if e.R.kind(k) == kindSecret {
				out[nk] = e.redactAll(c, k, true)
			} else {
				out[nk] = e.walk(c, k)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, c := range v {
			out[i] = e.walk(c, key) // array elements inherit the key's meaning
		}
		return out
	case string:
		return e.Value(key, v)
	}
	return v // numbers, booleans, null
}

// redactAll drops every leaf under a secret key, keeping only the shape and file
// paths. First-level keys are replaced too: "community": {"<name>": ...} keeps the
// secret in the key; deeper keys are schema ("authorization") and stay readable.
func (e *Engine) redactAll(v any, key string, top bool) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, c := range v {
			nk := e.Key(k)
			if top {
				e.note("secret-field")
				nk = e.M.Token("secret", k)
			}
			out[nk] = e.redactAll(c, key, false)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, c := range v {
			out[i] = e.redactAll(c, key, top)
		}
		return out
	case string:
		return e.Value(key, v)
	case json.Number:
		e.note("secret-field")
		return Redacted
	}
	return v
}

// stripComments removes // and /* */ comments outside JSON strings.
func stripComments(in []byte) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case inStr:
			out.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
			out.WriteByte(c)
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			out.WriteByte('\n')
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			end := bytes.Index(in[i+2:], []byte("*/"))
			if end < 0 {
				i = len(in)
			} else {
				i += end + 3
			}
			out.WriteByte(' ')
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

// Lines handles whitespace-separated path syntaxes: EdgeOS/VyOS "set ..." commands
// and config.boot. Each token is read as the value of the token before it, so
// "encrypted-password X", "community X" and "peer <pubkey> allowed-ips X" all work.
type Lines struct{}

func (Lines) Name() string { return "lines" }

type token struct {
	ws, s string
	q     byte
}

func tokenize(line string) []token {
	var toks []token
	for i := 0; i < len(line); {
		j := i
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		if j == len(line) {
			if j > i {
				toks = append(toks, token{ws: line[i:j]})
			}
			break
		}
		t := token{ws: line[i:j]}
		if q := line[j]; q == '\'' || q == '"' {
			k := strings.IndexByte(line[j+1:], q)
			if k < 0 {
				k = len(line) - j - 1
			}
			t.q, t.s = q, line[j+1:j+1+k]
			i = min(j+k+2, len(line))
		} else {
			k := j
			for k < len(line) && line[k] != ' ' && line[k] != '\t' {
				k++
			}
			t.s, i = line[j:k], k
		}
		toks = append(toks, t)
	}
	return toks
}

func (Lines) Sanitize(e *Engine, input []byte) ([]byte, error) {
	lines := strings.Split(string(input), "\n")
	e.M.Learn(lines...)
	var b strings.Builder
	for n, line := range lines {
		if n > 0 {
			b.WriteByte('\n')
		}
		toks := tokenize(line)
		consumed := false // the previous token was a value, so this one is a key
		for i, t := range toks {
			v := t.s
			if t.s != "{" && t.s != "}" {
				prev := ""
				if i > 0 {
					prev = toks[i-1].s
				}
				if consumed || e.R.isKeyword(t.s) {
					prev = ""
				}
				v = e.Value(prev, t.s)
				consumed = prev != "" && e.R.kind(prev) != kindPlain
			}
			q := t.q
			if q == 0 && strings.ContainsAny(v, " \t") {
				q = '\''
			}
			b.WriteString(t.ws)
			if q != 0 {
				b.WriteByte(q)
				b.WriteString(v)
				b.WriteByte(q)
			} else {
				b.WriteString(v)
			}
		}
	}
	return []byte(b.String()), nil
}

// INI handles "key = value" files: wg-quick, NetworkManager keyfiles, systemd-networkd.
// Comments are treated as free text.
type INI struct{}

var (
	iniHeader = regexp.MustCompile(`(?m)^\s*\[[A-Za-z][\w .\-"]*\]\s*$`)
	iniPair   = regexp.MustCompile(`^(\s*)([^=#;\s][^=]*?)(\s*=\s*)(.*?)(\s*)$`)
	iniNote   = regexp.MustCompile(`^(\s*[#;]\s?)(.*)$`)
)

func (INI) Name() string { return "ini" }

func (INI) Sanitize(e *Engine, input []byte) ([]byte, error) {
	lines := strings.Split(string(input), "\n")
	e.M.Learn(lines...)
	var b strings.Builder
	for n, line := range lines {
		if n > 0 {
			b.WriteByte('\n')
		}
		switch {
		case iniHeader.MatchString(line):
			b.WriteString(line)
		case iniNote.MatchString(line):
			m := iniNote.FindStringSubmatch(line)
			b.WriteString(m[1] + e.Value("comment", m[2]))
		case iniPair.MatchString(line):
			m := iniPair.FindStringSubmatch(line)
			b.WriteString(m[1] + e.Key(m[2]) + m[3] + e.Value(m[2], m[4]) + m[5])
		default:
			b.WriteString(e.Value("", line))
		}
	}
	return []byte(b.String()), nil
}
