// Package redact sanitizes structured configs by key name and value shape.
//
// Every string value goes through the same pipeline, whatever the format:
//
//  1. the key classifies the value: secret, identifier, free text or plain;
//  2. secrets are dropped (absolute file paths survive: they say where a key is, not what it is);
//  3. public IPs and prefixes are pseudonymized;
//  4. identifiers and free text become consistent tokens;
//  5. a scanner tokenizes DNS names and e-mails and removes secrets that slipped
//     into plain fields.
//
// After formatting, the caller must run Mapper.Leaks on the final output and
// refuse to emit it if anything known is still there (see Sanitize).
package redact

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strings"

	"sanitizer/pseudo"
)

const Redacted = "[redacted]"

type kind int

const (
	kindPlain kind = iota
	kindSecret
	kindIdent
	kindText
)

// Rules classify keys. Regexps match the normalized key: lowercase, without "-_. ".
type Rules struct {
	Public         *regexp.Regexp // public keys: identifying, not secret
	Secret         *regexp.Regexp
	Ident          *regexp.Regexp // anchored: these are also container names ("user admin")
	Text           *regexp.Regexp
	SecretPrefixes []string // matched against the raw key, e.g. UniFi "x_"
	KeepText       bool     // pass free text through (after IP and secret scanning)
}

func DefaultRules() *Rules {
	return &Rules{
		Public: regexp.MustCompile(`publickey|pubkey`),
		Secret: regexp.MustCompile(`password|passwd|passphrase|^pass$|^pwd$|secret|privatekey|privkey|presharedkey|^psk|psk$|` +
			`token|apikey|community|md5key|authkey|authenticationkey|encryptionkey|signingkey|hostkey|` +
			`credential|cookie|^key$|keyfile$|wpakey|wepkey|^salt$`),
		Ident: regexp.MustCompile(`^(hostname|host|fqdn|ssid|essid|bssid|serial|serialnumber|mac|macaddress|hwaddr|` +
			`email|user|userid|username|login|owner|contact|location|sitename|systemname|domain|domainname|searchdomain)$`),
		Text:           regexp.MustCompile(`description|comment|^desc$|alias|^note|remark|banner|motd|^label$`),
		SecretPrefixes: []string{"x_"},
	}
}

func normKey(k string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '-', '_', '.', ' ':
			return -1
		}
		return r
	}, strings.ToLower(k))
}

func (r *Rules) kind(key string) kind {
	if key == "" {
		return kindPlain
	}
	for _, p := range r.SecretPrefixes {
		if strings.HasPrefix(key, p) {
			return kindSecret
		}
	}
	n := normKey(key)
	switch {
	case r.Public.MatchString(n):
		return kindIdent
	case r.Secret.MatchString(n):
		return kindSecret
	case r.Ident.MatchString(n):
		return kindIdent
	case r.Text.MatchString(n):
		return kindText
	}
	return kindPlain
}

// isKeyword reports whether k names a container ("user", "host"), so that in path
// syntaxes it is read as a key even where a value could stand.
func (r *Rules) isKeyword(k string) bool { return r.Ident.MatchString(normKey(k)) }

var (
	pathLike = regexp.MustCompile(`^/[A-Za-z0-9._/\-]+$`)
	// 32-byte base64 key (WireGuard): 43 significant chars, the last one has 2 zero bits.
	wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)
	wgKeyIn = regexp.MustCompile(`(^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)`)
	pemRe   = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	uriCred = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s:@]+):[^/\s@]+@`)
	dashed  = regexp.MustCompile(`(^|[^0-9])(\d{1,3})([-_])(\d{1,3})[-_](\d{1,3})[-_](\d{1,3})`)
	emailRe = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}\b`)
	fqdnRe  = regexp.MustCompile(`(?i)(^|[^a-z0-9/._\-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}))\b`)
	// Dotted names with these suffixes are file names, not hosts.
	fileExt = map[string]bool{"key": true, "pub": true, "conf": true, "cfg": true, "boot": true,
		"json": true, "yaml": true, "yml": true, "txt": true, "log": true, "pem": true, "crt": true,
		"cer": true, "sh": true, "py": true, "service": true, "network": true, "netdev": true,
		"socket": true, "timer": true, "rules": true, "bak": true, "old": true, "gz": true}
	// Formats that are secret by construction.
	patterns = []*regexp.Regexp{
		regexp.MustCompile(`\$(?:1|2[aby]?|5|6|7|y|gy)\$[./A-Za-z0-9$]{8,}`), // crypt(3) hashes
		regexp.MustCompile(`\b(?:0x)?[0-9A-Fa-f]{32,}\b`),                    // raw keys, e.g. ip xfrm
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),
		regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{20,}`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), // JWT
	}
	entropyCand = regexp.MustCompile(`[A-Za-z0-9+/=_\-]{24,}`)
)

// Engine applies Rules with one Mapper. Findings counts what was removed, by reason.
type Engine struct {
	M        *pseudo.Mapper
	R        *Rules
	Findings map[string]int
}

func New(m *pseudo.Mapper, r *Rules) *Engine {
	return &Engine{M: m, R: r, Findings: map[string]int{}}
}

func (e *Engine) note(reason string) { e.Findings[reason]++ }

// Value sanitizes s, the value of key (key may be empty).
func (e *Engine) Value(key, s string) string {
	k := e.R.kind(key)
	if s == "" {
		return s
	}
	if k == kindSecret {
		if pathLike.MatchString(s) && !wgKeyRe.MatchString(s) {
			return s
		}
		e.M.Canary(s)
		e.note("secret-field")
		return Redacted
	}
	if wgKeyRe.MatchString(s) {
		return e.M.Token("wgkey", s)
	}
	out, err := e.M.ReplaceIPs(s)
	if err != nil {
		e.note("unsafe-ip")
		return Redacted
	}
	switch k {
	case kindIdent:
		if isAddr(s) {
			return out
		}
		return e.M.Token("id", s)
	case kindText:
		if !e.R.KeepText {
			return e.M.Token("text", s)
		}
	}
	return e.scan(out)
}

// Key sanitizes an object key or a path element: it may itself be an address,
// a prefix or a key (EdgeOS and USG use peer public keys as node names).
func (e *Engine) Key(k string) string {
	if wgKeyRe.MatchString(k) {
		return e.M.Token("wgkey", k)
	}
	out, err := e.M.ReplaceIPs(k)
	if err != nil {
		e.note("unsafe-ip")
		return e.M.Token("id", k)
	}
	return e.scan(out)
}

func isAddr(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func (e *Engine) scan(s string) string {
	if pemRe.MatchString(s) {
		e.note("pem")
		return Redacted
	}
	s = uriCred.ReplaceAllStringFunc(s, func(m string) string {
		sm := uriCred.FindStringSubmatch(m)
		e.note("uri-credentials")
		return sm[1] + e.M.Token("id", sm[2]) + ":" + Redacted + "@"
	})
	s = replaceGroup(wgKeyIn, s, 2, func(k string) string { return e.M.Token("wgkey", k) })
	s = replaceGroup(dashed, s, 0, func(m string) string { return e.dashedIP(m) })
	s = emailRe.ReplaceAllStringFunc(s, func(m string) string { return e.M.Token("id", m) })
	s = replaceGroup(fqdnRe, s, 2, func(h string) string {
		if fileExt[strings.ToLower(h[strings.LastIndexByte(h, '.')+1:])] {
			return h
		}
		return e.M.Token("host", h)
	})
	for _, re := range patterns {
		s = re.ReplaceAllStringFunc(s, func(string) string { e.note("pattern"); return Redacted })
	}
	return entropyCand.ReplaceAllStringFunc(s, func(t string) string {
		if strings.HasPrefix(t, "/") || strings.Count(t, "/") >= 2 || !highEntropy(t) {
			return t
		}
		e.note("entropy")
		return Redacted
	})
}

// dashedIP pseudonymizes "a-b-c-d" forms found in hostnames such as ec2-1-2-3-4.
func (e *Engine) dashedIP(m string) string {
	sm := dashed.FindStringSubmatch(m)
	a, err := netip.ParseAddr(sm[2] + "." + sm[4] + "." + sm[5] + "." + sm[6])
	if err != nil {
		return m
	}
	p, err := e.M.Addr(a)
	if err != nil {
		e.note("unsafe-ip")
		return sm[1] + Redacted
	}
	return sm[1] + strings.ReplaceAll(p.String(), ".", sm[3])
}

func highEntropy(t string) bool {
	var upper, lower, digit bool
	freq := map[rune]float64{}
	for _, r := range t {
		freq[r]++
		upper = upper || r >= 'A' && r <= 'Z'
		lower = lower || r >= 'a' && r <= 'z'
		digit = digit || r >= '0' && r <= '9'
	}
	classes := 0
	for _, b := range []bool{upper, lower, digit} {
		if b {
			classes++
		}
	}
	h := 0.0
	for _, c := range freq {
		p := c / float64(len(t))
		h -= p * math.Log2(p)
	}
	return classes >= 2 && h >= 4.2
}

// replaceGroup replaces submatch g of every match of re with fn(submatch).
func replaceGroup(re *regexp.Regexp, s string, g int, fn func(string) string) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		i, j := m[2*g], m[2*g+1]
		b.WriteString(s[last:i])
		b.WriteString(fn(s[i:j]))
		last = j
	}
	b.WriteString(s[last:])
	return b.String()
}

// ErrLeak means the final output still contained a known real value.
var ErrLeak = errors.New("refused: output still contains known real values")

// Sanitize runs format f over input and verifies the result. On any error
// nothing from input may be emitted.
func (e *Engine) Sanitize(f Format, input []byte) ([]byte, error) {
	out, err := f.Sanitize(e, input)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name(), err)
	}
	if n := e.M.Leaks(string(out)); n > 0 {
		return nil, fmt.Errorf("%w (%d)", ErrLeak, n)
	}
	return out, nil
}
