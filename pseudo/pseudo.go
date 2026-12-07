// Package pseudo maps public IP addresses to consistent, reversible pseudonyms.
//
// Pseudonyms are allocated randomly (not derived from the real address) inside
// ranges that never appear in real configs: 240.0.0.0/5 for IPv4 and 3fff::/20
// (RFC 9637) for IPv6. Structure is preserved only for prefixes the mapper has
// learned: an address inside a known public prefix keeps its host bits and lands
// inside that prefix's pseudonym. Unrelated addresses share no structure, so the
// mapping cannot be attacked bit by bit with chosen inputs.
//
// A standalone address keeps its low 8 bits (IPv4) or interface ID (IPv6) and gets
// a random /24 or /64 around them. If its /24../32 (or /64../128) prefix shows up
// later, that prefix adopts the existing block, so "a" and "a/26" stay consistent
// whatever order they are seen in.
//
// A Mapper is not safe for concurrent use.
package pseudo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ErrUnsafe means a value cannot be pseudonymized safely and must not be emitted.
var ErrUnsafe = errors.New("address cannot be pseudonymized safely")

var (
	reserved4 = netip.MustParsePrefix("240.0.0.0/4")
	pool4     = netip.MustParsePrefix("240.0.0.0/5") // stays clear of 255.255.255.255
	pool6     = netip.MustParsePrefix("3fff::/20")

	// Not identifying: kept as-is in addition to private, loopback, link-local, multicast.
	keep = mustPrefixes("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")

	// Embed an IPv4 address we do not decode (6to4, Teredo, NAT64): fail closed.
	unsupported = mustPrefixes("2002::/16", "2001::/32", "64:ff9b::/96", "64:ff9b:1::/48")
)

// Prefixes shorter than this are aggregates (0/1, ::/0, RIR blocks) and are kept.
const minBits4, minBits6 = 8, 16

// Standalone addresses keep the bits below this boundary.
const hostBits4, hostBits6 = 24, 64

func hostBits(a netip.Addr) int {
	if a.Is4() {
		return hostBits4
	}
	return hostBits6
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// classify reports whether a must be pseudonymized.
func classify(a netip.Addr) (bool, error) {
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false, nil
	}
	if reserved4.Contains(a) || pool6.Contains(a) {
		return false, ErrUnsafe // a real address inside pseudonym space would be ambiguous
	}
	for _, p := range unsupported {
		if p.Contains(a) {
			return false, ErrUnsafe
		}
	}
	for _, p := range keep {
		if p.Contains(a) {
			return false, nil
		}
	}
	return true, nil
}

type state struct {
	Key      string            `json:"key"`
	Addrs    map[string]string `json:"addrs"`    // real -> pseudo
	Prefixes map[string]string `json:"prefixes"` // real network -> pseudo network
	Tokens   map[string]string `json:"tokens"`   // token -> real value (non-secret kinds only)
}

// Mapper holds the mapping. Its state file is trusted-zone data: keep it 0600.
type Mapper struct {
	path  string
	key   []byte
	addr  map[netip.Addr]netip.Addr
	raddr map[netip.Addr]netip.Addr
	pfx   map[netip.Prefix]netip.Prefix
	rpfx  map[netip.Prefix]netip.Prefix
	tok   map[string]string // persisted reverse tokens
	seen  map[string]bool   // every real value tokenized in this process, for leak checks
	used  []netip.Prefix    // pseudo allocations, for overlap checks
}

// PersistKinds lists token kinds whose real values may be stored for reveal.
// Key-shaped tokens are never stored: the value might be a private key.
var PersistKinds = map[string]bool{"id": true, "text": true, "host": true}

// Open loads the mapper from path, or creates an empty one. An empty path keeps it in memory.
func Open(path string) (*Mapper, error) {
	m := &Mapper{
		path: path,
		addr: map[netip.Addr]netip.Addr{}, raddr: map[netip.Addr]netip.Addr{},
		pfx: map[netip.Prefix]netip.Prefix{}, rpfx: map[netip.Prefix]netip.Prefix{},
		tok: map[string]string{}, seen: map[string]bool{},
	}
	var st state
	data, err := os.ReadFile(path)
	switch {
	case path == "" || errors.Is(err, os.ErrNotExist):
		m.key = make([]byte, 32)
		rand.Read(m.key)
		return m, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if m.key, err = hex.DecodeString(st.Key); err != nil || len(m.key) != 32 {
		return nil, errors.New("state: bad key")
	}
	for r, p := range st.Addrs {
		ra, err1 := netip.ParseAddr(r)
		pa, err2 := netip.ParseAddr(p)
		if err1 != nil || err2 != nil {
			return nil, errors.New("state: bad address entry")
		}
		m.addr[ra], m.raddr[pa] = pa, ra
		m.used = append(m.used, netip.PrefixFrom(pa, pa.BitLen()))
	}
	for r, p := range st.Prefixes {
		rp, err1 := netip.ParsePrefix(r)
		pp, err2 := netip.ParsePrefix(p)
		if err1 != nil || err2 != nil {
			return nil, errors.New("state: bad prefix entry")
		}
		m.pfx[rp], m.rpfx[pp] = pp, rp
		m.used = append(m.used, pp)
	}
	maps.Copy(m.tok, st.Tokens)
	return m, nil
}

// Save writes the state atomically with 0600 permissions.
func (m *Mapper) Save() error {
	if m.path == "" {
		return nil
	}
	st := state{Key: hex.EncodeToString(m.key), Addrs: map[string]string{},
		Prefixes: map[string]string{}, Tokens: m.tok}
	for r, p := range m.addr {
		st.Addrs[r.String()] = p.String()
	}
	for r, p := range m.pfx {
		st.Prefixes[r.String()] = p.String()
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// graft returns the first net.Bits() bits of net followed by the remaining bits of a.
func graft(net netip.Prefix, a netip.Addr) netip.Addr {
	hi, lo := net.Addr().As16(), a.As16()
	bits := net.Bits()
	if a.Is4() {
		bits += 96
	}
	var out [16]byte
	for i := range out {
		switch n := bits - i*8; {
		case n >= 8:
			out[i] = hi[i]
		case n <= 0:
			out[i] = lo[i]
		default:
			mask := byte(0xff << (8 - n))
			out[i] = hi[i]&mask | lo[i]&^mask
		}
	}
	r := netip.AddrFrom16(out)
	if a.Is4() {
		r = r.Unmap()
	}
	return r
}

// parent finds the longest known real prefix of at most maxBits bits containing a.
func (m *Mapper) parent(a netip.Addr, maxBits int) (netip.Prefix, bool) {
	var best netip.Prefix
	found := false
	for r := range m.pfx {
		if r.Bits() <= maxBits && r.Contains(a) && (!found || r.Bits() > best.Bits()) {
			best, found = r, true
		}
	}
	return best, found
}

// random returns a random prefix of the given length inside the pseudonym pool.
func random(bits int, v4 bool) netip.Prefix {
	pool := pool6
	if v4 {
		pool = pool4
	}
	var rnd [16]byte
	rand.Read(rnd[:])
	a := netip.AddrFrom16(rnd)
	if v4 {
		a = netip.AddrFrom4([4]byte(rnd[:4]))
	}
	return netip.PrefixFrom(graft(pool, a), bits).Masked()
}

// free reports whether p overlaps no allocation except those ok allows.
func (m *Mapper) free(p netip.Prefix, ok func(u netip.Prefix) bool) bool {
	for _, u := range m.used {
		if u.Overlaps(p) && (ok == nil || !ok(u)) {
			return false
		}
	}
	return true
}

// alloc picks a fresh pseudo prefix; mk turns a random block into the candidate.
func (m *Mapper) alloc(bits int, v4 bool, mk func(netip.Prefix) netip.Prefix) (netip.Prefix, error) {
	pool := pool6
	if v4 {
		pool = pool4
	}
	if bits < pool.Bits() {
		return netip.Prefix{}, ErrUnsafe
	}
	for range 64 {
		p := mk(random(bits, v4))
		if m.free(p, nil) {
			m.used = append(m.used, p)
			return p, nil
		}
	}
	return netip.Prefix{}, errors.New("pseudonym pool exhausted")
}

func same(p netip.Prefix) netip.Prefix { return p }

// adopt reuses the block of an address mapped before its prefix n was known.
func (m *Mapper) adopt(n netip.Prefix) (netip.Prefix, bool) {
	if n.Bits() < hostBits(n.Addr()) {
		return netip.Prefix{}, false
	}
	for a, p := range m.addr {
		if !n.Contains(a) {
			continue
		}
		cand := netip.PrefixFrom(p, n.Bits()).Masked()
		// Only addresses that really belong to n may already sit inside cand.
		if m.free(cand, func(u netip.Prefix) bool {
			r, ok := m.raddr[u.Addr()]
			return u.IsSingleIP() && ok && n.Contains(r)
		}) {
			m.used = append(m.used, cand)
			return cand, true
		}
	}
	return netip.Prefix{}, false
}

// network maps a masked public prefix, nesting it under a known parent if any.
func (m *Mapper) network(n netip.Prefix) (netip.Prefix, error) {
	if p, ok := m.pfx[n]; ok {
		return p, nil
	}
	var p netip.Prefix
	if r, ok := m.parent(n.Addr(), n.Bits()-1); ok {
		p = netip.PrefixFrom(graft(m.pfx[r], n.Addr()), n.Bits()).Masked()
	} else if a, ok := m.adopt(n); ok {
		p = a
	} else {
		var err error
		if p, err = m.alloc(n.Bits(), n.Addr().Is4(), same); err != nil {
			return n, err
		}
	}
	m.pfx[n], m.rpfx[p] = p, n
	return p, nil
}

// Addr maps a single address. Non-public addresses are returned unchanged.
func (m *Mapper) Addr(a netip.Addr) (netip.Addr, error) {
	zone := a.Zone()
	a = a.WithZone("")
	if a.Is4In6() {
		p, err := m.Addr(a.Unmap())
		if err != nil {
			return a, err
		}
		return netip.AddrFrom16(p.As16()).WithZone(zone), nil
	}
	pub, err := classify(a)
	if err != nil || !pub {
		return a.WithZone(zone), err
	}
	if p, ok := m.addr[a]; ok {
		return p, nil
	}
	var p netip.Addr
	if r, ok := m.parent(a, a.BitLen()); ok {
		p = graft(m.pfx[r], a)
	} else {
		pn, err := m.alloc(hostBits(a), a.Is4(), func(block netip.Prefix) netip.Prefix {
			return netip.PrefixFrom(graft(block, a), a.BitLen())
		})
		if err != nil {
			return a, err
		}
		p = pn.Addr()
	}
	m.addr[a], m.raddr[p] = p, a
	return p, nil
}

// Prefix maps addr/len, preserving host bits (interface addresses keep their offset).
func (m *Mapper) Prefix(p netip.Prefix) (netip.Prefix, error) {
	a := p.Addr()
	if a.Is4In6() {
		return p, ErrUnsafe
	}
	pub, err := classify(a)
	if err != nil {
		return p, err
	}
	n := p.Masked()
	if !pub {
		return p, nil
	}
	minBits := minBits6
	if a.Is4() {
		minBits = minBits4
	}
	if n.Bits() < minBits {
		if n.Addr() != a {
			return p, ErrUnsafe // a host address hidden behind a short mask
		}
		return p, nil
	}
	pn, err := m.network(n)
	if err != nil {
		return p, err
	}
	return netip.PrefixFrom(graft(pn, a), p.Bits()), nil
}

// Learn registers every public prefix found in texts, shortest first, so that
// nesting is preserved regardless of the order in which values are processed.
func (m *Mapper) Learn(texts ...string) {
	var nets []netip.Prefix
	for _, s := range texts {
		for _, loc := range candRe.FindAllStringIndex(s, -1) {
			c := strings.Trim(s[loc[0]:loc[1]], ":.")
			if p, err := netip.ParsePrefix(c); err == nil {
				if pub, err := classify(p.Addr()); err == nil && pub {
					nets = append(nets, p.Masked())
				}
			}
		}
	}
	sort.Slice(nets, func(i, j int) bool { return nets[i].Bits() < nets[j].Bits() })
	for _, n := range nets {
		m.Prefix(n) // errors resurface when the value itself is mapped
	}
}

// Token returns a consistent opaque token for a non-IP identifier.
func (m *Mapper) Token(kind, real string) string {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(kind + "\x00" + real))
	t := kind + "#" + hex.EncodeToString(h.Sum(nil)[:5])
	if PersistKinds[kind] {
		m.tok[t] = real
	}
	if kind != "text" && len(real) >= 8 {
		m.seen[real] = true // free text is too generic to treat as a canary
	}
	return t
}

// Canary registers a removed secret so that Leaks fails if it shows up elsewhere.
func (m *Mapper) Canary(v string) {
	if len(v) >= 8 {
		m.seen[v] = true
	}
}

// candRe finds IPv6 (with optional zone, embedded IPv4, /len) and IPv4 (/len) candidates.
var candRe = regexp.MustCompile(`(?:[0-9A-Fa-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{1,4})?(?:%[0-9A-Za-z_.\-]+)?(?:/\d{1,3})?|\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,3})?`)

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isWord(b byte) bool {
	return isDigit(b) || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_'
}

// bounded reports whether s[i:j] is not glued to neighbouring address characters.
// trimmed means a leading ':' was cut off ("addr:2a01:..."), so ':' may precede.
func bounded(s string, i, j int, v6, trimmed bool) bool {
	if i > 0 {
		c := s[i-1]
		if v6 && (isWord(c) || c == ':' && !trimmed) || !v6 && isDigit(c) || c == '.' && i > 1 && isDigit(s[i-2]) {
			return false
		}
	}
	if j < len(s) {
		c := s[j]
		if v6 && isWord(c) || !v6 && isDigit(c) || c == '.' && j+1 < len(s) && isDigit(s[j+1]) {
			return false
		}
	}
	return true
}

// rewrite applies fn to every IP/prefix candidate in s; non-addresses are left alone.
func rewrite(s string, fn func(c string) (string, error)) (string, error) {
	var b strings.Builder
	last := 0
	for _, loc := range candRe.FindAllStringIndex(s, -1) {
		i, j := loc[0], loc[1]
		for i+1 < j && (s[i] == ':' || s[i] == '.') && s[i] != s[i+1] {
			i++ // ":2001:..." -> "2001:...", but keep "::1"
		}
		for j-1 > i && (s[j-1] == '.' || s[j-1] == ':' && s[j-2] != ':') {
			j--
		}
		c := s[i:j]
		if !bounded(s, i, j, strings.Contains(c, ":"), i > loc[0]) {
			continue
		}
		out, err := fn(c)
		if err != nil {
			return "", err
		}
		b.WriteString(s[last:i])
		b.WriteString(out)
		last = j
	}
	b.WriteString(s[last:])
	return b.String(), nil
}

// parseCand parses "addr", "addr%zone", "addr/len" or "addr%zone/len".
func parseCand(c string) (a netip.Addr, bits int, ok bool) {
	bits = -1
	if addr, l, found := strings.Cut(c, "/"); found {
		n, err := strconv.Atoi(l)
		if err != nil {
			return a, 0, false
		}
		bits, c = n, addr
	}
	a, err := netip.ParseAddr(c)
	if err != nil || bits > a.BitLen() {
		return a, 0, false
	}
	return a, bits, true
}

// ReplaceIPs pseudonymizes every public address and prefix in s.
func (m *Mapper) ReplaceIPs(s string) (string, error) {
	return rewrite(s, func(c string) (string, error) {
		a, bits, ok := parseCand(c)
		if !ok {
			return c, nil
		}
		if bits < 0 {
			p, err := m.Addr(a)
			return p.String(), err
		}
		zone := a.Zone()
		p, err := m.Prefix(netip.PrefixFrom(a.WithZone(""), bits))
		if err != nil {
			return "", err
		}
		if zone != "" {
			return p.Addr().WithZone(zone).String() + "/" + fmt.Sprint(bits), nil
		}
		return p.String(), nil
	})
}

var tokRe = regexp.MustCompile(`\b(?:id|text|host)#[0-9a-f]{10}\b`)

// Reveal replaces pseudonyms with real values. Its output is for humans only and
// must never be fed back to the agent.
func (m *Mapper) Reveal(s string) string {
	s, _ = rewrite(s, func(c string) (string, error) {
		a, bits, ok := parseCand(c)
		if !ok {
			return c, nil
		}
		real := m.revAddr(a.WithZone(""))
		if bits < 0 {
			return real.WithZone(a.Zone()).String(), nil
		}
		return netip.PrefixFrom(real, bits).String(), nil
	})
	return tokRe.ReplaceAllStringFunc(s, func(t string) string {
		if v, ok := m.tok[t]; ok {
			return v
		}
		return t
	})
}

var (
	ErrUnknownPseudonym = errors.New("unknown pseudonym")
	ErrRealPublic       = errors.New("real public address: use the pseudonym shown in outputs")
)

// Resolve turns an address supplied by the agent into the one to use on a target.
// Kept addresses (private, CGNAT, ...) pass unchanged and pseudonyms map back. Real
// public addresses are refused: the agent has only ever been shown pseudonyms.
func (m *Mapper) Resolve(a netip.Addr) (netip.Addr, error) {
	a = a.WithZone("")
	if pool4.Contains(a) || pool6.Contains(a) {
		if r := m.revAddr(a); r != a {
			return r, nil
		}
		return a, ErrUnknownPseudonym
	}
	switch pub, err := classify(a); {
	case err != nil:
		return a, err
	case pub:
		return a, ErrRealPublic
	}
	return a, nil
}

func (m *Mapper) revAddr(a netip.Addr) netip.Addr {
	if r, ok := m.raddr[a]; ok {
		return r
	}
	var best netip.Prefix
	found := false
	for p := range m.rpfx {
		if p.Contains(a) && (!found || p.Bits() > best.Bits()) {
			best, found = p, true
		}
	}
	if !found {
		return a
	}
	return graft(m.rpfx[best], a)
}

// Leaks counts real values known to this mapper that still occur in out, in the
// common textual encodings (dotted, reversed, dashed, hex, expanded IPv6).
// It never returns the values themselves.
func (m *Mapper) Leaks(out string) int {
	lower := strings.ToLower(out)
	n := 0
	check := func(s, v string, glued func(byte) bool) {
		for off := 0; ; {
			k := strings.Index(s[off:], v)
			if k < 0 {
				return
			}
			i, j := off+k, off+k+len(v)
			if (i == 0 || glued == nil || !glued(s[i-1])) && (j == len(s) || glued == nil || !glued(s[j])) {
				n++
				return
			}
			off = i + 1
		}
	}
	for r := range m.addr {
		dec, hex := encodings(r)
		for _, v := range dec {
			check(out, v, isDigit)
		}
		for _, v := range hex {
			check(lower, v, isHex)
		}
	}
	for r := range m.pfx {
		check(out, r.String(), isDigit)
	}
	for v := range m.seen {
		check(out, v, nil)
	}
	return n
}

func isHex(b byte) bool { return isDigit(b) || b >= 'a' && b <= 'f' || b == ':' }

// encodings returns decimal-looking and hex-looking (lowercase) forms of a.
func encodings(a netip.Addr) (dec, hex []string) {
	if !a.Is4() {
		return nil, []string{a.String(), a.StringExpanded()}
	}
	b := a.As4()
	return []string{
			a.String(),
			fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]),
			fmt.Sprintf("%d-%d-%d-%d", b[0], b[1], b[2], b[3]),
		}, []string{
			fmt.Sprintf("%02x%02x%02x%02x", b[0], b[1], b[2], b[3]),
			fmt.Sprintf("%02x%02x%02x%02x", b[3], b[2], b[1], b[0]),
		}
}
