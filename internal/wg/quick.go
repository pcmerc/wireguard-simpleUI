package wg

import (
	"bytes"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// QuickConfig is the configuration of a WireGuard server as wg-quick reads
// it (wg0.conf), with the names that other programs leave in its comments.
type QuickConfig struct {
	PrivateKey string
	Line       int // of its [Interface]
	ListenPort int // 0: not set, so another one with every start
	MTU        int // 0: not set
	Addresses  []netip.Prefix
	Amnezia    Amnezia
	Peers      []QuickPeer
	// Ignored are the other settings of [Interface], such as PostUp, and
	// Unsupported the ones of AmneziaWG that this program does not know.
	Ignored     []string
	Unsupported []string
	// Saved: SaveConfig is on, so WireGuard itself wrote the file. The
	// Endpoint of a peer is where it was last then.
	Saved bool
	// Table is where wg-quick put the routes to what is behind the peers:
	// "off" (nowhere) or a table of its own. "" is the usual one, main.
	Table string
}

// QuickPeer is a [Peer] of a QuickConfig.
type QuickPeer struct {
	Line         int // of its [Peer]
	Name, Email  string
	PublicKey    string
	PresharedKey string
	AllowedIPs   []netip.Prefix
	Endpoint     bool // it has one: a server that the peer does not have to connect to first
}

// QuickError is a mistake in a configuration. What names it for the reader
// and is never a key or the value of one.
type QuickError struct {
	Line int
	Kind QuickErrorKind
	What string
}

// QuickErrorKind is what is wrong in a line.
type QuickErrorKind int

const (
	QuickNoText    QuickErrorKind = iota // not a text file
	QuickLine                            // neither a section nor "name = value"
	QuickSection                         // a section other than [Interface] and [Peer], or a second [Interface]
	QuickSetting                         // a setting that WireGuard does not know (What)
	QuickValue                           // an invalid value of the setting What
	QuickMissing                         // the setting What is missing in the section
	QuickTwice                           // the setting What is there twice
	QuickNoServer                        // no [Interface]
	quickMaxErrors = 50
)

// maxQuickLine is far more than wg-quick's own tools write in a line.
const maxQuickLine = 16 << 10

// ParseQuick reads the configuration of a server. It returns every mistake it
// finds, up to a limit, and nothing it returns contains the value of a key.
func ParseQuick(data []byte) (*QuickConfig, []QuickError) {
	p := &quickParser{c: &QuickConfig{}}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return p.c, []QuickError{{Kind: QuickNoText}}
	}
	for i, line := range strings.Split(string(data), "\n") {
		if len(p.errs) >= quickMaxErrors {
			break
		}
		p.line(i+1, strings.TrimSpace(line))
	}
	p.endSection()
	if !p.seenInterface {
		p.errs = append([]QuickError{{Kind: QuickNoServer}}, p.errs...)
	}
	return p.c, p.errs[:min(len(p.errs), quickMaxErrors)]
}

type quickParser struct {
	c             *QuickConfig
	errs          []QuickError
	seenInterface bool

	section   string // "", "interface", "peer" or "other"
	startLine int
	seen      map[string]bool // settings of the section that can be there once
	peer      QuickPeer
	found     quickName

	// comments since the last line that was something else, and whether
	// they directly follow a setting: they belong to its section when an
	// empty line comes after them, and else to what comes next.
	comments []string
	after    bool
}

func (p *quickParser) bad(line int, kind QuickErrorKind, what string) {
	p.errs = append(p.errs, QuickError{Line: line, Kind: kind, What: what})
}

// unknown reports a section or setting that is not known, by its name only
// when it looks like one: a line can also be a key without its setting, or
// the rest of one, which ends in "=" (value is what comes after the first).
func (p *quickParser) unknown(line int, kind QuickErrorKind, name, value string) {
	if !quickKnownRe.MatchString(name) || strings.Trim(value, "= ") == "" {
		kind, name = QuickLine, ""
	}
	p.bad(line, kind, name)
}

func (p *quickParser) line(n int, s string) {
	if len(s) > maxQuickLine {
		p.bad(n, QuickLine, "")
		return
	}
	if s == "" {
		if p.after {
			p.takeComments()
		}
		p.after = false
		return
	}
	if strings.HasPrefix(s, "#") {
		p.comments = append(p.comments, s)
		return
	}
	s, comment, _ := strings.Cut(s, "#")
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		above := p.comments
		p.comments = nil
		p.endSection()
		p.startLine, p.seen, p.after = n, map[string]bool{}, true
		switch strings.ToLower(s) {
		case "[interface]":
			if p.seenInterface {
				p.bad(n, QuickSection, "[Interface]")
			}
			p.section, p.seenInterface, p.c.Line = "interface", true, n
		case "[peer]":
			p.section, p.peer, p.found = "peer", QuickPeer{Line: n}, quickName{}
			// The one next to the section says most.
			slices.Reverse(above)
			for _, c := range above {
				p.found.add(c, quickAbove)
			}
			p.found.add(comment, quickTrailing)
		default:
			p.section = "other"
			p.unknown(n, QuickSection, s, s)
		}
		return
	}
	p.takeComments()
	p.after = true
	key, value, ok := strings.Cut(s, "=")
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)
	if !ok || key == "" || p.section == "" {
		p.bad(n, QuickLine, "")
		return
	}
	switch p.section {
	case "interface":
		p.interfaceSetting(n, key, value)
	case "peer":
		p.found.add(comment, quickTrailing)
		p.peerSetting(n, key, value)
	}
}

// takeComments gives the comments to the peer they are in.
func (p *quickParser) takeComments() {
	if p.section == "peer" {
		for _, c := range p.comments {
			p.found.add(c, quickInside)
		}
	}
	p.comments = nil
}

// once reports whether the setting is there for the first time.
func (p *quickParser) once(n int, key string) bool {
	k := strings.ToLower(key)
	if p.seen[k] {
		p.bad(n, QuickTwice, key)
		return false
	}
	p.seen[k] = true
	return true
}

func (p *quickParser) number(n int, key, value string, dst *int, most int) {
	v, err := strconv.Atoi(value)
	if err != nil || v < 0 || v > most {
		p.bad(n, QuickValue, key)
		return
	}
	*dst = v
}

func (p *quickParser) prefixes(n int, key, value string, dst *[]netip.Prefix) {
	for _, s := range strings.Split(value, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		a, err := ParsePrefix(s)
		if err != nil {
			p.bad(n, QuickValue, key)
			return
		}
		*dst = append(*dst, a)
	}
}

func (p *quickParser) interfaceSetting(n int, key, value string) {
	c := p.c
	awg := &c.Amnezia
	switch k := strings.ToLower(key); k {
	case "privatekey":
		if !p.once(n, "PrivateKey") {
			return
		}
		if !ValidKey(value) {
			p.bad(n, QuickValue, "PrivateKey")
			return
		}
		c.PrivateKey = value
	case "listenport":
		if p.once(n, "ListenPort") {
			p.number(n, "ListenPort", value, &c.ListenPort, 65535)
		}
	case "mtu":
		if p.once(n, "MTU") {
			p.number(n, "MTU", value, &c.MTU, 65535)
		}
	case "address":
		// wg-quick takes spaces between the addresses too.
		p.prefixes(n, "Address", strings.Join(strings.FieldsFunc(value, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }), ","), &c.Addresses)
	case "jc", "jmin", "jmax", "s1", "s2":
		dst := map[string]*int{"jc": &awg.Jc, "jmin": &awg.Jmin, "jmax": &awg.Jmax, "s1": &awg.S1, "s2": &awg.S2}[k]
		name := strings.ToUpper(key[:1]) + k[1:]
		if p.once(n, name) {
			p.number(n, name, value, dst, 1<<16)
		}
	case "h1", "h2", "h3", "h4":
		dst := map[string]*uint32{"h1": &awg.H1, "h2": &awg.H2, "h3": &awg.H3, "h4": &awg.H4}[k]
		if !p.once(n, strings.ToUpper(k)) {
			return
		}
		v, err := strconv.ParseUint(value, 10, 32)
		if err != nil { // a range, which only newer versions know
			c.Unsupported = append(c.Unsupported, strings.ToUpper(k))
			return
		}
		if v == uint64(k[1]-'0') {
			v = 0 // what plain WireGuard has: not changed
		}
		*dst = uint32(v)
	case "s3", "s4", "i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3", "itime":
		if value != "" && value != "0" {
			c.Unsupported = appendNew(c.Unsupported, key)
		}
	case "saveconfig":
		c.Saved = strings.EqualFold(value, "true")
	case "table":
		c.Ignored = appendNew(c.Ignored, key)
		if c.Table = cleanName(value, 32); slices.Contains([]string{"auto", "main", "254"}, strings.ToLower(value)) {
			c.Table = ""
		}
	case "dns", "fwmark", "preup", "postup", "predown", "postdown":
		c.Ignored = appendNew(c.Ignored, key)
	default:
		p.unknown(n, QuickSetting, key, value)
	}
}

func (p *quickParser) peerSetting(n int, key, value string) {
	switch strings.ToLower(key) {
	case "publickey":
		if !p.once(n, "PublicKey") {
			return
		}
		if !ValidKey(value) {
			p.bad(n, QuickValue, "PublicKey")
			return
		}
		p.peer.PublicKey = value
	case "presharedkey":
		if !p.once(n, "PresharedKey") {
			return
		}
		if !ValidKey(value) {
			p.bad(n, QuickValue, "PresharedKey")
			return
		}
		p.peer.PresharedKey = value
	case "allowedips":
		p.prefixes(n, "AllowedIPs", value, &p.peer.AllowedIPs)
	case "endpoint":
		p.peer.Endpoint = value != ""
	case "persistentkeepalive":
		if value != "0" && !strings.EqualFold(value, "off") {
			p.c.Ignored = appendNew(p.c.Ignored, "PersistentKeepalive")
		}
	case "advancedsecurity":
	default:
		p.unknown(n, QuickSetting, key, value)
	}
}

func (p *quickParser) endSection() {
	p.takeComments()
	switch p.section {
	case "interface":
		if !p.seen["privatekey"] {
			p.bad(p.startLine, QuickMissing, "PrivateKey")
		}
	case "peer":
		if !p.seen["publickey"] {
			p.bad(p.startLine, QuickMissing, "PublicKey")
		}
		p.peer.Name, p.peer.Email = p.found.name, p.found.email
		p.c.Peers = append(p.c.Peers, p.peer)
	}
	p.section = ""
}

func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// quickName is the name of a peer found in the comments around it. The one
// with the highest rank counts, and of those the first.
type quickName struct {
	name, email string
	rank        int
}

const (
	quickTrailing = 1 + iota // on the line of a setting
	quickInside
	quickAbove
	quickMarked  // "BEGIN_PEER alice", "Client: alice"
	quickSetName // "Name = alice"
)

var (
	quickKnownRe = regexp.MustCompile(`^\[?[A-Za-z][A-Za-z0-9_]{0,23}\]?$`)
	quickNameRe  = regexp.MustCompile(`(?i)^(?:friendly[_ ]?)?name\s*[:=]\s*(.+)$`)
	quickEmailRe = regexp.MustCompile(`(?i)^e-?mail\s*[:=]\s*(\S+)$`)
	quickMarkRe  = regexp.MustCompile(`(?i)^(?:(?:begin_peer|begin|client)\s*:?|(?:peer|user|device)\s*:)\s+(.+)$`)
	quickEndRe   = regexp.MustCompile(`(?i)^end(?:_peer)?(?:\s|$)`)
	quickOtherRe = regexp.MustCompile(`^[\pL][\pL\pN _-]{0,30}:(?:\s|$)`)
	quickIDRe    = regexp.MustCompile(`\s+\([0-9a-fA-F-]{8,36}\)$`)
)

// add looks for the peer's name in a comment. Known are the forms of the
// usual install scripts and web interfaces: "# Name = x", "# BEGIN_PEER x",
// "### begin x ###", "### Client x", "# Client: x (id)", and plain text.
func (q *quickName) add(comment string, rank int) {
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(comment), "#"))
	if s == "" {
		return
	}
	if m := quickEmailRe.FindStringSubmatch(s); m != nil {
		if q.email == "" && len(m[1]) <= 254 {
			q.email = m[1]
		}
		return
	}
	if m := quickNameRe.FindStringSubmatch(s); m != nil {
		s, rank = m[1], quickSetName
	} else if quickEndRe.MatchString(s) {
		return
	} else if m := quickMarkRe.FindStringSubmatch(s); m != nil {
		s, rank = quickIDRe.ReplaceAllString(m[1], ""), quickMarked
	} else if strings.ContainsAny(s, "=[]{}") || quickOtherRe.MatchString(s) {
		return // a setting that is turned off, or something else about the peer
	}
	if rank <= q.rank {
		return
	}
	if s = cleanName(s, 64); strings.IndexFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) < 0 {
		return // a line drawn with dashes
	}
	q.name, q.rank = s, rank
}

// cleanName returns s as one line of at most most characters.
func cleanName(s string, most int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > most {
		s = strings.TrimSpace(string(r[:most]))
	}
	return s
}
