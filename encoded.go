package agentredact

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// base64Shape matches a string that may be base64, in either alphabet.
var base64Shape = regexp.MustCompile(`^(?:[A-Za-z0-9+/]+|[A-Za-z0-9_-]+)={0,2}$`)

// opaqueData is the length from which a string that decodes to no text is
// replaced: a shorter one is most often a name that is base64 by accident.
const opaqueData = 64

// decoded returns s with what it holds in base64 redacted, whether that
// changed it, and whether it held text that was read: base64 of either
// alphabet, padded or not, wrapped in lines of one length, after a head
// ending in ";base64,". Text, UTF-8 with no NUL, is given to the string
// redactors, or, where it is itself such a string, up to depth levels in all,
// decoded in turn; and it is encoded again the way it came. What decodes to
// no text, compressed, in another encoding or binary, cannot be read, and
// from [opaqueData] characters on is "[REDACTED data#<n>]" whole. An image is
// left to [Images], which replaces it, and to the finding that says it was
// kept.
//
// Each level decodes the string once, and the string redactors read the
// innermost text and not the long encodings of it, so the work is linear in
// the string's length.
func (r *redaction) decoded(s string, depth int) (out string, changed, read bool) {
	head, body := "", s
	if i := strings.Index(s, ";base64,"); i >= 0 {
		head, body = s[:i+len(";base64,")], s[i+len(";base64,"):]
	}
	// The whitespace of lines of one length is wrapping; that of a sentence
	// is not.
	lines := strings.Fields(body)
	for i, l := range lines {
		if i > 0 && (len(lines[0]) < 16 || len(l) > len(lines[0]) || len(l) < len(lines[0]) && i < len(lines)-1) {
			return s, false, false
		}
	}
	packed := strings.Join(lines, "")
	if depth == 0 || isImageDataURL(s) || !base64Shape.MatchString(packed) {
		return s, false, false
	}
	enc := base64.StdEncoding
	if strings.ContainsAny(packed, "-_") {
		enc = base64.URLEncoding
	}
	if len(packed)%4 != 0 {
		enc = enc.WithPadding(base64.NoPadding)
	}
	raw, err := enc.DecodeString(packed)
	switch {
	case err != nil:
		return s, false, false
	case !isText(raw) && len(packed) >= opaqueData:
		return r.ph.For("data", s), true, false
	case !isText(raw):
		return s, false, false
	}
	now, changed, read := r.decoded(string(raw), depth-1)
	if !changed && (!read || len(raw) < opaqueData) {
		now = r.f(string(raw))
	}
	if now == string(raw) {
		return s, false, true
	}
	out = enc.EncodeToString([]byte(now))
	width := len(lines[0])
	from, to := strings.Index(body, lines[0]), strings.LastIndex(body, lines[len(lines)-1])
	var b strings.Builder
	b.WriteString(head + body[:from])
	if len(lines) > 1 {
		gap := body[from+width : strings.Index(body[from+width:], lines[1])+from+width]
		for ; len(out) > width; out = out[width:] {
			b.WriteString(out[:width] + gap)
		}
	}
	b.WriteString(out + body[to+len(lines[len(lines)-1]):])
	return b.String(), true, true
}
