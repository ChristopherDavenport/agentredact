package agentredact

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// base64Shape matches a string that may be base64, in either alphabet.
var base64Shape = regexp.MustCompile(`^(?:[A-Za-z0-9+/]+|[A-Za-z0-9_-]+)={0,2}$`)

// armour matches a line that opens or closes an armoured block.
var armour = regexp.MustCompile(`(?m)^[ \t]*-----.*$`)

// hexAlone matches hex in any case.
var hexAlone = regexp.MustCompile(`^[0-9A-Fa-f]+$`)

// opaqueData is the length from which a string that decodes to no text is
// replaced: a shorter one is most often a name that is base64 by accident.
const opaqueData = 64

// decoded returns s with what it holds in base64 redacted, whether that
// changed it, and whether it held text that was read: base64 of either
// alphabet, padded or not, after a head ending in ";base64,", in one piece or
// broken by whitespace into pieces of 20 characters or longer, the lines of an
// armoured block aside. Text, UTF-8 with no NUL, is given to the string
// redactors, or, where it is itself such a string, up to depth levels in all,
// decoded in turn; and what they change is encoded again in one piece. What
// decodes to no text, compressed, in another encoding or binary, cannot be
// read, and from [opaqueData] characters on is "[REDACTED data#<n>]" whole,
// but for hex and for what lacks an upper case letter, a lower case one or a
// digit, which is a path or a name. An image is left to [Images], which
// replaces it, and to the finding that says it was kept.
//
// Each level decodes the string once, and the string redactors read the
// innermost text and not the long encodings of it, so the work is linear in
// the string's length.
func (r *redaction) decoded(s string, depth int) (_ string, changed, read bool) {
	head, body := "", s
	if i := strings.Index(s, ";base64,"); i >= 0 {
		head, body = s[:i+len(";base64,")], s[i+len(";base64,"):]
	}
	pieces := strings.Fields(armour.ReplaceAllString(body, ""))
	for i, p := range pieces {
		if len(p) < 20 && i < len(pieces)-1 {
			return s, false, false // the whitespace of a sentence
		}
	}
	packed := strings.Join(pieces, "")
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
	case !isText(raw):
		if len(packed) < opaqueData || hexAlone.MatchString(packed) || !strings.ContainsAny(packed, "0123456789") ||
			strings.ToLower(packed) == packed || strings.ToUpper(packed) == packed {
			return s, false, false
		}
		return r.ph.For("data", s), true, false
	}
	r.hashesIn(string(raw))
	now, changed, read := r.decoded(string(raw), depth-1)
	if !changed && (!read || len(raw) < opaqueData) {
		now = r.f(string(raw))
	}
	if now == string(raw) {
		return s, false, true
	}
	return head + enc.EncodeToString([]byte(now)), true, true
}
