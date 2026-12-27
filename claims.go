package agentredact

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/ChristopherDavenport/agentsession"
)

// A record says of a session and an entry more than the format's references
// do, in words of its writer that the format calls text: the origins an agent
// claimed for its words, a judge's account of what it judged, the caller a
// trigger names, an event's data. As written, they keep a native session ID,
// which leads back to a harness's own logs, and the original's hashes, which
// confirm a guess at what was redacted (RFC 0001, What a kept hash reveals).
// So, in every profile and by whole strings:
//
//   - the hash of an entry of this session, wherever text holds it, is that
//     of the entry standing for it;
//   - the session beside an entry or a call in any object, and the one a
//     trigger names, are named by their redaction, as every reference is;
//   - the hash of an entry left out, of another session's beside its session,
//     and in data the format does not define any hash that is not an entry's
//     of this session, whoever wrote it, are "[REDACTED hash#<n>]". A digest in
//     an item can be content, and is kept;
//   - text that data the format does not define holds in base64, as a patch,
//     goes through the string redactors decoded.
//
// A session is taken for the one entry that names it, since another party may
// have claimed it, and one named "a" would else be replaced throughout.

// hashShape matches a hash as this format's writers write one.
var hashShape = regexp.MustCompile(`^(?:sha256:)?[0-9a-f]{64}$`)

// claimed is the [StringRedactor] of the strings above.
func (r *redaction) claimed(s string, ph *Placeholders) string {
	to, claim := r.claims[s]
	bare := strings.TrimPrefix(s, "sha256:")
	if hashShape.MatchString(s) {
		if pl := r.placed["sha256:"+bare]; pl != nil && pl.fate == kept {
			return strings.TrimSuffix(s, bare) + strings.TrimPrefix(pl.last, "sha256:")
		} else if pl != nil {
			to, claim = "", true
		}
	}
	switch {
	case !claim:
		return s
	case to == "":
		return ph.For("hash", bare)
	}
	return to
}

// claimEntry collects in r.claims what the entry e claims, for the rewrite of
// its strings.
func (r *redaction) claimEntry(e agentsession.Entry) error {
	raw, err := agentsession.MarshalEntry(e)
	if err != nil {
		return err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return err
	}
	return r.claim(members, func(k string) bool {
		switch e.(type) {
		case *agentsession.UnknownEntry:
			return !envelopeMember[k]
		case *agentsession.CustomEntry:
			return k == "data" || e.Base().Unknown[k] != nil
		case *agentsession.OutcomeEntry:
			return k == "details" || e.Base().Unknown[k] != nil
		}
		return e.Base().Unknown[k] != nil
	})
}

// claim collects what members claim; data says which the format does not
// define.
func (r *redaction) claim(members map[string]json.RawMessage, data func(member string) bool) error {
	r.claims = map[string]string{}
	session := func(v any) {
		if id, _ := v.(string); id != "" {
			r.claims[id], _ = r.session(id) // always mapped
		}
	}
	var walk func(v any, data bool)
	walk = func(v any, data bool) {
		switch x := v.(type) {
		case string:
			if !data {
				return
			}
			if hashShape.MatchString(x) {
				r.claims[x] = ""
			} else if text, err := base64.StdEncoding.DecodeString(x); err == nil && len(text) >= 24 && isText(text) {
				if now := r.f(string(text)); now != string(text) {
					r.claims[x] = base64.StdEncoding.EncodeToString([]byte(now))
				}
			}
		case []any:
			for _, c := range x {
				walk(c, data)
			}
		case map[string]any:
			entry, named := x["entry"].(string)
			if _, called := x["call"].(string); named || called {
				session(x["session"])
				if hashShape.MatchString(entry) {
					r.claims[entry] = ""
				}
			}
			for _, k := range sortedMembers(x) {
				walk(k, data)
				walk(x[k], data)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(members)) {
		v, err := decodeTree(members[k])
		if err != nil {
			return err
		}
		if t, ok := v.(map[string]any); ok && (k == "source" || k == "trigger") {
			session(t["session"])
		}
		walk(v, data(k))
	}
	return nil
}

// calleeLeft removes from t, the rewritten copy of was, the trigger of the
// original's entry e, the callee it names by url and task when the link to it
// was left out.
func (r *redaction) calleeLeft(e agentsession.Entry, was, t *agentsession.Trigger) {
	var of struct{ URL, Task string }
	if !r.leftOut || was == nil || t == nil || json.Unmarshal(was.Unknown["callee"], &of) != nil {
		return
	}
	for _, p := range r.original.Path(e.Base().ID) {
		if l, ok := p.(*agentsession.LinkEntry); ok && !r.isKept(l.ID) && l.URL == of.URL && l.Task == of.Task {
			delete(t.Unknown, "callee")
		}
	}
}

// triggerOf is the trigger e carries, or nil.
func triggerOf(e agentsession.Entry) *agentsession.Trigger {
	switch v := e.(type) {
	case *agentsession.ItemEntry:
		return v.Source
	case *agentsession.QueuedEntry:
		return v.Trigger
	case *agentsession.RunEntry:
		return v.Trigger
	}
	return nil
}
