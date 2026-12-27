package agentredact

import (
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
// So, in every profile:
//
//   - the hash of an entry, wherever it stands in any string, is that of the
//     entry standing for it: see entryHash;
//   - the session beside an entry or a call in any object, and the one a
//     trigger names, are named by their redaction, as every reference is;
//   - the hash of an entry left out, of another session's beside its session,
//     and any that is a whole string of data the format does not define,
//     whoever wrote it, are "[REDACTED hash#<n>]". Another in an item, or
//     inside a longer text, can be content, and is kept; in a session that is
//     about one the redaction was not given it is reported, as it may be of
//     an entry there ([FindingForeignHash]);
//   - what data the format does not define holds encoded is redacted decoded:
//     see decoded.
//
// A session is taken for the one entry that names it, since another party may
// have claimed it, and one named "a" would else be replaced throughout.

// hashShape matches a hash as this format's writers write one, and hexRun
// where one may stand in a text.
var (
	hashShape = regexp.MustCompile(`^(?:sha256:)?[0-9a-f]{64}$`)
	hexRun    = regexp.MustCompile(`[0-9a-f]{64,}`)
	// dataPlaceholder is what decoded writes for what it cannot read.
	dataPlaceholder = regexp.MustCompile(`^\[REDACTED data#[0-9]+\]$`)
)

// claimed is the [StringRedactor] of the hashes above.
func (r *redaction) claimed(s string, ph *Placeholders) string {
	var b strings.Builder
	last := 0
	for _, m := range hexRun.FindAllStringIndex(s, -1) {
		from, to := m[0], m[1]
		if to-from != 64 || to < len(s) && isAlnum(s[to]) || from > 0 && isAlnum(s[from-1]) && !escapeBefore(s, from) {
			continue // part of something longer
		}
		bare := s[from:to]
		now, known := r.entryHash(bare)
		if !known {
			r.unknown[bare] = true
			continue
		}
		if now == "" {
			now = ph.For("hash", bare)
			if strings.HasSuffix(s[last:from], "sha256:") {
				from -= len("sha256:")
			}
		}
		b.WriteString(s[last:from])
		b.WriteString(now)
		last = to
	}
	return b.String() + s[last:]
}

// entryHash returns the hash to write for one, bare of its sha256: prefix,
// "" for a placeholder, and whether anything is known of it. An entry of this
// session is named by the one standing for it, and so is one of the session
// its header names as its parent, a judge's of what it judged, when that was
// redacted before it: which it is for a session no call of the parent
// started, since a parent's entries hash over the work of one it did. An
// entry of any other session is a placeholder: which entry stands for it is
// not known in every pass, and what is written never depends on the pass.
func (r *redaction) entryHash(bare string) (string, bool) {
	id := "sha256:" + bare
	if pl := r.placed[id]; pl != nil {
		if pl.fate != kept {
			return "", true
		}
		return strings.TrimPrefix(pl.last, "sha256:"), true
	}
	if h := r.original.Header(); h.SpawnedBy == "" && (r.quotes == nil || r.quotes(r.origID)) {
		if to, held := r.along.Entries[h.ParentSession][id]; held {
			return strings.TrimPrefix(to, "sha256:"), true
		}
	}
	return "", r.hashes[bare] || r.known != nil && r.known(bare)
}

// aboutAnother reports whether the session is about one the redaction was not
// given: its header's parent, or one a record of it claims.
func (r *redaction) aboutAnother() bool {
	r.about[r.original.Header().ParentSession] = true
	for id := range r.about {
		if id == "" || id == r.origID || r.alongside(id) || r.fork && id == r.original.Header().ParentSession || r.given != nil && r.given(id) {
			continue
		}
		return true
	}
	return false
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
	r.claims, r.hashes = map[string]string{}, map[string]bool{}
	session := func(v any) {
		if id, _ := v.(string); id != "" {
			r.claims[id], _ = r.session(id) // always mapped
			r.about[id] = true
		}
	}
	hash := func(s string) bool {
		if !hashShape.MatchString(s) {
			return false
		}
		r.hashes[strings.TrimPrefix(s, "sha256:")] = true
		return true
	}
	var walk func(v any, data bool)
	walk = func(v any, data bool) {
		switch x := v.(type) {
		case string:
			if _, claim := r.claims[x]; !data || claim || hash(x) || len(r.p.Strings)+len(r.p.Identity) == 0 {
				return
			}
			if now, changed, _ := r.decoded(x, 3); changed {
				r.claims[x] = now
			}
		case []any:
			for _, c := range x {
				walk(c, data)
			}
		case map[string]any:
			entry, named := x["entry"].(string)
			if _, called := x["call"].(string); named || called {
				session(x["session"])
				hash(entry)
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
