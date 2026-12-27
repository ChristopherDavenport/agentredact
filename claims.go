package agentredact

import (
	"encoding/json"
	"maps"
	"slices"

	"github.com/ChristopherDavenport/agentsession"
)

// claimsIn returns what is to be written for each string of the entry e
// that names a session or an entry by a word that is no reference of the
// format, "" for a placeholder: RFC 0001 has the data of a custom entry, an
// outcome's details and a trigger's own members be text, so nothing else
// re-points what a record says of another session, and the native ID and
// the original entry's hash it names would stay, the one leading back to a
// harness's own logs and the other confirming a guess at what was redacted
// (What a kept hash reveals). They are:
//
//   - in data, an object holding a session beside an entry or a call, as
//     the origins of an a2a-mcp:reached record and an
//     agentmonitor:assessment do: the session is named by its redaction,
//     as every reference to a session is, and the entry as below;
//   - in data, and in a member of the entry the format does not define,
//     anywhere, the hash of an entry of this session, named by the entry
//     standing for it;
//   - the session a trigger names, as the message of another agent does.
//
// The entry of another session, and one left out, are a placeholder,
// "[REDACTED entry#<n>]": which entry stands for it in that session's
// redaction depends on what the store holds, and what is written never
// does.
//
// It is taken by whole strings of this entry alone, and not wherever text
// holds the name, since another party may have claimed it, and a session
// named "a" would else be replaced throughout.
func (r *redaction) claimsIn(e agentsession.Entry) (map[string]string, error) {
	var data json.RawMessage
	var trigger *agentsession.Trigger
	switch v := e.(type) {
	case *agentsession.CustomEntry:
		data = v.Data
	case *agentsession.OutcomeEntry:
		data = v.Details
	case *agentsession.ItemEntry:
		trigger = v.Source
	case *agentsession.QueuedEntry:
		trigger = v.Trigger
	case *agentsession.RunEntry:
		trigger = v.Trigger
	}
	out := map[string]string{}
	session := func(v any) {
		if id, _ := v.(string); id != "" {
			out[id], _ = r.session(id) // always mapped
		}
	}
	if trigger != nil && len(trigger.Unknown["session"]) > 0 {
		v, err := decodeTree(trigger.Unknown["session"])
		if err != nil {
			return nil, err
		}
		session(v)
	}
	own := func(s string) {
		if !agentsession.ValidHash(s) || r.placed[s] == nil {
			return
		}
		out[s] = ""
		if r.isKept(s) {
			out[s] = r.placed[s].last
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			own(x)
		case []any:
			for _, c := range x {
				walk(c)
			}
		case map[string]any:
			entry, named := x["entry"].(string)
			_, called := x["call"].(string)
			if named || called {
				session(x["session"])
			}
			if agentsession.ValidHash(entry) {
				out[entry] = ""
			}
			for _, k := range sortedMembers(x) {
				own(k)
				walk(x[k])
			}
		}
	}
	raws := []json.RawMessage{data}
	for _, k := range slices.Sorted(maps.Keys(e.Base().Unknown)) {
		raws = append(raws, e.Base().Unknown[k])
	}
	for _, raw := range raws {
		if len(raw) == 0 {
			continue
		}
		tree, err := decodeTree(raw)
		if err != nil {
			return nil, err
		}
		walk(tree)
	}
	return out, nil
}

// claimed replaces a string that is wholly one of the entry's claims
// ([redaction.claimsIn]).
func (r *redaction) claimed(s string, ph *Placeholders) string {
	switch to, ok := r.claims[s]; {
	case !ok:
		return s
	case to == "":
		return ph.For("entry", s)
	default:
		return to
	}
}
