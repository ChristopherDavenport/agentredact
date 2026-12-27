package agentredact

import (
	"bytes"
	"encoding/json"

	"github.com/ChristopherDavenport/agentsession"
)

// A writer's own records hold plain hashes of what the original held: of a
// request, a skill, a memory, a policy file. The format does not know them
// for hashes, no string redactor matches one, and anyone who guesses the
// content confirms the guess by it (RFC 0001, What a kept hash reveals),
// while in the redacted copy nothing is left that it could verify. So each
// one known is left out, in every profile. These tables are the list; a
// record that gains such a hash is added here.

// dataHashes are the members holding one, at any depth, in the data of the
// custom entries of a namespace.
var dataHashes = map[string][]string{
	// The view a judge was given, of the conversation it judged.
	"agentmonitor:assessment": {"view_hash"},
	// The transcript a failed fold was of, and the request it sent.
	"agentturn:compaction_failed": {"prefix_hash", "request_hash"},
	// The request a guard refused.
	"agentturn:model_blocked": {"request_hash"},
	// A memory's content, and a manifest of them.
	"agentmemory:render": {"hash", "base"},
	"agentmemory:write":  {"hash", "meta_hash", "prev", "replaced"},
	// A skill's instructions or file, and its frontmatter.
	"agentskill:read": {"sha256", "frontmatter_sha256"},
	// The file a rule came from.
	"agentpolicy:verdict": {"source_hash", "hash"},
	// What a server a grant is for is declared with: a command line, a URL.
	"dax": {"address_sha256", "url_sha256", "declaration_sha256"},
	// The files a run left. data is no hash but the patch itself in base64,
	// which no string redactor reads.
	"agenteval:snapshot": {"digest", "data"},
}

// memberHashes are the members holding one in a member of an entry, or of
// the header, that the format does not define; none names the member itself.
var memberHashes = map[string][]string{
	// A compaction's: the request of its summary, whose hash the format's
	// own member has recomputed.
	"fold":             {"request_hash"},
	"clinesdk:sidecar": {"source_prefix_hash"},
	// A run start's: the settings it began under.
	"config_base": nil,
	// The header's: where an executor was reached.
	"dax:executor": {"sha256"},
	"dax.executor": {"sha256"},
}

// leaveOutHashes removes from e, a rewritten copy, each member the tables
// name.
func leaveOutHashes(e agentsession.Entry) error {
	if c, ok := e.(*agentsession.CustomEntry); ok && len(c.Data) > 0 {
		if names := dataHashes[c.NS]; names != nil {
			var err error
			if c.Data, err = withoutMembers(c.Data, names); err != nil {
				return err
			}
		}
	}
	return leaveOutMemberHashes(e.Base().Unknown)
}

// leaveOutMemberHashes removes them from members the format does not
// define, an entry's or a header's.
func leaveOutMemberHashes(members map[string]json.RawMessage) error {
	for k, raw := range members {
		names, ok := memberHashes[k]
		if !ok {
			continue
		}
		if names == nil {
			delete(members, k)
			continue
		}
		out, err := withoutMembers(raw, names)
		if err != nil {
			return err
		}
		members[k] = out
	}
	return nil
}

// withoutMembers is raw with every string member of one of names, at any
// depth, removed: raw itself when there is none. A base is emptied and not
// removed: it is what tells the delta of a memory manifest from a whole one,
// which a reader would else take it for.
func withoutMembers(raw json.RawMessage, names []string) (json.RawMessage, error) {
	tree, err := decodeTree(raw)
	if err != nil {
		return nil, err
	}
	changed := false
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, c := range x {
				walk(c)
			}
		case map[string]any:
			for _, name := range names {
				if s, ok := x[name].(string); !ok || s == "" {
					continue
				}
				if changed = true; name == "base" {
					x[name] = ""
				} else {
					delete(x, name)
				}
			}
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(tree)
	if !changed {
		return raw, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(tree); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
