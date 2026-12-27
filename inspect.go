package agentredact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/openresponses"
)

// inspect checks the entry e, as the entry redactors left it, for what
// the redaction must report: inline media that is not an image, and an
// image data URL inside a longer string, are kept and reported; and,
// when the profile replaces no image (images false), every inline image
// kept whole. A sidecar reference is the blob step's to report, by the
// blob's bytes ([redaction.sidecars]). pos is its position in the
// original.
//
// A string or a member name holding a spelling of a value ids holds is
// reported as an identity value, by its pointer, never the value.
func inspect(e agentsession.Entry, pos int, findings *[]Finding, images bool, ids *identities) error {
	data, err := agentsession.MarshalEntry(e)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return err
	}
	report := func(kind FindingKind, at, message string) {
		*findings = append(*findings, Finding{Kind: kind, Position: pos, At: at, Redactor: "redact", Message: message})
	}
	var walk func(v any, at, member string) error
	walk = func(v any, at, member string) error {
		switch x := v.(type) {
		case string:
			if dataPlaceholder.MatchString(x) {
				report(FindingEncodedData, at, "data encoded as something other than text removed whole: no redactor could read it")
			}
			if ids.found(x) {
				report(FindingIdentity, at, "a value an identity member of the original names, in one of its spellings")
			}
			if !images && isImageDataURL(x) {
				report(FindingImage, at, "an image kept: the profile replaces no image, and no string redactor reads the text in its pixels")
			}
			switch {
			case isBase64DataURL(x) && !isImageDataURL(x):
				report(FindingInlineMedia, at, "inline media that is not an image kept as it is: no redactor replaces it, and text in it is not found")
			case !isImageDataURL(x):
				for range strings.Count(strings.ToLower(x), "data:image/") {
					report(FindingEmbeddedImage, at, "an image data URL inside a longer string kept as it is: Images replaces whole-string data URLs only")
				}
			}
		case []any:
			for i, el := range x {
				if err := walk(el, fmt.Sprintf("%s/%d", at, i), ""); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, k := range sortedMembers(x) {
				if ids.found(k) {
					report(FindingIdentity, at, "a member name holding a value an identity member of the original names")
				}
				if err := walk(x[k], at+"/"+pointerToken(k), k); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(tree, "", "")
}

// memberNames reports each name the format keeps as written that f would
// change: of a member of e the format does not define; at any depth, of what
// the payload profile defines, an item, a tool with the properties its
// parameters describe, a text format; and who made a presentation. The
// Rewriter leaves them, so a matched name would be written as the original
// had it. The finding names neither the member nor the match, and there is
// one for each place.
func memberNames(e agentsession.Entry, pos int, f func(string) string) ([]Finding, error) {
	var out []Finding
	var changed func(v any) bool
	changed = func(v any) bool {
		switch x := v.(type) {
		case []any:
			return slices.ContainsFunc(x, changed)
		case map[string]any:
			for k, c := range x {
				if f(k) != k || changed(c) {
					return true
				}
			}
		}
		return false
	}
	check := func(at string, hit bool) {
		if hit {
			out = append(out, Finding{Kind: FindingMemberName, Position: pos, At: at, Redactor: "redact",
				Message: "a name holds what the string redactors replace, and the format keeps it as written"})
		}
	}
	check("", slices.ContainsFunc(slices.Collect(maps.Keys(e.Base().Unknown)), func(k string) bool { return f(k) != k }))
	if p, ok := e.(*agentsession.PresentationEntry); ok {
		check("/by", f(p.By) != p.By)
	}
	for _, h := range payloadIn(e) {
		data, err := json.Marshal(h.value)
		if err != nil {
			return nil, err
		}
		tree, err := decodeTree(data)
		if err != nil {
			return nil, err
		}
		check(h.at, changed(tree))
	}
	return out, nil
}

// payload is a value of the payload profile an entry holds, and its pointer.
type payload struct {
	at    string
	value any
}

// payloadIn returns every item, tool and text format e holds.
func payloadIn(e agentsession.Entry) []payload {
	var out []payload
	settings := func(at, tools string, s agentsession.Settings) {
		for i, t := range s.Tools {
			out = append(out, payload{at + tools + "/" + strconv.Itoa(i), t})
		}
		out = append(out, payload{at + "/text", s.Text})
	}
	items := func(at string, items openresponses.Items) {
		for i, it := range items {
			out = append(out, payload{at + "/" + strconv.Itoa(i), it})
		}
	}
	switch v := e.(type) {
	case *agentsession.ItemEntry:
		out = append(out, payload{"/item", v.Item})
	case *agentsession.QueuedEntry:
		out = append(out, payload{"/item", v.Item})
	case *agentsession.ResultEntry:
		out = append(out, payload{"/item", v.Item})
	case *agentsession.PresentationEntry:
		items("/items", v.Items)
	case *agentsession.BranchSummaryEntry:
		out = append(out, payload{"/summary", v.Summary})
	case *agentsession.ConfigEntry:
		s := agentsession.Settings{Tools: v.ToolsAdded}
		if v.Text != nil {
			s.Text = *v.Text
		}
		settings("", "/tools_added", s)
	case *agentsession.CompactionEntry:
		out = append(out, payload{"/summary", v.Summary})
		items("/pinned", v.Pinned)
		settings("/config", "/tools", v.Config)
		if v.Request != nil {
			items("/request/items", v.Request.Items)
			settings("/request/config", "/tools", v.Request.Config)
		}
	}
	return out
}
