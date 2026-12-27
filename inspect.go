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

// memberNames reports each name the format keeps as written that f
// would change: of a member of e the format does not define, and of any
// member, at any depth, of an item e holds, whose names are the payload
// profile's. The Rewriter leaves both, so a matched name would be written
// as the original had it, in the data of an event a harness puts in a
// conversation too; the finding names neither the member nor the match, and
// there is one for each item.
func memberNames(e agentsession.Entry, pos int, f func(string) string) ([]Finding, error) {
	var out []Finding
	report := func(at string) {
		out = append(out, Finding{Kind: FindingMemberName, Position: pos, At: at, Redactor: "redact",
			Message: "a member's name holds what the string redactors replace, and the format keeps it as written"})
	}
	for _, k := range slices.Sorted(maps.Keys(e.Base().Unknown)) {
		if f(k) != k {
			report("")
			break
		}
	}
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
	for _, it := range itemsIn(e) {
		data, err := json.Marshal(it.item)
		if err != nil {
			return nil, err
		}
		tree, err := decodeTree(data)
		if err != nil {
			return nil, err
		}
		if changed(tree) {
			report(it.at)
		}
	}
	return out, nil
}

// heldItem is an item an entry holds, and its pointer in it.
type heldItem struct {
	at   string
	item openresponses.Item
}

// itemsIn returns every item e holds in a member the format gives an item.
func itemsIn(e agentsession.Entry) []heldItem {
	list := func(at string, items openresponses.Items) []heldItem {
		out := make([]heldItem, len(items))
		for i, it := range items {
			out[i] = heldItem{at + "/" + strconv.Itoa(i), it}
		}
		return out
	}
	switch v := e.(type) {
	case *agentsession.ItemEntry:
		return []heldItem{{"/item", v.Item}}
	case *agentsession.QueuedEntry:
		return []heldItem{{"/item", v.Item}}
	case *agentsession.ResultEntry:
		return []heldItem{{"/item", v.Item}}
	case *agentsession.BranchSummaryEntry:
		return []heldItem{{"/summary", v.Summary}}
	case *agentsession.CompactionEntry:
		out := append([]heldItem{{"/summary", v.Summary}}, list("/pinned", v.Pinned)...)
		if v.Request != nil {
			out = append(out, list("/request/items", v.Request.Items)...)
		}
		return out
	case *agentsession.PresentationEntry:
		return list("/items", v.Items)
	}
	return nil
}
