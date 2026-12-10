package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ChristopherDavenport/agentredact"
	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/agentsession/atif"
	"github.com/ChristopherDavenport/agentsession/export"
)

// Manifest lists the redacted sessions a publication holds, as RFC 0002
// names them (Redacted sessions): each by its own ID and the hash of its
// head, never by an original's ID or entry hash, the mapping to
// originals staying with the holder of the key. It is deliberately
// minimal: the shape of a shared manifest object is agentsession#70's to
// define, and this one carries no more than that rule and what a
// dataset card needs (the profile, the judges and the replacement
// counts, which hold no value).
type Manifest struct {
	// Format names this shape: "agentredact/manifest@1".
	Format  string          `json:"format"`
	Profile string          `json:"profile"`
	Judges  []string        `json:"judges,omitempty"`
	Entries []ManifestEntry `json:"sessions"`
}

// ManifestEntry is one published session.
type ManifestEntry struct {
	// Session is the redacted session's own ID, and Head the hash of its
	// head entry, as published.
	Session string `json:"session"`
	Head    string `json:"head"`
	// Counts are the store pass's replacement counts by kind.
	Counts map[string]int `json:"counts,omitempty"`
}

// ManifestFormat is the format a Manifest names.
const ManifestFormat = "agentredact/manifest@1"

// NewManifest is the manifest of what res published under opts, with
// the counts the report holds for each session.
func NewManifest(res *Result, opts Options) Manifest {
	m := Manifest{Format: ManifestFormat, Profile: opts.Profile, Judges: slices.Clone(opts.Judges)}
	if !opts.Unjudged && len(m.Judges) == 0 {
		m.Judges = slices.Clone(DefaultJudges)
	}
	counts := map[string]map[string]int{}
	if opts.Report != nil {
		for _, r := range opts.Report.Sessions {
			counts[r.Redaction] = r.Counts
		}
	}
	for _, p := range res.Published {
		m.Entries = append(m.Entries, ManifestEntry{Session: p.Session, Head: p.Head, Counts: counts[p.Session]})
	}
	slices.SortFunc(m.Entries, func(a, b ManifestEntry) int { return strings.Compare(a.Session, b.Session) })
	return m
}

var (
	uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hashShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ErrManifest is returned for a manifest that does not keep the naming
// rule.
var ErrManifest = errors.New("publish: manifest")

// Check holds m to the naming rule against the store st it describes:
// each session is a redacted session st holds, named by its derived ID
// ([agentsession.VerifiesAsRedacted]) and its current head; so no entry
// can name an original, whose header would not verify as redacted.
func (m Manifest) Check(ctx context.Context, st agentsession.Store) error {
	if m.Format != ManifestFormat {
		return fmt.Errorf("%w: format %q", ErrManifest, m.Format)
	}
	for _, e := range m.Entries {
		if !uuidShape.MatchString(e.Session) || !hashShape.MatchString(e.Head) {
			return fmt.Errorf("%w: a session is not named by a redacted ID and a head hash", ErrManifest)
		}
		s, err := read(ctx, st, e.Session)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrManifest, e.Session, err)
		}
		if !agentsession.VerifiesAsRedacted(s.Header()) {
			return fmt.Errorf("%w: %s is not a redacted session", ErrManifest, e.Session)
		}
		if s.Leaf() != e.Head {
			return fmt.Errorf("%w: %s's head is not the one listed", ErrManifest, e.Session)
		}
	}
	return nil
}

// ExportDataset writes the sessions m lists into dir as a dataset a
// host such as Hugging Face renders, read from the private store from
// after each passes what [Publish] holds it to under opts: the report
// holding it publishable in the state it is in now, which must be the
// head m lists, no native entry, no blob it references that the report
// does not let it carry ([agentredact.SessionReport.CarriesBlob]), and
// a verdict of every judge covering that exact state (the scan by
// default). A hash the session's text held was replaced by the
// redaction and is never followed. A session with a base is exported
// only with the session it was forked from, which m must list. A
// session that fails any is an error, and nothing is exported.
//
// For each session it writes <id>/atif.json, its main trajectory's ATIF
// document with no passthrough (export.NoPassthrough), written by
// export.WriteDocument, and the media its parts show as files beside it,
// never as base64 in it, at <id>/images/<sha256>.<ext> (<id>/audio/ for
// audio), the path the part names: a sidecar session's blobs the review
// let through (made or redacted blobs, and an original only where its
// finding was accepted), read from from, and an inline session's base64
// data URLs. With no passthrough the document holds no raw items, so no
// sidecar reference and no sidecar/ directory. Then <id>/trace.jsonl,
// the same path in the shape of Hugging Face's Session Trace Simple
// Format (a "session" line naming the harness and the ID, then a
// "message" line per step and per tool result: role, content,
// reasoningContent, toolCalls, toolCallId, model, timestamp), each
// sub-agent's in <id>/subagents/<n>.jsonl; then manifest.json and a
// README.md card saying what the data is and how it was cleaned. rules,
// the profile's string redactors ([agentredact.Profile.StringFunc]),
// are applied to every string of each document again
// (export.RewriteStrings), as a last pass, joined by [agentredact.Chain]
// whatever rules is, so a base64 data URL's payload is kept as it is and
// its media type and parameters, and a data URL that is not base64, are
// redacted like any other text.
//
// dir must not exist. The dataset is written to a directory beside it
// and renamed to dir once whole, so an export that fails part way, such
// as one from a store that is no [agentsession.BlobReader] of a session
// with media, or one whose blob cannot be read, leaves nothing. Nothing
// is uploaded: that is the user's step.
func ExportDataset(ctx context.Context, from agentsession.Store, m Manifest, dir string, opts Options, rules agentredact.StringRedactor) error {
	if rules == nil {
		return errors.New("publish: the profile's string rules are needed as the export's last pass")
	}
	if m.Profile != opts.Profile {
		return fmt.Errorf("%w: of profile %q, not %q", ErrManifest, m.Profile, opts.Profile)
	}
	g, err := newGate(opts)
	if err != nil {
		return err
	}
	if err := m.Check(ctx, from); err != nil {
		return err
	}
	sessions := map[string]*agentsession.Session{}
	for _, e := range m.Entries {
		red, _, reason, err := g.check(ctx, from, e.Session)
		if err != nil {
			return err
		}
		if red == nil {
			return fmt.Errorf("publish: %s may not leave: %s", e.Session, reason)
		}
		sessions[e.Session] = red
	}
	// A session with a base is exported with the session it was forked
	// from, whose entries its trajectory opens with, as Publish holds
	// it: the manifest lists that session, which the loop above held to
	// the same checks.
	for _, e := range m.Entries {
		if h := sessions[e.Session].Header(); h.Base != "" && sessions[h.ParentSession] == nil {
			return fmt.Errorf("publish: %s may not leave: %s", e.Session, afterOrigin(h.ParentSession))
		}
	}
	var blobs export.Blobs
	if br, ok := from.(agentsession.BlobReader); ok {
		blobs = export.StoreBlobs(ctx, br)
	}
	// The dataset is written to a directory beside dir and renamed to it
	// once whole, so a session that fails part way (a blob the store
	// cannot read, a document that does not validate) leaves nothing.
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("publish: the dataset directory: %s: %w", dir, fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("publish: the dataset directory: %w", err)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), "."+filepath.Base(dir)+".partial-")
	if err != nil {
		return fmt.Errorf("publish: the dataset directory: %w", err)
	}
	err = writeDataset(tmp, m, sessions, blobs, rules)
	if err == nil {
		err = os.Chmod(tmp, 0o755)
	}
	if err == nil {
		err = os.Rename(tmp, dir)
	}
	if err != nil {
		return errors.Join(err, os.RemoveAll(tmp))
	}
	return nil
}

// writeDataset writes the dataset of [ExportDataset] into dir, which
// exists and is empty.
func writeDataset(dir string, m Manifest, sessions map[string]*agentsession.Session, blobs export.Blobs, rules agentredact.StringRedactor) error {
	// The last pass is a Chain, whatever rules is, so a base64 data
	// URL's payload never goes through it: its media type and
	// parameters do, and so does a data URL that is not base64.
	backstop := func(s string) string { return agentredact.Chain(rules)(s, nil) }
	for _, e := range m.Entries {
		s := sessions[e.Session]
		var doc *atif.Trajectory
		for tr, err := range export.Trajectories(s) {
			if err != nil {
				return fmt.Errorf("publish: %s: %w", e.Session, err)
			}
			if !tr.Main {
				continue
			}
			if doc, err = export.ToATIF(tr, export.Options{Redactors: []export.Redactor{export.NoPassthrough()}, Blobs: blobs}); err != nil {
				return fmt.Errorf("publish: %s: %w", e.Session, err)
			}
		}
		if doc == nil {
			continue
		}
		if err := export.RewriteStrings(doc, backstop); err != nil {
			return fmt.Errorf("publish: %s: %w", e.Session, err)
		}
		sdir := filepath.Join(dir, e.Session)
		if err := os.Mkdir(sdir, 0o755); err != nil {
			return err
		}
		if err := export.WriteDocument(filepath.Join(sdir, "atif.json"), doc, export.WithBlobs(blobs)); err != nil {
			return fmt.Errorf("publish: %s: %w", e.Session, err)
		}
		if err := writeTrace(filepath.Join(sdir, "trace.jsonl"), doc); err != nil {
			return err
		}
		for i, sub := range doc.SubagentTrajectories {
			if i == 0 {
				if err := os.Mkdir(filepath.Join(sdir, "subagents"), 0o755); err != nil {
					return err
				}
			}
			if err := writeTrace(filepath.Join(sdir, "subagents", fmt.Sprintf("%d.jsonl", i+1)), sub); err != nil {
				return err
			}
		}
	}
	if err := writeJSON(filepath.Join(dir, "manifest.json"), m); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "README.md"), []byte(card(m)), 0o644)
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// traceLine is one line of a Session Trace Simple Format file.
type traceLine struct {
	Type             string      `json:"type"`
	ID               string      `json:"id,omitempty"`
	Harness          string      `json:"harness,omitempty"`
	Role             string      `json:"role,omitempty"`
	Content          string      `json:"content,omitempty"`
	ReasoningContent string      `json:"reasoningContent,omitempty"`
	ToolCalls        []traceCall `json:"toolCalls,omitempty"`
	ToolCallID       string      `json:"toolCallId,omitempty"`
	Model            string      `json:"model,omitempty"`
	Timestamp        string      `json:"timestamp,omitempty"`
}

type traceCall struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// writeTrace writes doc as a Session Trace Simple Format file.
func writeTrace(path string, doc *atif.Trajectory) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	werr := enc.Encode(traceLine{Type: "session", ID: doc.SessionID, Harness: doc.Agent.Name})
	for _, st := range doc.Steps {
		if werr != nil {
			break
		}
		role := map[string]string{"user": "user", "agent": "assistant", "system": "system"}[st.Source]
		if role == "" {
			role = st.Source
		}
		l := traceLine{Type: "message", Role: role, Content: st.Message.String(), ReasoningContent: st.ReasoningContent, Model: st.ModelName, Timestamp: st.Timestamp}
		for _, c := range st.ToolCalls {
			l.ToolCalls = append(l.ToolCalls, traceCall{ID: c.ToolCallID, Name: c.FunctionName, Arguments: c.Arguments})
		}
		werr = enc.Encode(l)
		if st.Observation != nil {
			for _, r := range st.Observation.Results {
				if werr = enc.Encode(traceLine{Type: "message", Role: "tool", ToolCallID: r.SourceCallID, Content: r.Content.String(), Timestamp: st.Timestamp}); werr != nil {
					break
				}
			}
		}
	}
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("publish: writing %s: %w", filepath.Base(path), err)
	}
	return nil
}

// card is the dataset card: what the data is and how it was cleaned,
// from the manifest alone, so it names nothing the manifest does not.
func card(m Manifest) string {
	totals := map[string]int{}
	for _, e := range m.Entries {
		for k, n := range e.Counts {
			totals[k] += n
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Redacted agent sessions\n\n%d sessions, redacted by agentredact under the profile `%s`", len(m.Entries), m.Profile)
	if len(m.Judges) > 0 {
		fmt.Fprintf(&b, " and cleared by: %s", strings.Join(m.Judges, ", "))
	}
	b.WriteString(".\n\nEach session's directory holds its ATIF document (`atif.json`), the images and audio its parts show as files beside it (`images/`, `audio/`), and the same path in the Session Trace Simple Format (`trace.jsonl`). `manifest.json` names each session by its redacted ID and head hash.\n\n")
	if len(totals) > 0 {
		b.WriteString("Replacements made, by kind:\n\n")
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range totals {
				if !yield(k) {
					return
				}
			}
		}) {
			fmt.Fprintf(&b, "- %s: %d\n", k, totals[k])
		}
		b.WriteString("\n")
	}
	b.WriteString("Redaction is a best effort: secrets in encodings the rules do not read, and text in images, may remain.\n")
	return b.String()
}
