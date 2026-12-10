package publish

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/agentredact"
	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/openresponses"
)

// Every value here is synthetic.

// TestPublishForkAfterItsOrigin: a session with a base opens with the
// entries of the session it was forked from, so it is published only
// with that session, after it. A fork every judge cleared is held while
// its origin is, and says which session it waits for; once the origin
// is cleared both leave, the origin first; and an export of a manifest
// that lists the fork without its origin is refused.
func TestPublishForkAfterItsOrigin(t *testing.T) {
	ctx := context.Background()
	private := agentsession.NewMemoryStore()
	o := session(t, "orig-anchor", "the parent's conversation", "and its next message")
	load(t, private, o)
	order := agentsession.FileOrder(o)
	// A subsession that inherited its parent's context: a fork whose
	// header also carries spawned_by.
	f, err := agentsession.Fork(o, order[0].Base().ID, agentsession.Header{ID: "orig-anchor-child", ParentSession: o.ID(), SpawnedBy: "call_1", CreatedAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	e := agentsession.NewItemEntry(openresponses.UserText("the child's brief"))
	e.Timestamp = t0.Add(time.Minute)
	if _, err := f.Append(e); err != nil {
		t.Fatal(err)
	}
	load(t, private, f)
	rep := pass(t, private)
	originRed := agentredact.RedactedID(key(t), o.ID(), profile.Name)
	forkRed := agentredact.RedactedID(key(t), f.ID(), profile.Name)
	for _, r := range rep.Sessions {
		if r.Redaction == forkRed && !r.Fork {
			t.Fatalf("the fork was not redacted as a fork: %+v", r)
		}
	}
	clear := func(id string) {
		t.Helper()
		red, err := private.Read(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		v, err := agentredact.WriteVerdict(red, agentredact.JudgedEntry(red), agentredact.Verdict{Judge: "scan", Kind: "test", Pass: true, Covered: agentredact.StateOf(red)}, t0.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		load(t, private, v)
	}
	opts := Options{Profile: profile.Name, Report: rep, Judges: []string{"scan"}}
	target := agentsession.NewMemoryStore(agentsession.MemoryRedactedOnly())

	// The fork alone is cleared: it waits for its origin.
	clear(forkRed)
	res, err := Publish(ctx, private, target, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Published) != 0 || len(res.Held) != 2 {
		t.Fatalf("with the origin held: published %+v, held %+v; want both held", res.Published, res.Held)
	}
	for _, h := range res.Held {
		if h.Session == forkRed && (!strings.Contains(h.Reason, originRed) || !strings.Contains(h.Reason, "forked from")) {
			t.Errorf("the fork is held for %q, want its origin %s named", h.Reason, originRed)
		}
	}
	if _, err := target.Read(ctx, forkRed); err == nil {
		t.Error("the target holds the fork, and with it its origin's entries, while the origin is held")
	}

	// A manifest that lists the fork without its origin is not exported.
	alone := Manifest{Format: ManifestFormat, Profile: profile.Name, Judges: []string{"scan"}}
	fred, err := private.Read(ctx, forkRed)
	if err != nil {
		t.Fatal(err)
	}
	alone.Entries = []ManifestEntry{{Session: forkRed, Head: fred.Leaf()}}
	if err := ExportDataset(ctx, private, alone, t.TempDir()+"/out", opts, agentredact.Chain(profile.Strings...)); err == nil || !strings.Contains(err.Error(), "forked from") {
		t.Errorf("export of the fork without its origin = %v, want it refused", err)
	}

	// The origin is cleared: both leave, the origin first.
	clear(originRed)
	res, err = Publish(ctx, private, target, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Published) != 2 || len(res.Held) != 0 {
		t.Fatalf("with both cleared: published %+v, held %+v", res.Published, res.Held)
	}
	got, err := target.Read(ctx, forkRed)
	if err != nil {
		t.Fatal(err)
	}
	if h := got.Header(); h.Base == "" || h.ParentSession != originRed {
		t.Errorf("the published fork has base %q and parent %q, want its origin's redaction %s", h.Base, h.ParentSession, originRed)
	}
	if _, err := target.Read(ctx, originRed); err != nil {
		t.Errorf("the target holds no origin: %v", err)
	}
	if err := ExportDataset(ctx, private, NewManifest(res, opts), t.TempDir()+"/out", opts, agentredact.Chain(profile.Strings...)); err != nil {
		t.Errorf("export of the fork with its origin: %v", err)
	}
}

// TestOriginsFirst: sessions are pushed origin before fork, by ID among
// sessions as deep, and a chain that closes on itself is cut.
func TestOriginsFirst(t *testing.T) {
	origin := map[string]string{"a-fork": "z-origin", "b-fork-of-fork": "a-fork", "loop-1": "loop-2", "loop-2": "loop-1"}
	got := originsFirst([]string{"a-fork", "b-fork-of-fork", "c-plain", "z-origin", "loop-1", "loop-2"}, origin)
	at := map[string]int{}
	for i, id := range got {
		at[id] = i
	}
	if len(got) != 6 || at["z-origin"] > at["a-fork"] || at["a-fork"] > at["b-fork-of-fork"] || at["c-plain"] > at["z-origin"] {
		t.Errorf("order = %v", got)
	}
}
