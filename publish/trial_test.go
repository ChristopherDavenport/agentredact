package publish_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/agentredact"
	"github.com/ChristopherDavenport/agentredact/publish"
	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/agentsession/jsonl"
	"github.com/ChristopherDavenport/openresponses"
)

// This is the trial of a review: one session of format 0.28 with a marker in
// every string its writers give it, redacted, published to a store and
// exported, whose every byte and file name is searched. All of it is
// synthetic.

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

var (
	markers map[string]bool // every marker planted by the case running
	tick    int
)

// mk plants a marker: a string that is found nowhere else.
func mk(name string) string {
	m := "MRK" + name + "KRM"
	if markers[m] {
		panic("dup " + name)
	}
	markers[m] = true
	return m
}

func app(t *testing.T, s *agentsession.Session, e agentsession.Entry) string {
	t.Helper()
	tick++
	e.Base().Timestamp = t0.Add(time.Duration(tick) * time.Second)
	id, err := s.Append(e)
	if err != nil {
		t.Fatalf("append %s (#%d): %v", e.EntryType(), tick, err)
	}
	return id
}

func itemOf(t *testing.T, raw string) openresponses.Item {
	t.Helper()
	it, err := openresponses.UnmarshalItem([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func respondWith(t *testing.T, s *agentsession.Session, id string, items ...*agentsession.ItemEntry) []string {
	t.Helper()
	var ids []string
	for _, it := range items {
		it.ResponseID = id
		ids = append(ids, app(t, s, it))
	}
	resp := &agentsession.ResponseEntry{ResponseID: id, Model: mk("RESPMODEL" + strings.ReplaceAll(id, "-", "")), Status: openresponses.ResponseStatusCompleted, RequestHash: "sha256:x"}
	if err := s.SetRequestHash(resp); err != nil {
		t.Fatal(err)
	}
	rid := app(t, s, resp)
	if err := s.Verify(rid); err != nil {
		t.Fatal(err)
	}
	return append(ids, rid)
}

const (
	mainID   = "native-main-0001"
	otherID  = "native-other-0002"
	calleeID = "native-callee-0003"
	judgeID  = "native-judge-0004"
	callerID = "native-caller-0005"
	originID = "native-origin-0006"
	linkID   = "native-linked-0007" // beside a link's url
	namedID  = "native-named-0008"  // in a trigger's callee
)

var nativeIDs = []string{mainID, otherID, calleeID, judgeID, callerID, originID}

type built struct {
	main, other *agentsession.Session
	foreignHash string
	viewHash    string
}

// build makes a session holding a marker in every string a writer puts in a
// record, with an event under a trigger naming its callee when plain is set
// and under the callee's own kind otherwise, and the session it converges.
func build(t *testing.T, plain bool, put func(data, typ string) string) *built {
	b := &built{}
	other := agentsession.New(agentsession.Header{ID: otherID, CreatedAt: t0})
	otherEntry := app(t, other, agentsession.NewItemEntry(openresponses.UserText("other says "+mk("OTHERTEXT"))))
	b.other = other

	s := agentsession.New(agentsession.Header{
		ID: mainID, CreatedAt: t0, CWD: "/w/" + mk("HDRCWD"),
		Harness: &agentsession.Harness{Name: mk("HARNAME"), Version: mk("HARVER")},
		Media:   agentsession.MediaSidecar,
		Extra:   map[string]json.RawMessage{"fake:x": json.RawMessage(`{"k":"` + mk("HDRXVAL") + `","s":"` + callerID + `"}`)},
	})
	textBlob := "sidecar:" + put("blob text "+mk("BLOBTEXT"), "text/plain")
	reqBlob := "sidecar:" + put("request blob "+mk("REQBLOB"), "text/plain")

	instr := "be " + mk("CFGINSTR")
	app(t, s, &agentsession.ConfigEntry{
		Model: mk("CFGMODEL"), Instructions: &instr,
		ToolsAdded: openresponses.Tools{&openresponses.FunctionTool{Name: "tool_a", Description: "d " + mk("TOOLDESC"),
			Parameters: json.RawMessage(`{"type":"object","properties":{"` + mk("CFGTOOLPROPNAME") + `":{}},"description":"` + mk("TOOLPARAM") + `"}`)}},
		Extra: map[string]json.RawMessage{"metadata": json.RawMessage(`{"x":"` + mk("CFGEXTRA") + `"}`)},
	})
	env := agentsession.NewEnvEntry("/w/" + mk("ENVCWD"))
	env.VCS = &agentsession.VCS{System: "git", Revision: mk("ENVREV")}
	env.AddTool("go", mk("ENVTOOL"))
	ws := env.SetWorkspace(agentsession.WorkspaceContainer, "img/"+mk("ENVWSREF"))
	_ = ws.SetMember("host", mk("ENVWSHOST"))
	if err := env.SetPlace(json.RawMessage(`{"kind":"container","root":"/` + mk("ENVPLACE") + `"}`)); err != nil {
		t.Fatal(err)
	}
	app(t, s, env)

	asked := agentsession.NewItemEntry(openresponses.UserMessage(&openresponses.InputText{Text: "asked " + mk("USERTEXT")},
		&openresponses.InputFile{Filename: "n-" + mk("FILENAME") + ".txt", FileData: textBlob}))
	asked.Source = &agentsession.Trigger{Kind: "a2a", Ref: "ref-" + mk("TRIGREF"), Source: "src-" + mk("TRIGSRC")}
	for k, v := range map[string]any{
		"session": callerID, "call": "call-" + mk("TRIGCALL"),
		"callee":     map[string]any{"url": "https://" + mk("TRIGCALLEEURL") + ".invalid/a", "task": mk("TRIGCALLEETASK"), "context": mk("TRIGCALLEECTX"), "session": namedID},
		"odd member": mk("TRIGODDVAL"),
		"task":       mk("TRIGTASK"),
	} {
		if err := asked.Source.SetMember(k, v); err != nil {
			t.Fatal(err)
		}
	}
	askedID := app(t, s, asked)

	q := agentsession.NewQueued(openresponses.UserText("queued "+mk("QUEUEDTEXT")), "steer")
	q.Trigger = &agentsession.Trigger{Kind: "a2a", Ref: mk("QTRIGREF"), Source: mk("QTRIGSRC")}
	_ = q.Trigger.SetMember("session", originID)
	_ = q.Trigger.SetMember("callee", map[string]any{"url": "u-" + mk("QTRIGCALLEEURL")})
	q.Ref = mk("QREF")
	qid := app(t, s, q)
	drained := agentsession.NewItemEntry(openresponses.UserText("queued " + "MRKQUEUEDTEXTKRM"))
	drained.QueuedFrom = qid
	drained.Source = q.Trigger.Clone()
	app(t, s, drained)

	ids := respondWith(t, s, "resp-1", agentsession.NewItemEntry(&openresponses.FunctionCall{CallID: "call-a", Name: "tool_a", Arguments: `{"p":"` + mk("CALLARGS") + `"}`}))
	callEntry := ids[0]
	dec := agentsession.NewDecision("call-a", callEntry, "allow", "by-"+mk("DECBY"))
	dec.Reason = "because " + mk("DECREASON")
	dec.Args = json.RawMessage(`{"p":"` + mk("DECARGS") + `"}`)
	app(t, s, dec)
	app(t, s, &agentsession.CustomEntry{NS: "agentpolicy", CallID: "call-a", Data: json.RawMessage(
		`{"rule":"` + mk("POLRULE") + `","path":"/h/` + mk("POLPATH") + `","session":"` + mainID + `","entry":"` + callEntry + `","matched":{"` + mk("POLKEYNAME") + `":true}}`)})
	disp := agentsession.NewDispatch("call-a", callEntry)
	disp.IdempotencyKey = mk("IDEMKEY")
	app(t, s, disp)
	link := app(t, s, agentsession.NewCalleeSubsessionLink("call-a", agentsession.Callee{
		URL: "https://" + mk("LINKURL") + ".invalid/a2a", Task: "task-" + mk("LINKTASK"), Context: "ctx-" + mk("LINKCTX"), Session: linkID}))
	out := openresponses.NewFunctionCallOutput("call-a", "interim "+mk("OUTINTERIM"))
	agentsession.MarkInterim(out, "task-"+mk("INTERIMTASK"))
	app(t, s, agentsession.NewResult("call-a", callEntry, out))
	app(t, s, agentsession.NewItemEntry(out))
	b.foreignHash = agentsession.HashText("an entry of the callee, guessable")
	app(t, s, &agentsession.CustomEntry{NS: "a2a-mcp:reached", CallID: "call-a", Data: json.RawMessage(
		`{"url":"https://` + mk("REACHURL") + `.invalid/a2a","task":"` + mk("REACHTASK") + `","context":"` + mk("REACHCTX") + `","relation":"subsession","origins":[` +
			`{"session":"` + calleeID + `","entry":"` + b.foreignHash + `"},` +
			`{"session":"` + originID + `","call":"c-` + mk("ORIGINCALL") + `","url":"` + mk("ORIGINURL") + `"},` +
			`{"session":"` + judgeID + `"},` +
			`{"sess":"` + otherID + `","` + mk("ORIGINODDNAME") + `":"` + mk("ORIGINODDVAL") + `"}]}`)})
	b.viewHash = strings.TrimPrefix(agentsession.HashText("the view "+mainID), "sha256:")
	app(t, s, &agentsession.CustomEntry{NS: "agentmonitor:assessment", CallID: "call-a", Data: json.RawMessage(
		`{"session":"` + mainID + `","entry":"` + callEntry + `","call":"call-a","view_hash":"` + b.viewHash + `","assessment":{"reason":"r ` + mk("ASSESSREASON") + `"},"error":"e ` + mk("ASSESSERR") + `","millis":3}`)})
	app(t, s, agentsession.NewJudgedByLink(judgeID, callEntry))
	app(t, s, &agentsession.CustomEntry{NS: "workspace-mcp:place", CallID: "call-a", Data: json.RawMessage(
		`{"handle":"` + mk("WSHANDLE") + `","dir":"/b/` + mk("WSDIR") + `","peer":{"session":"` + otherID + `","entry":"` + otherEntry + `"},"about":"` + askedID + `","list":["` + link + `"]}`)})
	respondWith(t, s, "resp-2", agentsession.NewItemEntry(openresponses.AssistantText("mid "+mk("ASSTTEXT"))))

	ev := agentsession.NewItemEntry(itemOf(t, `{"type":"agenttool:event","id":"ev-`+mk("EVID")+`","name":"a2a.message","data":{"text":"t `+mk("EVTEXT")+`","odd name `+mk("EVODDNAME")+`":{"deep":"`+mk("EVDEEP")+`"},"session":"`+calleeID+`","entry":"`+callEntry+`"}}`))
	ev.FromLink = link
	ev.Source = agentsession.NewCalleeTrigger("call-a", "task-"+mk("EVTRIGTASK"))
	if plain {
		ev.Source = &agentsession.Trigger{Kind: "source-event", Ref: "r-" + mk("EVTRIGREF"), Source: "agents"}
		_ = ev.Source.SetMember("callee", map[string]string{"url": "https://" + mk("EVTRIGCALLEEURL") + ".invalid/a2a", "task": "task-" + mk("EVTRIGCALLEETASK")})
	}
	app(t, s, ev)
	late := openresponses.NewFunctionCallOutput("call-a", "late "+mk("OUTLATE"))
	agentsession.MarkLate(late, agentsession.LateCompleted, "task-"+mk("LATETASK"))
	le := agentsession.NewItemEntry(late)
	le.FromLink = link
	le.Source = agentsession.NewCalleeTrigger("call-a", "task-"+mk("LATETRIGTASK"))
	lateID := app(t, s, le)
	app(t, s, agentsession.NewPresentation("by-"+mk("PRESBY"), []string{lateID}, openresponses.Items{
		openresponses.UserText("shown " + mk("PRESTEXT")),
		itemOf(t, `{"type":"agenttool:event","id":"p1","name":"x","data":{"`+mk("PRESODDNAME")+`":"`+mk("PRESODDVAL")+`"}}`)}))
	respondWith(t, s, "resp-3", agentsession.NewItemEntry(openresponses.AssistantText("ok")))

	app(t, s, agentsession.NewLabelEntry(askedID, "label "+mk("LABEL")))
	oc := agentsession.NewOutcomeEntry("kind-"+mk("OUTCOMEKIND"), callEntry)
	oc.Label = mk("OUTCOMELABEL")
	oc.Details = json.RawMessage(`{"why":"` + mk("OUTCOMEWHY") + `","session":"` + judgeID + `","entry":"` + lateID + `","nested":[{"session":"` + otherID + `","call":"x"}]}`)
	app(t, s, oc)
	app(t, s, &agentsession.InfoEntry{Name: "name " + mk("INFONAME")})

	conv := agentsession.NewItemEntry(openresponses.UserText("converged " + mk("CONVTEXT")))
	conv.Parents = []agentsession.EntryRef{{Session: otherID, Entry: otherEntry}}
	kept := app(t, s, conv)
	respondWith(t, s, "resp-4", agentsession.NewItemEntry(openresponses.AssistantText("ok2")))

	comp, err := s.Compact(kept, openresponses.UserText("summary "+mk("SUMMARY")))
	if err != nil {
		t.Fatal(err)
	}
	comp.Requested = true
	comp.Instructions = "person says " + mk("COMPINSTR")
	comp.Request = &agentsession.SummaryRequest{
		Config: agentsession.Settings{
			Model:        mk("REQMODEL"),
			Instructions: "sum " + mk("REQINSTR"),
			Omit: agentsession.Omit{
				Items: []string{askedID},
				Outputs: &agentsession.OmitOutputs{Text: "[o " + mk("REQOMITOUT") + "]", Items: []string{lateID},
					Groups: []agentsession.OmitOutputGroup{{Text: "[g " + mk("REQOMITGROUP") + "]", Items: []string{out0(s, "interim")}}}},
				Images: &agentsession.OmitImages{Before: kept, Placeholder: "[i " + mk("REQOMITIMG") + "]"},
			},
			Tools: openresponses.Tools{&openresponses.FunctionTool{Name: "tool_r", Description: "d " + mk("REQTOOLDESC"),
				Parameters: json.RawMessage(`{"type":"object","properties":{"` + mk("REQTOOLPROPNAME") + `":{"description":"` + mk("REQTOOLPARAM") + `"}}}`)}},
			Extra: map[string]json.RawMessage{
				"metadata":         json.RawMessage(`{"` + mk("REQEXTRAKEYNAME") + `":"` + mk("REQEXTRAVAL") + `"}`),
				"user":             json.RawMessage(`"` + mk("REQEXTRAUSER") + `"`),
				"prompt_cache_key": json.RawMessage(`"` + mainID + `"`),
				"previous_hash":    json.RawMessage(`"` + askedID + `"`),
			},
		},
		Items: openresponses.Items{
			openresponses.UserMessage(&openresponses.InputText{Text: "Summarise " + mk("REQITEMTEXT") + " of " + mainID},
				&openresponses.InputFile{Filename: "r-" + mk("REQFILENAME"), FileData: reqBlob}),
			itemOf(t, `{"type":"agenttool:event","id":"e-`+mk("REQEVID")+`","name":"n","data":{"text":"`+mk("REQEVTEXT")+`","`+mk("REQEVODDNAME")+`":1,"session":"`+calleeID+`","entry":"`+callEntry+`","call":"c"}}`),
			itemOf(t, `{"type":"function_call_output","call_id":"call-a","output":"`+mk("REQLATEOUT")+`","late":{"status":"completed","task":"`+mk("REQLATETASK")+`"}}`),
		},
	}
	h, err := s.SummaryHashFor("", comp)
	if err != nil {
		t.Fatal(err)
	}
	comp.Request.RequestHash = h
	cid := app(t, s, comp)
	if err := s.Verify(cid); err != nil {
		t.Fatalf("fold does not verify: %v", err)
	}
	app(t, s, agentsession.NewItemEntry(openresponses.UserText("after "+mk("AFTERTEXT"))))
	respondWith(t, s, "resp-5", agentsession.NewItemEntry(openresponses.AssistantText("fine")))
	b.main = s
	return b
}

// out0 finds the item entry whose output starts with prefix.
func out0(s *agentsession.Session, prefix string) string {
	for _, e := range s.Entries() {
		if it, ok := e.(*agentsession.ItemEntry); ok {
			if o, ok := it.Item.(*openresponses.FunctionCallOutput); ok {
				if d, _ := json.Marshal(o); bytes.Contains(d, []byte(prefix)) {
					return e.Base().ID
				}
			}
		}
	}
	panic("no output")
}

// original names every string of b, beside the markers, that leads back to
// the originals: their native IDs, their entries' hashes and the hashes of
// what they held.
func original(b *built) map[string]string {
	n := map[string]string{strings.TrimPrefix(b.foreignHash, "sha256:"): "the hash of a callee's entry", b.viewHash: "a view_hash"}
	for _, id := range nativeIDs {
		n[id] = id
	}
	for _, s := range []*agentsession.Session{b.main, b.other} {
		for i, e := range agentsession.FileOrder(s) {
			n[strings.TrimPrefix(e.Base().ID, "sha256:")] = fmt.Sprintf("the hash of entry %d (%s) of %s", i+1, e.EntryType(), s.ID())
			if c, ok := e.(*agentsession.CompactionEntry); ok {
				n[strings.TrimPrefix(c.Request.RequestHash, "sha256:")] = "the hash of a summary's request"
			}
		}
	}
	return n
}

func TestNothingLeaves(t *testing.T) {
	rules, err := agentredact.ParseRules(strings.NewReader("regex:MRK[A-Za-z0-9]+KRM==>[GONE]\n"))
	if err != nil {
		t.Fatal(err)
	}
	call := func(c *agentredact.EntryContext, _ agentsession.Entry) bool {
		it, ok := c.Entry().(*agentsession.ItemEntry)
		return ok && it.Item.ItemType() == openresponses.ItemTypeFunctionCall
	}
	std := []agentredact.EntryRedactor{agentredact.Environment(), agentredact.Images(agentredact.DefaultImagePlaceholder)}
	strs := []agentredact.StringRedactor{agentredact.HomePaths("/home/fake"), agentredact.DefaultPatterns()}
	// Names the format keeps, each reported.
	names := []string{"CFGTOOLPROPNAME", "EVODDNAME", "PRESBY", "PRESODDNAME", "REQEVODDNAME", "REQTOOLPROPNAME"}
	// What is of a call: everything a structural redactor that leaves calls
	// out must not leave.
	group := []string{"CALLARGS", "DECBY", "DECREASON", "DECARGS", "POLRULE", "POLPATH", "POLKEYNAME", "IDEMKEY", "LINKURL", "LINKTASK", "LINKCTX",
		"OUTINTERIM", "INTERIMTASK", "REACHURL", "REACHTASK", "REACHCTX", "ORIGINCALL", "ORIGINURL", "ORIGINODDNAME", "ORIGINODDVAL", "ASSESSREASON", "ASSESSERR",
		"WSHANDLE", "WSDIR", "EVTRIGCALLEEURL", "EVTRIGCALLEETASK", "OUTLATE", "LATETASK", "LATETRIGTASK", "PRESBY", "PRESTEXT", "PRESODDNAME", "PRESODDVAL"}
	for _, tt := range []struct {
		p     agentredact.Profile
		plain bool
		// gone are the markers that may not leave; nil for all but names.
		gone []string
	}{
		{agentredact.Profile{Name: "rules@1", Strings: append(strs, rules), Entries: std, Identity: agentredact.ClaudeCodeIdentity()}, false, nil},
		{agentredact.Profile{Name: "rules-plain@1", Strings: append(strs, rules), Entries: std, Identity: agentredact.ClaudeCodeIdentity()}, true, nil},
		{agentredact.Profile{Name: "default@4", Strings: strs, Entries: std, Identity: agentredact.ClaudeCodeIdentity()}, false, []string{}},
		{agentredact.Profile{Name: "leave-out@1", Entries: []agentredact.EntryRedactor{agentredact.LeaveOut(call)}}, true, group},
		{agentredact.Profile{Name: "block-out@1", Entries: []agentredact.EntryRedactor{agentredact.BlockOut(call)}}, true, group},
		{agentredact.Profile{Name: "leaf-path@1", Sessions: []agentredact.SessionRedactor{agentredact.KeepLeafPath()}}, false, []string{}},
	} {
		t.Run(tt.p.Name, func(t *testing.T) {
			markers, tick = map[string]bool{}, 0
			ctx := context.Background()
			root := t.TempDir()
			private, err := jsonl.Open(filepath.Join(root, "private"))
			if err != nil {
				t.Fatal(err)
			}
			defer private.Close()
			blobs := map[string]string{}
			b := build(t, tt.plain, func(data, typ string) string {
				h, err := private.PutTypedBlob(ctx, []byte(data), typ)
				if err != nil {
					t.Fatal(err)
				}
				blobs[strings.TrimPrefix(h, "sha256:")] = "the hash of an original blob"
				return h
			})
			for _, s := range []*agentsession.Session{b.other, b.main} {
				var buf bytes.Buffer
				if err := agentsession.Write(&buf, s); err != nil {
					t.Fatal(err)
				}
				if _, err := private.Import(ctx, &buf, true); err != nil {
					t.Fatal(err)
				}
			}
			key, err := agentredact.NewKey([]byte("agentredact-trial-test-key-not-a-secret"))
			if err != nil {
				t.Fatal(err)
			}
			rep, err := agentredact.RedactStore(ctx, private, tt.p, key, agentredact.StoreOptions{AcceptFindings: []agentredact.FindingKind{agentredact.FindingMemberName, agentredact.FindingRestates}})
			if err != nil {
				t.Fatal(err)
			}
			held := rep.Sessions[slices.IndexFunc(rep.Sessions, func(r agentredact.SessionReport) bool { return r.Original == mainID })]
			if tt.gone == nil {
				reported := 0
				for _, f := range held.Findings {
					if f.Kind == agentredact.FindingMemberName {
						reported++
					}
				}
				if reported != len(names)+1 { // the config's tool is in the checkpoint too
					t.Errorf("%d names reported, want one for each of %v and the checkpoint's: %+v", reported, names, held.Findings)
				}
			}
			target, err := jsonl.Open(filepath.Join(root, "public"), jsonl.WithRedactedOnly())
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			opts := publish.Options{Profile: tt.p.Name, Report: rep, Unjudged: true}
			res, err := publish.Publish(ctx, private, target, opts)
			if err != nil || len(res.Published) != 2 {
				t.Fatalf("published %+v, %v", res, err)
			}
			manifest := publish.NewManifest(res, opts)
			if err := publish.ExportDataset(ctx, private, manifest, filepath.Join(root, "dataset"), opts, tt.p.StringFunc()); err != nil {
				t.Fatal(err)
			}
			for name, v := range map[string]any{"report": rep.Public(key), "result": res, "manifest": manifest} {
				data, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "public", name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			gone := original(b)
			// linkID and namedID may be left: another system's word for its
			// session, which the format has be text; and callerID, which a
			// member of the header names by no claim's shape.
			delete(gone, callerID)
			if tt.gone == nil { // the rules change what the blobs hold
				for h, what := range blobs {
					gone[h] = what
				}
			}
			for m := range markers {
				name := strings.TrimSuffix(strings.TrimPrefix(m, "MRK"), "KRM")
				if tt.gone == nil && !slices.Contains(names, name) || slices.Contains(tt.gone, name) {
					gone[m] = m
				}
			}
			files := 0
			for _, dir := range []string{"public", "dataset"} {
				if err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
					if err != nil || d.IsDir() {
						return err
					}
					data, err := os.ReadFile(path)
					if err != nil {
						return err
					}
					files++
					rel, _ := filepath.Rel(root, path)
					for s, what := range gone {
						if bytes.Contains(data, []byte(s)) || strings.Contains(rel, s) {
							t.Errorf("%s holds %s", rel, what)
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if files < 7 {
				t.Errorf("%d files searched", files)
			}
			for _, p := range res.Published {
				red, err := target.Read(ctx, p.Session)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range red.Entries() {
					switch e.(type) {
					case *agentsession.ResponseEntry, *agentsession.CompactionEntry:
						if err := red.Verify(e.Base().ID); err != nil {
							t.Errorf("published %s: %v", e.EntryType(), err)
						}
					}
				}
			}
		})
	}
}
