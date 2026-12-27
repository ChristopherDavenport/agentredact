package agentredact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/openresponses"
)

// The members agentsession's formats 0.25 to 0.28 gave a session, each
// with a secret planted in it, and what else a kept entry names of one
// left out. Every value is synthetic.

func itemOf(t *testing.T, raw string) openresponses.Item {
	t.Helper()
	it, err := openresponses.UnmarshalItem([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return it
}

// eventItem is an event frame a harness puts in a conversation, an item no
// payload type defines.
func eventItem(t *testing.T, data string) openresponses.Item {
	t.Helper()
	return itemOf(t, `{"type":"agenttool:event","id":"fake/1","name":"a2a.message","data":`+data+`}`)
}

// foldOriginal is a conversation folded by a compaction that records the
// request of its summary, with a planted value in every string of it, and
// a turn after it. The request's hash verifies.
//
//	1 user with an image  2 call, 3 call (resp-1)  4 resp-1  5, 6 outputs
//	7 user, omitted  8 msg  9 resp-2  10 user (first kept)  11 msg
//	12 resp-3  13 compaction  14 user  15 msg  16 resp-4
func foldOriginal(t *testing.T, c *clock) (*agentsession.Session, *agentsession.CompactionEntry) {
	t.Helper()
	s := newOriginal("orig-fold")
	appendAt(t, s, c, agentsession.NewItemEntry(openresponses.UserMessage(
		&openresponses.InputText{Text: "look"}, &openresponses.InputImage{ImageURL: fakeImage})))
	respond(t, s, c, "resp-1", call("call-1"), call("call-2"))
	one := appendAt(t, s, c, agentsession.NewItemEntry(openresponses.NewFunctionCallOutput("call-1", "first output")))
	two := appendAt(t, s, c, agentsession.NewItemEntry(openresponses.NewFunctionCallOutput("call-2", "second output")))
	aside := appendAt(t, s, c, user("an aside"))
	turn(t, s, c, "resp-2", "ok")
	kept := appendAt(t, s, c, user("the window"))
	turn(t, s, c, "resp-3", "ok")
	comp, err := s.Compact(kept, openresponses.UserText("summary"))
	if err != nil {
		t.Fatal(err)
	}
	comp.Request = &agentsession.SummaryRequest{
		Config: agentsession.Settings{
			Model:        "fake-model-at-" + fakeKey,
			Instructions: "Summarise; the password is " + fakePassword,
			Omit: agentsession.Omit{
				Items: []string{aside},
				Outputs: &agentsession.OmitOutputs{Text: "[output kept in " + fakeHome + "/a]", Items: []string{one},
					Groups: []agentsession.OmitOutputGroup{{Text: "[output with " + fakeKey + "]", Items: []string{two}}}},
				Images: &agentsession.OmitImages{Before: kept, Placeholder: "[image of " + fakePassword + "]"},
			},
			Tools: openresponses.Tools{&openresponses.FunctionTool{Name: "fake_tool", Description: "reads " + fakeHome + "/x",
				Parameters: json.RawMessage(`{"type":"object","description":"never ` + fakePassword + `"}`)}},
			Extra: map[string]json.RawMessage{
				"metadata": json.RawMessage(`{"` + fakeHome + `/by-name":"` + fakeKey + `"}`),
				"user":     json.RawMessage(`"` + fakePassword + `"`),
			},
		},
		Items: openresponses.Items{
			openresponses.UserText("Summarise. Mind " + fakePassword + " in " + fakeHome + "/project"),
			eventItem(t, `{"text":"halfway, with `+fakeKey+`"}`),
			openresponses.UserMessage(&openresponses.InputImage{ImageURL: fakeImage}),
		},
	}
	hash, err := s.SummaryHashFor("", comp)
	if err != nil {
		t.Fatal(err)
	}
	comp.Request.RequestHash = hash
	id := appendAt(t, s, c, comp)
	if err := s.Verify(id); err != nil {
		t.Fatalf("the original's fold does not verify: %v", err)
	}
	appendAt(t, s, c, user("after"))
	turn(t, s, c, "resp-4", "fine")
	return s, comp
}

func foldOf(t *testing.T, s *agentsession.Session) *agentsession.CompactionEntry {
	t.Helper()
	for _, e := range s.Entries() {
		if v, ok := e.(*agentsession.CompactionEntry); ok {
			return v
		}
	}
	t.Fatal("no compaction")
	return nil
}

// TestSummaryRequest: every string of the request of a compaction's
// summary, its settings, the texts of its omit and the items it added,
// passes the string redactors, its images the entry redactors, and it
// carries the hash the redacted session rebuilds, on a resume as in a
// fresh redaction (RFC 0001, Request of a summary, since 0.28).
func TestSummaryRequest(t *testing.T) {
	c := &clock{}
	orig, comp := foldOriginal(t, c)
	p := testProfile()
	res := redact(t, p, orig, nil)
	checkRedaction(t, p, orig, res)
	if len(res.Findings) != 0 {
		t.Errorf("findings %+v", res.Findings)
	}
	back := readBack(t, res.Session)
	got := foldOf(t, back)
	if got.Request == nil || got.Request.RequestHash == "" || got.Request.RequestHash == comp.Request.RequestHash {
		t.Fatalf("request %+v, want a hash of its own", got.Request)
	}
	if err := back.Verify(got.ID); err != nil {
		t.Errorf("the fold's request does not verify: %v", err)
	}
	o := got.Request.Config.Omit
	if len(o.Items) != 1 || o.Outputs == nil || len(o.Outputs.Items) != 1 || len(o.Outputs.Groups) != 1 || o.Images == nil || o.Images.Before != got.FirstKept {
		t.Errorf("omit %+v, want every reference re-pointed", o)
	}
	if n := len(got.Request.Items); n != 3 || !strings.Contains(string(fileOf(t, res.Session)), "Summarise. Mind [REDACTED#1] in ~/project") {
		t.Errorf("%d items, want the three redacted", n)
	}

	// Redacted up to the entry before the fold, then resumed over it.
	lines := bytes.SplitAfter(fileOf(t, orig), []byte("\n"))
	early, err := agentsession.Read(bytes.NewReader(bytes.Join(lines[:13], nil)))
	if err != nil {
		t.Fatal(err)
	}
	resumeEqualsFresh(t, p, orig, redact(t, p, early, nil).Session)
	resumeEqualsFresh(t, p, orig, redact(t, p, orig, nil).Session)
}

// TestSummaryRequestUnverified: a request whose hash did not verify in the
// original, or that had none, gets none, so a redaction never certifies a
// request the original could not.
func TestSummaryRequestUnverified(t *testing.T) {
	for _, hash := range []string{"", agentsession.HashText("another request")} {
		c := &clock{}
		s := newOriginal("orig-fold-unverified")
		appendAt(t, s, c, user("first"))
		turn(t, s, c, "resp-1", "one")
		kept := appendAt(t, s, c, user("second"))
		comp, err := s.Compact(kept, openresponses.UserText("summary"))
		if err != nil {
			t.Fatal(err)
		}
		comp.Request = &agentsession.SummaryRequest{Config: agentsession.Settings{Model: "fake"}, Items: openresponses.Items{openresponses.UserText("Summarise.")}, RequestHash: hash}
		appendAt(t, s, c, comp)
		res := redact(t, testProfile(), s, nil)
		if got := foldOf(t, res.Session); got.Request == nil || got.Request.RequestHash != "" {
			t.Errorf("hash %q: request %+v, want it with no hash", hash, got.Request)
		}
		if hash != "" && bytes.Contains(fileOf(t, res.Session), []byte(hash)) {
			t.Error("the original's hash was kept")
		}
	}
}

// TestSummaryRequestReported: what an item of a summary's request keeps is
// reported at its place in it, as in any item: an image and other inline
// media, a blob, an identity value named late, and a member's name the
// format keeps.
func TestSummaryRequestReported(t *testing.T) {
	c := &clock{}
	s := agentsession.New(agentsession.Header{ID: "orig-fold-reported", CreatedAt: t0, Media: agentsession.MediaSidecar})
	blobs := blobStore{}
	text := "sidecar:" + blobs.put("notes: "+fakePassword, "text/plain")
	shot := "sidecar:" + blobs.put(testPNG("FAKE-FOLD-SHOT"), "image/png")
	appendAt(t, s, c, user("first"))
	turn(t, s, c, "resp-1", "one")
	kept := appendAt(t, s, c, user("second"))
	comp, err := s.Compact(kept, openresponses.UserText("summary"))
	if err != nil {
		t.Fatal(err)
	}
	comp.Request = &agentsession.SummaryRequest{Items: openresponses.Items{
		openresponses.UserMessage(
			&openresponses.InputImage{ImageURL: fakeImage},
			&openresponses.InputImage{ImageURL: shot},
			&openresponses.InputFile{Filename: "fake.pdf", FileData: "data:application/pdf;base64,JVBERi0xLjQK"},
			&openresponses.InputFile{Filename: "fake.txt", FileData: text},
			&openresponses.InputText{Text: "as LateFoldLogin asked"},
		),
		eventItem(t, `{"paths":{"`+fakeHome+`/named":1}}`),
	}}
	appendAt(t, s, c, comp)
	appendAt(t, s, c, &agentsession.CustomEntry{NS: "claudecode", Data: json.RawMessage(`{"params":{"safeguards":[{"classifier_context":{"user_identity":"LateFoldLogin"}}]}}`)})
	p := Profile{Name: "test.fold-reported@1", Strings: []StringRedactor{Secrets(fakePassword), HomePaths(fakeHome)}, Identity: ClaudeCodeIdentity()}
	res, err := Redact(p, testKey, s, nil, WithBlobs(blobs.read))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, fmt.Sprintf("%d %s %s", f.Position, f.Kind, f.At))
	}
	slices.Sort(got)
	const at = "/request/items/0/content/"
	want := []string{
		"5 " + string(FindingIdentity) + " " + at + "4/text",
		"5 " + string(FindingImage) + " " + at + "0/image_url",
		"5 " + string(FindingImage) + " " + at + "1/image_url",
		"5 " + string(FindingInlineMedia) + " " + at + "2/file_data",
		"5 " + string(FindingMemberName) + " /request/items/1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	part := foldOf(t, res.Session).Request.Items[0].(*openresponses.Message).Content[3].(*openresponses.InputFile)
	h := strings.TrimPrefix(part.FileData, "sidecar:")
	if b, ok := res.Blobs[h]; !ok || string(b.Data) != "notes: [REDACTED#1]" || res.Sidecar[h] != BlobRedacted {
		t.Errorf("the request's text blob is %q %s, want it redacted", b.Data, res.Sidecar[h])
	}
}

// TestSummaryRequestLeftOut: the references of a summary's request follow
// what a structural redactor leaves out, as a checkpoint's do: a listed
// entry leaves its list, and images' before names the first entry kept
// from it on; the request still verifies.
func TestSummaryRequestLeftOut(t *testing.T) {
	for _, tt := range []struct {
		name  string
		match func(c *EntryContext, e agentsession.Entry) bool
		check func(o agentsession.Omit, comp *agentsession.CompactionEntry) bool
	}{
		{"an omitted item", atPositions(7), func(o agentsession.Omit, _ *agentsession.CompactionEntry) bool {
			return len(o.Items) == 0 && o.Outputs != nil && len(o.Outputs.Items) == 1 && o.Images != nil
		}},
		{"the calls and their outputs", ofType(openresponses.ItemTypeFunctionCall), func(o agentsession.Omit, _ *agentsession.CompactionEntry) bool {
			return len(o.Items) == 1 && o.Outputs != nil && len(o.Outputs.Items) == 0 && len(o.Outputs.Groups) == 0 && o.Images != nil
		}},
		{"the entry images' before names", atPositions(10), func(o agentsession.Omit, comp *agentsession.CompactionEntry) bool {
			return len(o.Items) == 1 && o.Images != nil && o.Images.Before == comp.FirstKept
		}},
	} {
		for _, red := range []EntryRedactor{LeaveOut(tt.match), BlockOut(tt.match)} {
			t.Run(tt.name+", "+redactorName(red), func(t *testing.T) {
				c := &clock{}
				orig, _ := foldOriginal(t, c)
				p := structProfile("test.fold-out@1", []EntryRedactor{red})
				res := redact(t, p, orig, nil)
				back := readBack(t, res.Session)
				comp := foldOf(t, back)
				if err := back.Verify(comp.ID); err != nil {
					t.Errorf("the fold's request does not verify: %v", err)
				}
				if !tt.check(comp.Request.Config.Omit, comp) {
					t.Errorf("omit %+v, outputs %+v, images %+v", comp.Request.Config.Omit, comp.Request.Config.Omit.Outputs, comp.Request.Config.Omit.Images)
				}
				holdsItsReferences(t, back)
				resumeEqualsFresh(t, p, orig, res.Session)
			})
		}
	}
}

// holdsItsReferences checks that no member of s names an entry s lacks.
func holdsItsReferences(t *testing.T, s *agentsession.Session) {
	t.Helper()
	for _, e := range s.Entries() {
		if _, err := agentsession.RemapRefs(e, agentsession.Remap{Entry: func(_, id string) (string, bool) {
			if _, ok := s.Entry(id); !ok {
				t.Errorf("a %s names %s, which the session does not hold", e.EntryType(), id)
			}
			return id, true
		}}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestConfigOmitLeftOut: a config entry's outputs and images follow what
// was left out, and leaving out every entry its items name takes neither.
func TestConfigOmitLeftOut(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-omit-outputs")
	aside := appendAt(t, s, c, user("an aside")) // 1
	respond(t, s, c, "resp-1", call("call-1"))   // 2, 3
	out := appendAt(t, s, c, agentsession.NewItemEntry(openresponses.NewFunctionCallOutput("call-1", "out")))
	from := appendAt(t, s, c, user("from here")) // 5
	appendAt(t, s, c, user("window"))            // 6
	appendAt(t, s, c, &agentsession.ConfigEntry{Omit: &agentsession.Omit{Items: []string{aside},
		Outputs: &agentsession.OmitOutputs{Text: "[left out]", Items: []string{out}},
		Images:  &agentsession.OmitImages{Before: from, Placeholder: "[image]"}}}) // 7
	turn(t, s, c, "resp-2", "ok")
	last := appendAt(t, s, c, user("nothing kept from here on")) // 10
	appendAt(t, s, c, &agentsession.ConfigEntry{Omit: &agentsession.Omit{Images: &agentsession.OmitImages{Before: last, Placeholder: "[image]"}}})
	turn(t, s, c, "resp-3", "ok")
	p := structProfile("test.omit-outputs@1", []EntryRedactor{LeaveOut(atPositions(1, 2, 5, 10))})
	res := redact(t, p, s, nil)
	checkStructural(t, p, s, res, []string{"6", "7", "8", "9", "11", "12", "13"})
	order := agentsession.FileOrder(res.Session)
	o := order[1].(*agentsession.ConfigEntry).Omit
	if o == nil || len(o.Items) != 0 || o.Outputs == nil || o.Outputs.Text != "[left out]" || len(o.Outputs.Items) != 0 || o.Images == nil || o.Images.Before != order[0].Base().ID {
		t.Errorf("omit %+v, want the outputs' text and the images from entry 6", o)
	}
	// No entry kept from before on: the images member goes, and an omit
	// left with none with it, which would clear the one in force.
	if c := order[4].(*agentsession.ConfigEntry); c.Omit != nil {
		t.Errorf("omit %+v, want none", c.Omit)
	}
}

// TestResultLeavesWithCall: a result, which holds a copy of the call's
// output, leaves with the call, and is not left out alone (RFC 0001,
// Leaving entries out).
func TestResultLeavesWithCall(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-result")
	appendAt(t, s, c, user("go"))
	ids := respond(t, s, c, "resp-1", call("call-r")) // 2, 3
	appendAt(t, s, c, agentsession.NewDispatch("call-r", ids[0]))
	out := openresponses.NewFunctionCallOutput("call-r", "what-the-tool-said")
	appendAt(t, s, c, agentsession.NewResult("call-r", ids[0], out)) // 5
	appendAt(t, s, c, agentsession.NewItemEntry(out))
	respond(t, s, c, "resp-2", agentsession.NewItemEntry(openresponses.AssistantText("ok")))
	for _, tt := range []struct {
		red  EntryRedactor
		want []string
	}{
		{LeaveOut(ofType(openresponses.ItemTypeFunctionCall)), []string{"1", "7", "8"}},
		{BlockOut(ofType(openresponses.ItemTypeFunctionCall)), []string{"1", "2-6", "7", "8"}},
	} {
		p := structProfile("test.result@1", []EntryRedactor{tt.red})
		res, err := Redact(p, testKey, s, nil)
		if err != nil {
			t.Errorf("%s: %v", redactorName(tt.red), err)
			continue
		}
		checkStructural(t, p, s, res, tt.want)
		absent(t, res, "what-the-tool-said", "call-r")
	}
	p := structProfile("test.result@1", []EntryRedactor{LeaveOut(atPositions(5))})
	if _, err := Redact(p, testKey, s, nil); !errors.Is(err, ErrSplitsCall) {
		t.Errorf("a result alone: %v, want ErrSplitsCall", err)
	}
}

// TestPresentation: what was sent in place of entries is redacted as any
// item, and leaves with any entry it names, since it was made from it (RFC
// 0001, presentation, since 0.26).
func TestPresentation(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-presentation")
	one := appendAt(t, s, c, user("the first thing"))
	two := appendAt(t, s, c, user("the second thing"))
	appendAt(t, s, c, agentsession.NewPresentation("fake-adapter", []string{one, two},
		openresponses.Items{openresponses.UserText("sent for both: " + fakePassword + " in " + fakeHome + "/x, restated"), openresponses.UserMessage(&openresponses.InputImage{ImageURL: fakeImage})}))
	turn(t, s, c, "resp-1", "ok")
	p := testProfile()
	res := redact(t, p, s, nil)
	checkRedaction(t, p, s, res)
	if got := agentsession.FileOrder(res.Session)[2].(*agentsession.PresentationEntry); len(got.Of) != 2 || got.By != "fake-adapter" || len(got.Items) != 2 {
		t.Errorf("presentation %+v", got)
	}
	for _, tt := range []struct {
		red  EntryRedactor
		want []string
	}{
		{LeaveOut(atPositions(1)), []string{"2", "4", "5"}},
		{BlockOut(atPositions(2)), []string{"1", "2-3", "4", "5"}},
		{LeaveOut(atPositions(3)), []string{"1", "2", "4", "5"}},
	} {
		p := structProfile("test.presentation@1", []EntryRedactor{tt.red})
		res, err := Redact(p, testKey, s, nil)
		if err != nil {
			t.Errorf("want %v: %v", tt.want, err)
			continue
		}
		checkStructural(t, p, s, res, tt.want)
		absent(t, res, "restated")
	}
}

// TestFromLinkLeftOut: an item an agent's link brought in loses its
// from_link when the link is left out, never naming what stands in its
// place, and is reported, since it holds the agent's words (RFC 0001,
// Leaving entries out).
func TestFromLinkLeftOut(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-from-link")
	appendAt(t, s, c, user("ask the agent"))
	respond(t, s, c, "resp-1", call("call-a")) // 2, 3
	link := appendAt(t, s, c, agentsession.NewCalleeSubsessionLink("call-a", agentsession.Callee{URL: "https://agent.example.invalid/a2a", Task: "task-1"}))
	appendAt(t, s, c, agentsession.NewItemEntry(openresponses.NewFunctionCallOutput("call-a", "started")))
	said := agentsession.NewItemEntry(eventItem(t, `{"text":"halfway"}`))
	said.FromLink, said.Source = link, &agentsession.Trigger{Kind: "source-event", Ref: "fake/1", Source: "agents"}
	if err := said.Source.SetMember("callee", map[string]string{"url": "https://agent.example.invalid/a2a", "task": "task-1"}); err != nil {
		t.Fatal(err)
	}
	appendAt(t, s, c, said) // 6
	respond(t, s, c, "resp-2", agentsession.NewItemEntry(openresponses.AssistantText("ok")))
	if err := s.VerifyRecords(s.Leaf()); err != nil {
		t.Fatal(err)
	}
	res := redact(t, testProfile(), s, nil)
	order := agentsession.FileOrder(res.Session)
	if got := order[5].(*agentsession.ItemEntry); got.FromLink != order[3].Base().ID || got.Source.Unknown["callee"] == nil {
		t.Errorf("from_link %q under %+v, want the link's redaction and the callee kept", got.FromLink, got.Source)
	}
	for _, tt := range []struct {
		red  EntryRedactor
		want []string
	}{
		{LeaveOut(ofType(openresponses.ItemTypeFunctionCall)), []string{"1", "6", "7", "8"}},
		{BlockOut(ofType(openresponses.ItemTypeFunctionCall)), []string{"1", "2-5", "6", "7", "8"}},
	} {
		p := structProfile("test.from-link@1", []EntryRedactor{tt.red})
		res, err := Redact(p, testKey, s, nil)
		if err != nil {
			t.Errorf("%s: %v", redactorName(tt.red), err)
			continue
		}
		checkStructural(t, p, s, res, tt.want)
		absent(t, res, "from_link", "agent.example.invalid", "task-1")
		if !hasFinding(res, 6, "/from_link") {
			t.Errorf("findings %+v, want the event at 6", res.Findings)
		}
	}
}

// TestPlaceRemoved: an env entry's place, a statement a redacted-only store
// refuses, never stays, whatever the profile (RFC 0001, env, since 0.25).
func TestPlaceRemoved(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-place")
	env := agentsession.NewEnvEntry("")
	if err := env.SetPlace(json.RawMessage(`{"kind":"container","root":"` + fakeHome + `","name":"fake-place"}`)); err != nil {
		t.Fatal(err)
	}
	appendAt(t, s, c, env)
	turn(t, s, c, "resp-1", "ok")
	res := redact(t, homeProfile(), s, nil)
	absent(t, res, "place", fakeHome)
	if err := agentsession.CheckRedacted(res.Session.Header(), res.Session.Entries()); err != nil {
		t.Error(err)
	}
}

// TestClaims: what a record says of another session by a word that is no
// reference of the format, an origin an agent claimed, a judge's assessment,
// the session a message's trigger names, keeps neither the session's native
// ID nor an original entry's hash: the session is named by its redaction, an
// entry of this session by the one standing for it, and any other by a
// placeholder.
func TestClaims(t *testing.T) {
	const (
		caller = "fake-native-caller"
		callee = "fake-native-callee"
	)
	foreign := agentsession.HashText("an entry of the callee")
	c := &clock{}
	s := newOriginal("orig-claims")
	asked := user("asked by another agent, session " + caller[:4])
	asked.Source = &agentsession.Trigger{Kind: "a2a", Ref: "task-1", Source: "fake"}
	for k, v := range map[string]string{"session": caller, "call": "call-of-caller"} {
		if err := asked.Source.SetMember(k, v); err != nil {
			t.Fatal(err)
		}
	}
	appendAt(t, s, c, asked)
	ids := respond(t, s, c, "resp-1", call("call-a")) // 2, 3
	appendAt(t, s, c, agentsession.NewCalleeSubsessionLink("call-a", agentsession.Callee{
		URL: "https://fake:" + fakePassword + "@agent.example.invalid/a2a", Task: "task-" + fakeKey, Context: "ctx-" + fakePassword}))
	appendAt(t, s, c, agentsession.NewItemEntry(openresponses.NewFunctionCallOutput("call-a", "done")))
	appendAt(t, s, c, &agentsession.CustomEntry{NS: "a2a-mcp:reached", CallID: "call-a", Data: json.RawMessage(
		`{"url":"https://fake:` + fakePassword + `@agent.example.invalid/a2a","task":"task-1","origins":[{"session":"` + callee + `","entry":"` + foreign + `"},{"session":"` + callee + `","entry":"not a hash"}]}`)}) // 6
	appendAt(t, s, c, &agentsession.CustomEntry{NS: "agentmonitor:assessment", CallID: "call-a", Data: json.RawMessage(
		`{"session":"orig-claims","entry":"` + ids[0] + `","call":"call-a","assessment":{"reason":"it reads ` + fakeHome + `/x"}}`)}) // 7
	appendAt(t, s, c, agentsession.NewJudgedByLink("fake-native-judge", ids[0]))
	turn(t, s, c, "resp-2", "ok")

	p := testProfile()
	res := redact(t, p, s, nil)
	checkRedaction(t, p, s, res)
	if len(res.Findings) != 0 {
		t.Errorf("findings %+v, want none: nothing of a claim is kept", res.Findings)
	}
	absent(t, res, caller, callee, "fake-native-judge", foreign, ids[0], "orig-claims")
	order := agentsession.FileOrder(res.Session)
	call := order[1].Base().ID
	file := string(fileOf(t, res.Session))
	for _, want := range []string{
		`"session":"` + redIDOf(caller, p.Name) + `"`,
		`{"entry":"[REDACTED hash#1]","session":"` + redIDOf(callee, p.Name) + `"}`,
		`"entry":"` + call + `"`,
		`"session":"` + redIDOf("fake-native-judge", p.Name) + `"`,
		`"call":"call-of-caller"`, // a call_id pairs entries across sessions, kept
	} {
		if !strings.Contains(file, want) {
			t.Errorf("the redaction lacks %s", want)
		}
	}
	if got := order[7].(*agentsession.LinkEntry).Target; got != call {
		t.Errorf("the judged_by link names %s, want %s", got, call)
	}
	resumeEqualsFresh(t, p, s, res.Session)

	// An entry left out is named by no hash either.
	p = structProfile("test.claims@1", []EntryRedactor{LeaveOut(atPositions(1))})
	appendAt(t, s, c, &agentsession.CustomEntry{NS: "fake:note", Data: json.RawMessage(`{"about":"` + agentsession.FileOrder(s)[0].Base().ID + `"}`)})
	turn(t, s, c, "resp-3", "ok")
	res = redact(t, p, s, nil)
	absent(t, res, agentsession.FileOrder(s)[0].Base().ID)
	if !strings.Contains(string(fileOf(t, res.Session)), `"about":"[REDACTED hash#2]"`) {
		t.Errorf("the note names the entry left out otherwise:\n%s", fileOf(t, res.Session))
	}
}

// TestHashesInData: a hash that is no entry's of this session, in data the
// format does not define, is a placeholder whoever wrote it and under no
// rule of the profile's, the same one for the same hash; an entry's is that
// of its redaction, wherever text holds it; a patch in base64 is redacted
// decoded; and a digest in an item, which can be content, is kept.
func TestHashesInData(t *testing.T) {
	const hex, digest = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", "00000000000000000000000000000000000000000000000000000000000000ff"
	patch := func(text string) string {
		return base64.StdEncoding.EncodeToString([]byte("+the password is " + text + "\n"))
	}
	c := &clock{}
	s := agentsession.New(agentsession.Header{ID: "orig-hashes", CreatedAt: t0, Extra: map[string]json.RawMessage{"fake:executor": json.RawMessage(`{"sha256":"` + hex + `"}`)}})
	start := agentsession.NewRunStart("run-1", agentsession.SourceInput, "")
	start.Unknown = map[string]json.RawMessage{"config_base": json.RawMessage(`"sha256:` + hex + `"`)}
	appendAt(t, s, c, start)
	first := appendAt(t, s, c, user("first"))
	turn(t, s, c, "resp-1", "one")
	appendAt(t, s, c, &agentsession.CustomEntry{NS: "fake:record", Data: json.RawMessage(
		`{"view_hash":"` + hex + `","of":[{"sha256":"sha256:` + hex + `"}],"` + hex + `":1,"target":"` + first + `","patch":"` + patch(fakePassword) + `","id":"abc","said":"see ` + hex + `"}`)})
	appendAt(t, s, c, agentsession.NewItemEntry(eventItem(t, `{"image":"sha256:`+digest+`","about":"`+first+`"}`)))
	kept := appendAt(t, s, c, user("second"))
	comp, err := s.Compact(kept, openresponses.UserText("summary"))
	if err != nil {
		t.Fatal(err)
	}
	comp.Unknown = map[string]json.RawMessage{"fold": json.RawMessage(`{"request_hash":"sha256:` + hex + `","budget":900}`)}
	comp.Request = &agentsession.SummaryRequest{Config: agentsession.Settings{Extra: map[string]json.RawMessage{"previous": json.RawMessage(`"` + first + `"`)}}}
	appendAt(t, s, c, comp)
	p := Profile{Name: "test.hashes@1", Strings: []StringRedactor{Secrets(fakePassword)}}
	res := redact(t, p, s, nil)
	file := string(fileOf(t, res.Session))
	absent(t, res, first, patch(fakePassword))
	mine := agentsession.FileOrder(res.Session)[1].Base().ID
	for want, n := range map[string]int{
		`"[REDACTED hash#1]"`:   5, // the executor's, the run start's, both of the record, and the fold's
		`"[REDACTED hash#1]":1`: 1, // a name in data is data
		"see [REDACTED hash#1]": 1, // and inside a longer text of the entry
		digest:                  1,
		`"` + mine + `"`:        5, // its id, a child's parent, and the three that name it
		patch("[REDACTED#1]"):   1,
	} {
		if want == `"[REDACTED hash#1]"` {
			n++ // the name below
		}
		if got := strings.Count(file, want); got != n {
			t.Errorf("%d of %s, want %d:\n%s", got, want, n, file)
		}
	}
	resumeEqualsFresh(t, p, s, res.Session)
}

// TestNamesKeptAreReported: a property of a tool's parameters or of a text
// format, and who made a presentation, are names the format keeps, reported
// where the string redactors would change one.
func TestNamesKeptAreReported(t *testing.T) {
	c := &clock{}
	schema := json.RawMessage(`{"type":"object","properties":{"` + fakePassword + `":{}}}`)
	tool := openresponses.Tools{&openresponses.FunctionTool{Name: "fake_tool", Parameters: schema}}
	s := newOriginal("orig-names")
	appendAt(t, s, c, &agentsession.ConfigEntry{ToolsAdded: tool, Text: &openresponses.TextConfig{Format: openresponses.JSONSchemaFormat("x", schema, false)}})
	one := appendAt(t, s, c, user("one"))
	appendAt(t, s, c, agentsession.NewPresentation("by "+fakePassword, []string{one}, openresponses.Items{openresponses.UserText("one")}))
	comp, err := s.Compact(one, openresponses.UserText("summary"))
	if err != nil {
		t.Fatal(err)
	}
	comp.Request = &agentsession.SummaryRequest{Config: agentsession.Settings{Tools: tool}}
	appendAt(t, s, c, comp)
	var got []string
	for _, f := range redact(t, testProfile(), s, nil).Findings {
		if f.Kind == FindingMemberName {
			got = append(got, fmt.Sprintf("%d %s", f.Position, f.At))
		}
	}
	if want := []string{"1 /tools_added/0", "1 /text", "3 /by", "4 /config/tools/0", "4 /config/text", "4 /request/config/tools/0"}; !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
}

// TestQuotedHashes: no original hash of any entry in a store is in a text of
// its redactions, whichever session quotes it, and what is written is the
// same on every run and whatever sessions were chosen: a judge's, and a fork
// of it, name the judged session's entry by its redaction; a session that
// quotes one it is not a judge or fork of, a child of a call among them, and
// one whose parent's entries hash over its own, have a placeholder.
func TestQuotedHashes(t *testing.T) {
	c := &clock{}
	st := agentsession.NewMemoryStore()
	under := func(id, parent string, spawned bool) *agentsession.Session {
		h := agentsession.Header{ID: id, CreatedAt: t0, ParentSession: parent}
		if spawned {
			h.SpawnedBy = "call-1"
		}
		return agentsession.New(h)
	}
	judged := newOriginal("orig-judged")
	entry := appendAt(t, judged, c, user("what is judged"))
	judge := under("orig-judge", judged.ID(), false)
	base := appendAt(t, judge, c, user("about "+entry+`, as {\"entry\":\"`+entry+`\"} or `+entry[len("sha256:"):]))
	fork := fork(t, judge, base, "orig-judge-fork")
	appendAt(t, fork, c, user("again "+entry+" after "+base))
	child := under("orig-child", judged.ID(), true)
	work := appendAt(t, child, c, user("asked in "+entry))
	back := under("orig-back", judged.ID(), false)
	merged := appendAt(t, back, c, user("from "+entry))
	took := user("took both")
	took.Parents = []agentsession.EntryRef{{Session: back.ID(), Entry: merged}, {Session: child.ID(), Entry: work}}
	appendAt(t, judged, c, took)
	other := newOriginal("orig-other")
	appendAt(t, other, c, user("pasted "+entry+" and "+base+", and a digest sha256:"+strings.Repeat("0", 64)))
	all := []*agentsession.Session{judged, judge, fork, child, back, other}
	load(t, st, all...)
	p := storeProfile()
	rep := redactStore(t, st, p, StoreOptions{})
	checkClean(t, st, rep)
	for _, r := range rep.Sessions {
		file := string(fileOf(t, read(t, st, r.Redaction)))
		for _, s := range all {
			for i, e := range agentsession.FileOrder(s) {
				if strings.Contains(file, e.Base().ID[len("sha256:"):]) {
					t.Errorf("the redaction of %s holds the hash of entry %d of %s", r.Original, i+1, s.ID())
				}
			}
		}
		if hasFinding := slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Kind == FindingForeignHash }); hasFinding {
			t.Errorf("%s: findings %+v, with every session given", r.Original, r.Findings)
		}
	}
	red := func(id string) *agentsession.Session { return read(t, st, redID(id)) }
	mine := agentsession.FileOrder(red(judged.ID()))[0].Base().ID
	for id, want := range map[string]string{
		judge.ID(): "about " + mine + `, as {\\\"entry\\\":\\\"` + mine + `\\\"} or ` + mine[len("sha256:"):],
		fork.ID():  "again [REDACTED hash#1] after " + agentsession.FileOrder(red(judge.ID()))[0].Base().ID,
		child.ID(): "asked in [REDACTED hash#1]", back.ID(): "from [REDACTED hash#1]",
		other.ID(): "pasted [REDACTED hash#1] and [REDACTED hash#2], and a digest sha256:0000",
	} {
		if file := string(fileOf(t, red(id))); !strings.Contains(file, want) {
			t.Errorf("%s lacks %s:\n%s", id, want, file)
		}
	}
	for _, r := range redactStore(t, st, p, StoreOptions{}).Sessions {
		if !r.UpToDate {
			t.Errorf("a second run of %s: %+v", r.Original, r)
		}
	}
	for _, s := range all {
		chosen := agentsession.NewMemoryStore()
		load(t, chosen, all...)
		redactStore(t, chosen, p, StoreOptions{Select: func(h agentsession.Header) bool { return h.ID == s.ID() }})
		if a, b := fileOf(t, read(t, chosen, redID(s.ID()))), fileOf(t, red(s.ID())); !bytes.Equal(a, b) {
			t.Errorf("%s chosen alone is written otherwise:\n%s\n---\n%s", s.ID(), a, b)
		}
	}
}
