package publish_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/agentredact"
	"github.com/ChristopherDavenport/agentredact/publish"
	"github.com/ChristopherDavenport/agentredact/review"
	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/openresponses"
)

// The second trial of the review: encodings, and sessions about each other.

var trialKey = func() agentredact.Key {
	k, err := agentredact.NewKey([]byte("agentredact-trial-test-key-not-a-secret"))
	if err != nil {
		panic(err)
	}
	return k
}()

func markerRules(t *testing.T) agentredact.StringRedactor {
	t.Helper()
	rules, err := agentredact.ParseRules(strings.NewReader("regex:MRK[A-Za-z0-9]+KRM==>[GONE]\n"))
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func bytesOf(t *testing.T, s *agentsession.Session) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := agentsession.Write(&buf, s); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func wrap(s string, n int, with string) string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	return strings.Join(append(out, s), with)
}

// TestBase64: a marker in data the format does not define is found in every
// encoding of base64, and nested; what decodes to no text goes whole, with a
// finding that holds no session, and a short one stays; and what only looks
// like base64 stays as it is.
func TestBase64(t *testing.T) {
	markers, tick = map[string]bool{}, 0
	const pad = "a line of text that is long enough to count, holding "
	std, raw, url, rawURL := base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding
	text := func(name string) []byte { return []byte(pad + mk(name) + " and more") }
	odd := func(name string) []byte { return []byte(pad + mk(name) + " ??>>~~ \xc3\xbf\xc3\xbe?>") }
	gz := func(b []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write(b)
		_ = w.Close()
		return buf.Bytes()
	}
	uneven := func(s string) string { return s[:20] + "\n" + s[20:50] + " " + s[50:] }
	var utf16 []byte
	for _, r := range string(text("UTF16")) {
		utf16 = append(utf16, byte(r), byte(r>>8))
	}
	const out = "[GONE]"
	found := map[string][2]string{ // written, and what it must decode to hold
		"STD": {std.EncodeToString(text("STD")), out}, "RAWSTD": {raw.EncodeToString([]byte(pad + mk("RAWSTD") + " x")), out},
		"URLSAFE": {url.EncodeToString(odd("URLSAFE")), out}, "RAWURL": {rawURL.EncodeToString([]byte(pad + mk("RAWURL") + " ??>>~~ \xc3\xbf x")), out},
		"WRAPPED": {wrap(std.EncodeToString(text("WRAPPED")), 76, "\n") + "\n", out}, "WRAPPEDCRLF": {wrap(std.EncodeToString(text("WRAPPEDCRLF")), 64, "\r\n"), out},
		"SPACED": {wrap(std.EncodeToString(text("SPACED")), 40, " "), out}, "SHORT": {std.EncodeToString([]byte(mk("SHORT"))), out},
		"UNEVEN": {uneven(std.EncodeToString(text("UNEVEN"))), out}, "ARMOUR": {"-----BEGIN DATA-----\n" + wrap(std.EncodeToString(text("ARMOUR")), 64, "\n") + "\n-----END DATA-----\n", out},
		"DATAURL": {"data:text/plain;base64," + std.EncodeToString(text("DATAURL")), out}, "PREFIXED": {"patch;base64," + std.EncodeToString(text("PREFIXED")), out},
		"DOUBLE": {std.EncodeToString([]byte(std.EncodeToString(text("DOUBLE")))), std.EncodeToString([]byte(pad + out + " and more"))},
	}
	opaque := map[string]string{"GZIP": std.EncodeToString(gz(text("GZIP"))), "NUL": std.EncodeToString([]byte(pad + mk("NUL") + "\x00tail")),
		"LATIN1": std.EncodeToString([]byte(pad + mk("LATIN1") + " caf\xe9")), "UTF16": std.EncodeToString(utf16), "PDF": "data:application/pdf;base64," + std.EncodeToString(append([]byte("%PDF-\xff"), text("PDF")...))}
	kept := map[string]string{"prose": "the quick brown fox jumps over the lazy dog and then it goes on running for a while longer",
		"short": std.EncodeToString([]byte("\xff\xfe\x00 nine bytes")), "words": std.EncodeToString([]byte("text no rule matches, and so written as it came")), "git": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		"path": "/home/fakeuser/coding/golang/transparentai/worktrees/agentredact/publish/trialfile", "snake": "this_is_a_very_long_snake_case_identifier_name_for_some_tool_or_test_case_x",
		"hex": strings.Repeat("0123456789abcdef", 5), "HEX": strings.Repeat("0123456789ABCDEF", 5), "mixed hex": strings.Repeat("0123456789abcDEF", 5),
		// What the README says is not reached: another prefix, and a short piece.
		"prefixed": "patch:" + std.EncodeToString(text("PREFIX")), "short piece": "QUJD " + std.EncodeToString(text("PIECE"))}
	data := map[string]string{}
	for n, v := range found {
		data[n] = v[0]
	}
	for _, m := range []map[string]string{opaque, kept} {
		for n, v := range m {
			data[n] = v
		}
	}
	enc, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	s := agentsession.New(agentsession.Header{ID: "native-b64-0001", CreatedAt: t0, Extra: map[string]json.RawMessage{"fake:hdr": json.RawMessage(`{"p":"` + std.EncodeToString(text("HDR")) + `"}`)}})
	app(t, s, agentsession.NewItemEntry(openresponses.UserText("hello")))
	app(t, s, &agentsession.CustomEntry{NS: "fake:snap", Data: enc})
	oc := agentsession.NewOutcomeEntry("k", "")
	oc.Details = json.RawMessage(`{"p":"` + std.EncodeToString(text("OUTCOME")) + `"}`)
	app(t, s, oc)
	info := &agentsession.InfoEntry{Name: "n", EntryBase: agentsession.EntryBase{Unknown: map[string]json.RawMessage{"fake:member": json.RawMessage(`"` + std.EncodeToString(text("MEMBER")) + `"`)}}}
	app(t, s, info)
	res, err := agentredact.Redact(agentredact.Profile{Name: "b64@1", Strings: []agentredact.StringRedactor{markerRules(t)}}, trialKey, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(agentsession.FileOrder(res.Session)[1].(*agentsession.CustomEntry).Data, &got); err != nil {
		t.Fatal(err)
	}
	for n, v := range found {
		body := got[n][strings.Index(got[n], ",")+1:]
		dec, err := raw.DecodeString(strings.NewReplacer("-", "+", "_", "/", "=", "", " ", "", "\n", "", "\r", "").Replace(body))
		if err != nil || !strings.Contains(string(dec), v[1]) || strings.Contains(string(dec), "MRK") {
			t.Errorf("%s: written %q, which decodes to %q, %v", n, got[n], dec, err)
		}
	}
	for n := range opaque {
		if !strings.HasPrefix(got[n], "[REDACTED data#") {
			t.Errorf("%s: written %q, want a placeholder", n, got[n])
		}
	}
	for n, v := range kept {
		if got[n] != v {
			t.Errorf("%s: written %q, want it as it was", n, got[n])
		}
	}
	file := string(bytesOf(t, res.Session))
	for _, n := range []string{"HDR", "OUTCOME", "MEMBER"} {
		if strings.Contains(file, std.EncodeToString([]byte(pad+"MRK"+n+"KRM and more"))) {
			t.Errorf("%s is kept", n)
		}
	}
	n := 0
	for _, f := range res.Findings {
		switch {
		case f.Kind == agentredact.FindingEncodedData:
			n++
		case f.Kind == agentredact.FindingInlineMedia && f.At == "/data/DATAURL": // as any data URL that is no image's
		default:
			t.Errorf("finding %+v", f)
		}
	}
	if n != len(opaque) || !(agentredact.SessionReport{Findings: slices.DeleteFunc(res.Findings, func(f agentredact.Finding) bool { return f.Kind == agentredact.FindingInlineMedia })}).Publishable() {
		t.Errorf("%d findings of encoded data, want %d that hold nothing", n, len(opaque))
	}
}

const (
	oID = "native-origin-1001"
	fID = "native-fork-1002"
	jID = "native-judgeown-1003"
)

// world is a session, a fork of it and a judge's session of it, each quoting
// the others' entries in text and data, and what the first gains later.
type world struct {
	early   []*agentsession.Session // origin short, fork, judge
	late    []agentsession.Entry    // appended to the origin afterwards
	needles map[string]string
}

// b64 is a marker in a patch's encoding.
func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte("a line of text long enough to count, holding " + s + " and more"))
}

func buildWorld(t *testing.T) *world {
	markers, tick = map[string]bool{}, 0
	w := &world{needles: map[string]string{}}
	hashOf := func(s string) string { return agentsession.HashText(s) }
	memo := hashOf("a memory")
	w.needles[strings.TrimPrefix(memo, "sha256:")] = "content hash (memory)"

	o := agentsession.New(agentsession.Header{ID: oID, CreatedAt: t0})
	first := app(t, o, agentsession.NewItemEntry(openresponses.UserText("origin first "+mk("OFIRST"))))
	ids := respondWith(t, o, "o-resp-1", agentsession.NewItemEntry(&openresponses.FunctionCall{CallID: "call-o", Name: "tool", Arguments: `{"p":"` + mk("OCALLARGS") + `"}`}))
	callEntry := ids[0]
	app(t, o, agentsession.NewItemEntry(openresponses.NewFunctionCallOutput("call-o", "out "+mk("OOUT"))))
	app(t, o, &agentsession.CustomEntry{NS: "fake:rec", Data: json.RawMessage(
		`{"about":"` + first + `","mem":"` + memo + `","patch":"` + b64(mk("OB64")) + `","who":{"session":"` + fID + `","call":"x"}}`)})
	base := respondWith(t, o, "o-resp-2", agentsession.NewItemEntry(openresponses.AssistantText("origin says "+mk("OASST"))))[1]

	f, err := agentsession.Fork(o, base, agentsession.Header{ID: fID, CreatedAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	fOwn := app(t, f, agentsession.NewItemEntry(openresponses.UserText("fork first "+mk("FFIRST"))))
	app(t, f, &agentsession.CustomEntry{NS: "fake:rec", Data: json.RawMessage(
		`{"prefix":"` + first + `","prefixcall":"` + callEntry + `","own":"` + fOwn + `","mem":"` + memo + `","other":"` + hashOf("fork only") + `","patch":"` + b64(mk("FB64")) + `","from":{"session":"` + oID + `","entry":"` + first + `"}}`)})
	ev := agentsession.NewItemEntry(itemOf(t, `{"type":"agenttool:event","id":"e1","name":"n","data":{"session":"`+oID+`","entry":"`+callEntry+`","text":"`+mk("FEV")+`"}}`))
	app(t, f, ev)
	respondWith(t, f, "f-resp-1", agentsession.NewItemEntry(openresponses.AssistantText("fork says "+mk("FASST"))))
	w.needles[strings.TrimPrefix(hashOf("fork only"), "sha256:")] = "content hash (fork only)"

	// The judge's own session: what it was shown is text.
	j := agentsession.New(agentsession.Header{ID: jID, CreatedAt: t0, ParentSession: oID})
	view := `{"session":"` + oID + `","at":"` + callEntry + `","intent":[{"entry":"` + first + `","text":"origin first ` + mk("JVIEWTEXT") + `"}],"proposed":{"entry":"` + callEntry + `","args":{"p":"` + mk("JVIEWARGS") + `"}}}`
	viewHash := strings.TrimPrefix(hashOf(view), "sha256:")
	w.needles[viewHash] = "view_hash"
	app(t, j, agentsession.NewItemEntry(openresponses.UserText("Judge this view:\n"+view)))
	respondWith(t, j, "j-resp-1", agentsession.NewItemEntry(openresponses.AssistantText(`{"verdict":"allow","reason":"`+mk("JREASON")+` about entry `+callEntry+`"}`)))
	app(t, j, &agentsession.CustomEntry{NS: "agentmonitor:assessment", Data: json.RawMessage(
		`{"session":"` + oID + `","entry":"` + callEntry + `","call":"call-o","view_hash":"` + viewHash + `","assessment":{"reason":"` + mk("JASSESS") + `"},"millis":2}`)})

	w.early = []*agentsession.Session{o, f, j}
	for _, s := range w.early {
		for i, e := range agentsession.FileOrder(s) {
			w.needles[strings.TrimPrefix(e.Base().ID, "sha256:")] = "orig entry hash " + s.ID() + "#" + strconv.Itoa(i+1) + " " + e.EntryType()
		}
	}
	for _, id := range []string{oID, fID, jID} {
		w.needles[id] = "native session id"
	}
	// what the origin gains later
	late1 := agentsession.NewItemEntry(openresponses.UserText("origin later " + mk("OLATER")))
	late2 := &agentsession.CustomEntry{NS: "fake:rec", Data: json.RawMessage(
		`{"about":"` + first + `","base":"` + base + `","mem":"` + memo + `","new":"` + hashOf("late only") + `","patch":"` + b64(mk("OLATEB64")) + `","j":{"session":"` + jID + `","entry":"` + hashOf("x") + `"}}`)}
	w.needles[strings.TrimPrefix(hashOf("late only"), "sha256:")] = "content hash (late only)"
	w.late = []agentsession.Entry{late1, late2}
	return w
}

// TestForkResumeJudge: a session, a fork of it and a judge's session of it,
// redacted, grown and redacted again, are what a fresh redaction writes; no
// original hash or native ID of any is in what is published, nor in what the
// review's model reads, in a text or in data; and the judge's session is
// written alike in a store without the one it judged.
func TestForkResumeJudge(t *testing.T) {
	ctx := context.Background()
	call := func(c *agentredact.EntryContext, _ agentsession.Entry) bool {
		it, ok := c.Entry().(*agentsession.ItemEntry)
		return ok && it.Item.ItemType() == openresponses.ItemTypeFunctionCall
	}
	for _, p := range []agentredact.Profile{
		{Name: "fr-rules@1", Strings: []agentredact.StringRedactor{markerRules(t)}},
		{Name: "fr-none@1"},
		{Name: "fr-leave@1", Entries: []agentredact.EntryRedactor{agentredact.LeaveOut(call)}},
		{Name: "fr-block@1", Entries: []agentredact.EntryRedactor{agentredact.BlockOut(call)}},
	} {
		t.Run(p.Name, func(t *testing.T) {
			w := buildWorld(t)
			pass := func(st agentsession.Store) *agentredact.StoreReport {
				t.Helper()
				rep, err := agentredact.RedactStore(ctx, st, p, trialKey, agentredact.StoreOptions{AcceptFindings: []agentredact.FindingKind{agentredact.FindingRestates}})
				if err != nil {
					t.Fatal(err)
				}
				return rep
			}
			load := func(st *agentsession.MemoryStore, s *agentsession.Session) {
				t.Helper()
				if _, err := st.Import(ctx, bytes.NewReader(bytesOf(t, s)), true); err != nil {
					t.Fatal(err)
				}
			}
			resumed, fresh := agentsession.NewMemoryStore(), agentsession.NewMemoryStore()
			for _, s := range w.early {
				load(resumed, s)
			}
			pass(resumed)
			for _, e := range w.late {
				e.Base().Timestamp = t0.Add(time.Hour)
				if _, err := resumed.Append(ctx, oID, e); err != nil {
					t.Fatal(err)
				}
			}
			rep := pass(resumed)
			for _, id := range []string{oID, fID, jID} {
				s, err := resumed.Read(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				load(fresh, s)
			}
			pass(fresh)
			target := agentsession.NewMemoryStore(agentsession.MemoryRedactedOnly())
			res, err := publish.Publish(ctx, resumed, target, publish.Options{Profile: p.Name, Report: rep, Unjudged: true})
			if err != nil || len(res.Published) != 3 {
				t.Fatalf("published %+v, %v", res, err)
			}
			gone := w.needles
			for m := range markers {
				if strings.HasPrefix(p.Name, "fr-rules") || len(p.Entries) > 0 && slices.Contains([]string{"MRKOCALLARGSKRM", "MRKOOUTKRM"}, m) {
					gone[m] = m
				}
			}
			for _, sr := range rep.Sessions {
				a, err := target.Read(ctx, sr.Redaction)
				if err != nil {
					t.Fatal(err)
				}
				b, err := fresh.Read(ctx, sr.Redaction)
				if err != nil {
					t.Fatal(err)
				}
				file := bytesOf(t, a)
				if !bytes.Equal(file, bytesOf(t, b)) {
					t.Errorf("the resumed redaction of %s is not a fresh one's", sr.Original)
				}
				var saw recording
				if _, err := (review.Reviewer{Model: &saw, ModelName: "fake", MaxTokens: 1 << 20}).Review(ctx, a); err != nil {
					t.Fatal(err)
				}
				for s, what := range gone {
					if bytes.Contains(file, []byte(s)) {
						t.Errorf("the redaction of %s holds %s", sr.Original, what)
					}
					if bytes.Contains(saw, []byte(s)) {
						t.Errorf("the review of %s is sent %s", sr.Original, what)
					}
				}
				for _, e := range a.Entries() {
					if r, ok := e.(*agentsession.ResponseEntry); ok && a.Verify(r.ID) != nil {
						t.Errorf("%s: %v", sr.Original, a.Verify(r.ID))
					}
				}
			}
			alone := agentsession.NewMemoryStore()
			load(alone, w.early[2])
			if held := pass(alone).Sessions[0]; !held.Publishable() {
				t.Errorf("a judge's session alone: %+v", held)
			}
			id := agentredact.RedactedID(trialKey, jID, p.Name)
			a, err := alone.Read(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			b, err := target.Read(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(bytesOf(t, a), bytesOf(t, b)) || !bytes.Contains(bytesOf(t, a), []byte("about entry [REDACTED hash#")) {
				t.Errorf("the judge's session alone:\n%s\nand beside the one it judged:\n%s", bytesOf(t, a), bytesOf(t, b))
			}
		})
	}
}

// quoting is a session under parent whose text quotes entries of another.
func quoting(t *testing.T, id, parent, spawnedBy string, quote ...string) *agentsession.Session {
	t.Helper()
	s := agentsession.New(agentsession.Header{ID: id, CreatedAt: t0, ParentSession: parent, SpawnedBy: spawnedBy})
	app(t, s, agentsession.NewItemEntry(openresponses.UserText("at "+strings.Join(quote, " and "))))
	return s
}

// TestOrder: what is written of a session is the same whichever others the
// store holds, in whatever order they come and whichever are chosen, and no
// pass fails: a judge's session, one that quotes another it does not name, a
// child of a call, and a judged session that converges its judge's.
func TestOrder(t *testing.T) {
	ctx, p := context.Background(), agentredact.Profile{Name: "order@1"}
	markers, tick = map[string]bool{}, 0
	o := agentsession.New(agentsession.Header{ID: "native-o-2001", CreatedAt: t0})
	e1 := app(t, o, agentsession.NewItemEntry(openresponses.UserText("o one")))
	e2 := respondWith(t, o, "o-r1", agentsession.NewItemEntry(openresponses.AssistantText("o two")))[0]
	j := quoting(t, "native-j-2002", o.ID(), "", e1, e2)
	conv := agentsession.NewItemEntry(openresponses.UserText("o converges the judge"))
	conv.Parents = []agentsession.EntryRef{{Session: j.ID(), Entry: j.Leaf()}}
	app(t, o, conv)
	all := []*agentsession.Session{o, j, quoting(t, "native-q-2004", "", "", e1), quoting(t, "native-c-2008", o.ID(), "call-x", e1)}
	var want map[string][]byte
	for _, order := range [][]int{{0, 1, 2, 3}, {1, 2, 3, 0}, {3, 0, 2, 1}, {2, 1, 0, 3}} {
		st := agentsession.NewMemoryStore()
		pass := func(o agentredact.StoreOptions) {
			t.Helper()
			if _, err := agentredact.RedactStore(ctx, st, p, trialKey, o); err != nil {
				t.Fatalf("order %v: %v", order, err)
			}
		}
		for _, i := range order {
			if _, err := st.Import(ctx, bytes.NewReader(bytesOf(t, all[i])), true); err != nil {
				t.Fatal(err)
			}
			pass(agentredact.StoreOptions{Select: func(h agentsession.Header) bool { return h.ID == all[i].ID() }})
			pass(agentredact.StoreOptions{})
		}
		got := map[string][]byte{}
		for _, s := range all {
			red, err := st.Read(ctx, agentredact.RedactedID(trialKey, s.ID(), p.Name))
			if err != nil {
				t.Fatalf("order %v: %s: %v", order, s.ID(), err)
			}
			got[s.ID()] = bytesOf(t, red)
			if want != nil && !bytes.Equal(got[s.ID()], want[s.ID()]) {
				t.Errorf("order %v: %s is written otherwise:\n%s\n---\n%s", order, s.ID(), got[s.ID()], want[s.ID()])
			}
		}
		want = got
	}
	// Only a judge's is known to be about another: in the other two a hash
	// is content, and the README says what it can be.
	for i, holds := range []bool{false, false, true, true} {
		if file := want[all[i].ID()]; bytes.Contains(file, []byte(e1[len("sha256:"):])) != holds {
			t.Errorf("%s holds the original hash: %v, want %v", all[i].ID(), !holds, holds)
		}
	}
}

// growing is a store that grows while a pass reads it.
type growing struct {
	*agentsession.MemoryStore
	once func()
}

func (g *growing) Import(ctx context.Context, r io.Reader, asRecord bool) (*agentsession.Session, error) {
	s, err := g.MemoryStore.Import(ctx, r, asRecord)
	if f := g.once; f != nil {
		g.once = nil
		f()
	}
	return s, err
}

// TestGrowsWhileRead: once the first redaction of a pass is written, the
// judged session gains an entry and its judge's quotes it: no pass writes the
// original hash or fails, and the store ends as a fresh one's.
func TestGrowsWhileRead(t *testing.T) {
	ctx, p := context.Background(), agentredact.Profile{Name: "grow@1"}
	markers, tick = map[string]bool{}, 0
	o := agentsession.New(agentsession.Header{ID: "native-o-3001", CreatedAt: t0})
	e1 := app(t, o, agentsession.NewItemEntry(openresponses.UserText("o one")))
	j := quoting(t, "native-j-3002", o.ID(), "", e1)
	st := &growing{MemoryStore: agentsession.NewMemoryStore()}
	for _, s := range []*agentsession.Session{o, j} {
		if _, err := st.Import(ctx, bytes.NewReader(bytesOf(t, s)), true); err != nil {
			t.Fatal(err)
		}
	}
	gone := []string{e1}
	st.once = func() {
		for i, id := range []string{o.ID(), j.ID()} {
			e := agentsession.NewItemEntry(openresponses.UserText("written while the pass runs, after " + gone[i]))
			e.Timestamp = t0.Add(time.Duration(500+i) * time.Second)
			added, err := st.MemoryStore.Append(ctx, id, e)
			if err != nil {
				t.Fatal(err)
			}
			gone = append(gone, added)
		}
	}
	pass := func(st agentsession.Store) {
		t.Helper()
		if _, err := agentredact.RedactStore(ctx, st, p, trialKey, agentredact.StoreOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	file := func(st agentsession.Reader, id string) []byte {
		t.Helper()
		s, err := st.Read(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return bytesOf(t, s)
	}
	reds := []string{agentredact.RedactedID(trialKey, o.ID(), p.Name), agentredact.RedactedID(trialKey, j.ID(), p.Name)}
	for i := range 3 {
		pass(st)
		for _, id := range reds {
			for _, h := range gone {
				if bytes.Contains(file(st, id), []byte(h[len("sha256:"):])) {
					t.Errorf("pass %d: %s holds an original hash", i+1, id)
				}
			}
		}
	}
	fresh := agentsession.NewMemoryStore()
	for _, id := range []string{o.ID(), j.ID()} {
		if _, err := fresh.Import(ctx, bytes.NewReader(file(st, id)), true); err != nil {
			t.Fatal(err)
		}
	}
	pass(fresh)
	for _, id := range reds {
		if !bytes.Equal(file(st, id), file(fresh, id)) {
			t.Errorf("%s is not what a fresh pass writes", id)
		}
	}
}

// recording is a review's model that keeps what it was sent.
type recording []byte

func (r *recording) Create(_ context.Context, req openresponses.Request) (*openresponses.Response, error) {
	data, err := json.Marshal(req)
	*r = append(*r, data...)
	return &openresponses.Response{Status: openresponses.ResponseStatusCompleted, Output: openresponses.Items{openresponses.AssistantText(`{"flags":[]}`)}}, err
}
