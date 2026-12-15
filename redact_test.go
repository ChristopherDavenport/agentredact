package agentredact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/openresponses"
)

// Every value planted here is synthetic: obviously fake keys and
// passwords, the home of a user called example, and an image whose
// bytes are a marker.
const (
	fakePassword = "hunter2-fake-password"
	fakeKey      = "sk-test-0000000000000000000000000000"
	fakeHome     = "/home/example"
	fakeRevision = "0000000000000000000000000000000000fake01"
	fakeHost     = "build-host.example.invalid"
	fakeTool     = "9.9.9-fake"
)

// fakeImage is a data URL whose payload decodes to a marker.
var fakeImage = "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("FAKE-IMAGE-BYTES-0001"))

// planted are the strings no redaction may keep.
var planted = []string{fakePassword, fakeKey, fakeHome, "example/", fakeRevision, fakeHost, fakeTool, fakeImage[len("data:image/png;base64,"):]}

func testProfile() Profile {
	return Profile{
		Name:    "test.default@1",
		Strings: []StringRedactor{Secrets(fakePassword), HomePaths(fakeHome), DefaultPatterns()},
		Entries: []EntryRedactor{Environment(), Images(DefaultImagePlaceholder)},
	}
}

// testKey is the redaction key every test redacts under: synthetic,
// and spelled so no one takes it for a secret.
var testKey = mustKey("agentredact-test-key-not-a-secret-0000")

func mustKey(s string) Key {
	k, err := NewKey([]byte(s))
	if err != nil {
		panic(err)
	}
	return k
}

// redIDOf is the ID of the redaction of the native session id under
// profile and testKey, which every reference to id is re-pointed to.
func redIDOf(id, profile string) string { return RedactedID(testKey, id, profile) }

// pseudonymOf is the pseudonym of the native session id under profile
// and testKey, which redacted_from names it by.
func pseudonymOf(id, profile string) string {
	ps, err := agentsession.Pseudonym(keyBytes(testKey), id, profile)
	if err != nil {
		panic(err)
	}
	return ps
}

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// clock gives each entry its own timestamp, a second apart, so a case
// is the same on every run.
type clock struct{ n int }

func (c *clock) next() time.Time { c.n++; return t0.Add(time.Duration(c.n) * time.Second) }

func appendAt(t *testing.T, s *agentsession.Session, c *clock, e agentsession.Entry) string {
	t.Helper()
	e.Base().Timestamp = c.next()
	id, err := s.Append(e)
	if err != nil {
		t.Fatalf("append %s: %v", e.EntryType(), err)
	}
	return id
}

func user(text string) *agentsession.ItemEntry {
	return agentsession.NewItemEntry(openresponses.UserText(text))
}

// turn appends an assistant reply and its response, with a request
// hash that verifies in the original.
func turn(t *testing.T, s *agentsession.Session, c *clock, respID, text string) string {
	t.Helper()
	reply := agentsession.NewItemEntry(openresponses.AssistantText(text))
	reply.ResponseID = respID
	appendAt(t, s, c, reply)
	resp := &agentsession.ResponseEntry{ResponseID: respID, Status: openresponses.ResponseStatusCompleted, RequestHash: "sha256:to-compute"}
	if err := s.SetRequestHash(resp); err != nil {
		t.Fatal(err)
	}
	id := appendAt(t, s, c, resp)
	if err := s.Verify(id); err != nil {
		t.Fatalf("the original's response does not verify: %v", err)
	}
	return id
}

func newOriginal(id string) *agentsession.Session {
	return agentsession.New(agentsession.Header{
		ID:        id,
		CreatedAt: t0,
		CWD:       fakeHome + "/project",
		Harness:   &agentsession.Harness{Name: "fake-harness", Version: "1.0"},
		Extra:     map[string]json.RawMessage{"fake:note": json.RawMessage(`{"where":"` + fakeHome + `/notes","n":1}`)},
	})
}

// plainOriginal is a session holding the secrets on two branches, an
// env entry, a label naming an entry, and responses that verify.
func plainOriginal(t *testing.T, c *clock) *agentsession.Session {
	t.Helper()
	s := newOriginal("orig-plain")
	env := agentsession.NewEnvEntry(fakeHome + "/project")
	env.VCS = &agentsession.VCS{System: "git", Revision: fakeRevision, Dirty: true}
	env.AddRead(fakeHome+"/project/main.go", agentsession.HashText("fake file"))
	env.AddTool("go", fakeTool)
	ws := env.SetWorkspace(agentsession.WorkspaceContainer, "registry.example.invalid/fake@sha256:00")
	if err := ws.SetMember("host", fakeHost); err != nil {
		t.Fatal(err)
	}
	appendAt(t, s, c, env)
	root := appendAt(t, s, c, user("my password is "+fakePassword+" and my key is "+fakeKey))
	turn(t, s, c, "resp-1", "noted, I will not repeat "+fakeKey+" from "+fakeHome+"/project")
	appendAt(t, s, c, user("read "+fakeHome+"/project/main.go"))
	turn(t, s, c, "resp-2", "done")
	other := user("forget " + fakePassword)
	other.Parent = root
	b := appendAt(t, s, c, other)
	appendAt(t, s, c, agentsession.NewLabelEntry(b, "kept "+fakePassword))
	return s
}

// compactionOriginal is plainOriginal folded by a compaction whose
// summary holds a secret, with a turn after it.
func compactionOriginal(t *testing.T, c *clock) *agentsession.Session {
	t.Helper()
	s := newOriginal("orig-compaction")
	appendAt(t, s, c, user("first "+fakePassword))
	turn(t, s, c, "resp-1", "ok "+fakeKey)
	kept := appendAt(t, s, c, user("second, in "+fakeHome))
	turn(t, s, c, "resp-2", "ok")
	comp, err := s.Compact(kept, openresponses.UserText("summary: the password was "+fakePassword))
	if err != nil {
		t.Fatal(err)
	}
	appendAt(t, s, c, comp)
	appendAt(t, s, c, user("after the fold, "+fakeKey))
	turn(t, s, c, "resp-3", "fine")
	return s
}

// partsOriginal sets instructions from parts holding secrets, then a
// delta that names unchanged parts by hash, with a turn under each.
func partsOriginal(t *testing.T, c *clock) *agentsession.Session {
	t.Helper()
	s := newOriginal("orig-parts")
	parts := []agentsession.InstructionPart{
		{ID: "base", Text: "You work in " + fakeHome + "/project."},
		{ID: "keys", Text: "Never print " + fakeKey + "."},
	}
	cfg := agentsession.Settings{}.InstructionsDelta(parts)
	cfg.Model = "fake-model"
	appendAt(t, s, c, cfg)
	appendAt(t, s, c, user("hello"))
	turn(t, s, c, "resp-1", "hi")
	ctx, err := s.Context()
	if err != nil {
		t.Fatal(err)
	}
	// Reordered, so the unchanged parts are named by the hash of their
	// text, which the first config entry holds.
	parts = []agentsession.InstructionPart{parts[1], {ID: "extra", Text: "The password is " + fakePassword + "."}, parts[0]}
	delta := ctx.Settings.InstructionsDelta(parts)
	if delta == nil || delta.InstructionsParts[0].Hash == "" || delta.InstructionsParts[2].Hash == "" {
		t.Fatalf("the delta does not name parts by hash: %+v", delta)
	}
	appendAt(t, s, c, delta)
	appendAt(t, s, c, user("again"))
	turn(t, s, c, "resp-2", "hi again")
	return s
}

// wantInstructions checks that the redacted session's instructions at
// its leaf resolve, every part, to the rewritten texts.
func wantInstructions(t *testing.T, red *agentsession.Session, want string) {
	t.Helper()
	ctx, err := red.Context()
	if err != nil {
		t.Fatal(err)
	}
	if got := ctx.Settings.Instructions; got != want {
		t.Errorf("instructions %q, want %q", got, want)
	}
}

const partsRedacted = "Never print [REDACTED openai_key#1].\n\nThe password is [REDACTED#1].\n\nYou work in ~/project."

// TestRedactPartsByHash: parts named by hash resolve to the rewritten
// texts, in a fresh redaction and in one resumed past the entry that
// holds them, which only works when the Rewriter met that entry again.
func TestRedactPartsByHash(t *testing.T) {
	want := partsRedacted
	c := &clock{}
	orig := partsOriginal(t, c)
	p := testProfile()
	wantInstructions(t, redact(t, p, orig, nil).Session, want)

	// Redact only up to the first config entry's turn, then resume past
	// the delta that names its parts by hash.
	s := newOriginal("orig-parts")
	parts := []agentsession.InstructionPart{
		{ID: "base", Text: "You work in " + fakeHome + "/project."},
		{ID: "keys", Text: "Never print " + fakeKey + "."},
	}
	cfg := agentsession.Settings{}.InstructionsDelta(parts)
	c = &clock{}
	appendAt(t, s, c, cfg)
	appendAt(t, s, c, user("hello"))
	turn(t, s, c, "resp-1", "hi")
	first := redact(t, p, s, nil)
	ctx, err := s.Context()
	if err != nil {
		t.Fatal(err)
	}
	parts = []agentsession.InstructionPart{parts[1], {ID: "extra", Text: "The password is " + fakePassword + "."}, parts[0]}
	appendAt(t, s, c, ctx.Settings.InstructionsDelta(parts))
	appendAt(t, s, c, user("again"))
	turn(t, s, c, "resp-2", "hi again")
	resumed := redact(t, p, s, first.Session)
	wantInstructions(t, resumed.Session, want)
	if a, b := fileOf(t, resumed.Session), fileOf(t, redact(t, p, s, nil).Session); !bytes.Equal(a, b) {
		t.Errorf("the resumed redaction differs from a fresh one:\n%s\n---\n%s", a, b)
	}
}

// imageOriginal holds an inline image beside text holding a secret.
func imageOriginal(t *testing.T, c *clock) *agentsession.Session {
	t.Helper()
	s := newOriginal("orig-image")
	msg := openresponses.UserMessage(
		&openresponses.InputText{Text: "look at this, " + fakePassword},
		&openresponses.InputImage{ImageURL: fakeImage, Detail: openresponses.ImageDetailHigh},
	)
	appendAt(t, s, c, agentsession.NewItemEntry(msg))
	turn(t, s, c, "resp-1", "I see an image")
	return s
}

// forkOriginal is a fork of plainOriginal at its first response, grown
// with a turn of its own.
func forkOriginal(t *testing.T, c *clock) *agentsession.Session {
	t.Helper()
	origin := plainOriginal(t, c)
	var at string
	for _, e := range origin.Entries() {
		if r, ok := e.(*agentsession.ResponseEntry); ok && r.ResponseID == "resp-1" {
			at = r.ID
		}
	}
	f, err := agentsession.Fork(origin, at, agentsession.Header{ID: "orig-fork", CreatedAt: t0, CWD: fakeHome})
	if err != nil {
		t.Fatal(err)
	}
	appendAt(t, f, c, user("on the fork, "+fakeKey))
	turn(t, f, c, "resp-f", "forked")
	return f
}

// twoRootsOriginal holds two trees, each with a turn whose response
// verifies; the leaf ends on the second.
func twoRootsOriginal(t *testing.T, c *clock) *agentsession.Session {
	t.Helper()
	s := newOriginal("orig-two-roots")
	appendAt(t, s, c, user("first tree, "+fakePassword))
	turn(t, s, c, "resp-1", "one "+fakeKey)
	s.ResetLeaf()
	appendAt(t, s, c, user("second tree, in "+fakeHome))
	turn(t, s, c, "resp-2", "two")
	if roots := s.Roots(); len(roots) != 2 {
		t.Fatalf("%d roots, want 2", len(roots))
	}
	return s
}

// rootResponseOriginal holds a response with no parent, after another
// tree, whose request hash verifies.
func rootResponseOriginal(t *testing.T, c *clock) *agentsession.Session {
	t.Helper()
	s := newOriginal("orig-root-response")
	appendAt(t, s, c, user("a tree first, "+fakePassword))
	turn(t, s, c, "resp-1", "one")
	s.ResetLeaf()
	resp := &agentsession.ResponseEntry{ResponseID: "resp-root", Status: openresponses.ResponseStatusCompleted, RequestHash: "sha256:to-compute"}
	if err := s.SetRequestHash(resp); err != nil {
		t.Fatal(err)
	}
	id := appendAt(t, s, c, resp)
	if e, _ := s.Entry(id); e.Base().Parent != "" {
		t.Fatal("the response is not a root")
	}
	if err := s.Verify(id); err != nil {
		t.Fatalf("the root response does not verify: %v", err)
	}
	return s
}

func fileOf(t *testing.T, s *agentsession.Session) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := agentsession.Write(&buf, s); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func redact(t *testing.T, p Profile, orig, existing *agentsession.Session) *Result {
	t.Helper()
	res, err := Redact(p, testKey, orig, existing)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	return res
}

// checkRedaction holds a fresh redaction of orig to every rule: no
// planted value in its bytes, each entry redacted [n] in file order,
// every response verifying, the header linked, the file reading back,
// and a second run writing the same bytes.
func checkRedaction(t *testing.T, p Profile, orig *agentsession.Session, res *Result) {
	t.Helper()
	red := res.Session
	file := fileOf(t, red)
	for _, v := range planted {
		if bytes.Contains(file, []byte(v)) {
			t.Errorf("the redaction kept %q:\n%s", v, file)
		}
	}
	h := red.Header()
	oh := orig.Header()
	if !h.Redacted || h.RedactedFrom == nil || h.RedactedFrom.Session != pseudonymOf(oh.ID, p.Name) || h.RedactedFrom.Profile != p.Name {
		t.Errorf("header redacted %v, redacted_from %+v", h.Redacted, h.RedactedFrom)
	}
	if want := redIDOf(oh.ID, p.Name); h.ID != want {
		t.Errorf("ID %s, want %s", h.ID, want)
	}
	if h.Base != "" {
		t.Errorf("base %s, want none", h.Base)
	}
	order := agentsession.FileOrder(red)
	if len(order) != len(agentsession.FileOrder(orig)) {
		t.Errorf("%d entries, the original %d", len(order), len(agentsession.FileOrder(orig)))
	}
	if len(res.Entries) != len(order) {
		t.Errorf("Result.Entries holds %d, the session %d", len(res.Entries), len(order))
	}
	for i, e := range order {
		spans, ok := agentsession.RedactedOf(e)
		if want := []agentsession.Span{{From: i + 1, To: i + 1}}; !ok || !reflect.DeepEqual(spans, want) {
			t.Errorf("entry %d (%s) redacted %v %v, want %v", i+1, e.EntryType(), spans, ok, want)
		}
	}
	back, err := agentsession.Read(bytes.NewReader(file))
	if err != nil {
		t.Fatalf("the redacted file does not read: %v\n%s", err, file)
	}
	verified := 0
	for _, e := range back.Entries() {
		r, ok := e.(*agentsession.ResponseEntry)
		if !ok || r.RequestHash == "" {
			continue
		}
		verified++
		if err := back.Verify(r.ID); err != nil {
			t.Errorf("response %s does not verify: %v", r.ResponseID, err)
		}
	}
	if verified == 0 {
		t.Error("no response with a request_hash; the case proves nothing")
	}
	again := redact(t, p, orig, nil)
	if !bytes.Equal(fileOf(t, again.Session), file) {
		t.Errorf("a second run wrote other bytes:\n%s\n---\n%s", file, fileOf(t, again.Session))
	}
}

func TestRedact(t *testing.T) {
	for _, tt := range []struct {
		name  string
		build func(*testing.T, *clock) *agentsession.Session
	}{
		{"plain", plainOriginal},
		{"compaction", compactionOriginal},
		{"instruction parts", partsOriginal},
		{"inline image", imageOriginal},
		{"fork", forkOriginal},
		{"two roots", twoRootsOriginal},
		{"root response", rootResponseOriginal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			orig := tt.build(t, &clock{})
			p := testProfile()
			res := redact(t, p, orig, nil)
			checkRedaction(t, p, orig, res)
			if len(res.Findings) != 0 {
				t.Errorf("findings %+v", res.Findings)
			}
			if ps := orig.Header().ParentSession; ps != "" {
				if got := res.Session.Header().ParentSession; got != redIDOf(ps, p.Name) {
					t.Errorf("parent_session %q, want the derived redaction of %s", got, ps)
				}
			}
		})
	}
}

// TestRedactResume grows each original after it was redacted: the
// resumed redaction appends only the new entries and equals a fresh
// redaction of the grown original byte for byte.
func TestRedactResume(t *testing.T) {
	for _, tt := range []struct {
		name  string
		build func(*testing.T, *clock) *agentsession.Session
	}{
		{"plain", plainOriginal},
		{"compaction", compactionOriginal},
		{"instruction parts", partsOriginal},
		{"fork", forkOriginal},
		{"two roots", twoRootsOriginal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{}
			orig := tt.build(t, c)
			p := testProfile()
			first := redact(t, p, orig, nil)
			before := first.Session.Len()

			// Nothing new: nothing written.
			if again := redact(t, p, orig, first.Session); len(again.Entries) != 0 {
				t.Fatalf("resuming an up-to-date redaction wrote %d entries", len(again.Entries))
			}

			appendAt(t, orig, c, user("later, "+fakePassword+" in "+fakeHome))
			turn(t, orig, c, "resp-later", "later reply "+fakeKey)
			grown := redact(t, p, orig, first.Session)
			if len(grown.Entries) != 3 || grown.Session.Len() != before+3 {
				t.Errorf("resume wrote %d entries, the session went %d -> %d; want 3 new", len(grown.Entries), before, grown.Session.Len())
			}
			if grown.Session != first.Session {
				t.Error("resume did not grow the existing session")
			}
			fresh := redact(t, p, orig, nil)
			if a, b := fileOf(t, grown.Session), fileOf(t, fresh.Session); !bytes.Equal(a, b) {
				t.Errorf("the resumed redaction differs from a fresh one:\n%s\n---\n%s", a, b)
			}
			checkRedaction(t, p, orig, fresh)
		})
	}
}

// TestRedactResumeAfterNative: entries appended natively to a redacted
// session stay, and the redaction resumes past them.
func TestRedactResumeAfterNative(t *testing.T) {
	c := &clock{}
	orig := plainOriginal(t, c)
	p := testProfile()
	red := redact(t, p, orig, nil).Session
	appendAt(t, red, c, user("a native note"))
	appendAt(t, orig, c, user("more "+fakeKey))
	res := redact(t, p, orig, red)
	if len(res.Entries) != 1 {
		t.Fatalf("wrote %d entries, want 1", len(res.Entries))
	}
	spans, _ := agentsession.RedactedOf(res.Entries[0])
	if want := len(agentsession.FileOrder(orig)); len(spans) != 1 || spans[0].From != want {
		t.Errorf("redacted %v, want [%d]", spans, want)
	}
}

func TestRedactRefusesAnotherRedaction(t *testing.T) {
	c := &clock{}
	orig := plainOriginal(t, c)
	p := testProfile()
	red := redact(t, p, orig, nil).Session

	other := testProfile()
	other.Name = "test.default@2"
	if _, err := Redact(other, testKey, orig, red); !errors.Is(err, ErrNotThisRedaction) {
		t.Errorf("another profile: %v, want ErrNotThisRedaction", err)
	}
	otherOrig := compactionOriginal(t, &clock{})
	if _, err := Redact(p, testKey, otherOrig, red); !errors.Is(err, ErrNotThisRedaction) {
		t.Errorf("another original: %v, want ErrNotThisRedaction", err)
	}
	if _, err := Redact(p, testKey, orig, orig); !errors.Is(err, ErrNotThisRedaction) {
		t.Errorf("a session that is not redacted: %v, want ErrNotThisRedaction", err)
	}
	// A redaction naming more of the original than it holds.
	short := newOriginal("orig-plain")
	appendAt(t, short, &clock{}, user("x"))
	if _, err := Redact(p, testKey, short, red); !errors.Is(err, agentsession.ErrStaleOriginal) {
		t.Errorf("a shorter original: %v, want ErrStaleOriginal", err)
	}
	if _, err := Redact(Profile{Name: "no version"}, testKey, orig, nil); !errors.Is(err, ErrProfileName) {
		t.Errorf("a bad profile name: %v, want ErrProfileName", err)
	}
}

// TestRedactUnverifiedHash: a response whose request_hash did not
// verify in the original gets none in the redaction, and one whose
// original had none gets none.
func TestRedactUnverifiedHash(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-unverified")
	appendAt(t, s, c, user("hello "+fakePassword))
	reply := agentsession.NewItemEntry(openresponses.AssistantText("hi"))
	reply.ResponseID = "resp-bad"
	appendAt(t, s, c, reply)
	bad := &agentsession.ResponseEntry{ResponseID: "resp-bad", Status: openresponses.ResponseStatusCompleted, RequestHash: agentsession.HashText("not the request")}
	badID := appendAt(t, s, c, bad)
	if err := s.Verify(badID); !errors.Is(err, agentsession.ErrHashMismatch) {
		t.Fatalf("the planted hash verifies: %v", err)
	}
	reply2 := agentsession.NewItemEntry(openresponses.AssistantText("again"))
	reply2.ResponseID = "resp-none"
	appendAt(t, s, c, reply2)
	appendAt(t, s, c, &agentsession.ResponseEntry{ResponseID: "resp-none", Status: openresponses.ResponseStatusCompleted})
	turn(t, s, c, "resp-good", "good")

	res := redact(t, testProfile(), s, nil)
	for _, e := range res.Session.Entries() {
		r, ok := e.(*agentsession.ResponseEntry)
		if !ok {
			continue
		}
		switch r.ResponseID {
		case "resp-bad", "resp-none":
			if r.RequestHash != "" {
				t.Errorf("%s has request_hash %s, want none", r.ResponseID, r.RequestHash)
			}
		case "resp-good":
			if err := res.Session.Verify(r.ID); err != nil {
				t.Errorf("resp-good does not verify: %v", err)
			}
		}
	}
}

// TestRedactSidecarImage: a sidecar image is replaced by a sidecar
// reference to the placeholder's bytes, returned as a blob under its
// hash; an inline image in the same session stays inline; a sidecar
// file the redaction has no reader for is kept, reported and marked
// unredacted, which no publisher carries.
func TestRedactSidecarImage(t *testing.T) {
	c := &clock{}
	s := agentsession.New(agentsession.Header{ID: "orig-sidecar", CreatedAt: t0, Media: agentsession.MediaSidecar})
	imageURL := "sidecar:" + agentsession.HashText("FAKE-IMAGE-BLOB-0001")
	fileURL := "sidecar:" + agentsession.HashText("FAKE-PDF-BLOB-0001")
	msg := openresponses.UserMessage(
		&openresponses.InputImage{ImageURL: imageURL, Detail: openresponses.ImageDetailLow},
		&openresponses.InputFile{Filename: "fake.pdf", FileData: fileURL},
	)
	appendAt(t, s, c, agentsession.NewItemEntry(msg))
	appendAt(t, s, c, agentsession.NewItemEntry(openresponses.UserMessage(&openresponses.InputImage{ImageURL: fakeImage})))
	turn(t, s, c, "resp-1", "I see two images")
	res := redact(t, testProfile(), s, nil)

	blob, _, err := placeholderBytes(DefaultImagePlaceholder)
	if err != nil {
		t.Fatal(err)
	}
	hash := agentsession.HashBytes(blob)
	if len(res.Blobs) != 1 || !bytes.Equal(res.Blobs[hash].Data, blob) || res.Blobs[hash].MediaType != "image/png" {
		t.Fatalf("blobs %v, want the placeholder's bytes under %s", res.Blobs, hash)
	}
	file := fileOf(t, res.Session)
	for _, want := range []string{`"image_url":"sidecar:` + hash + `"`, `"file_data":"` + fileURL + `"`, `"image_url":"` + DefaultImagePlaceholder + `"`, `"detail":"low"`} {
		if !bytes.Contains(file, []byte(want)) {
			t.Errorf("the redaction lacks %s:\n%s", want, file)
		}
	}
	for _, gone := range []string{imageURL, fakeImage} {
		if bytes.Contains(file, []byte(gone)) {
			t.Errorf("the redaction kept %s", gone)
		}
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings %+v, want one, for the file", res.Findings)
	}
	f := res.Findings[0]
	if f.Kind != FindingUnredactedBlob || f.Position != 1 || f.Redactor != "redact" || !strings.Contains(f.At, "file_data") || strings.Contains(f.Message, "sha256:") {
		t.Errorf("finding %+v", f)
	}
	if fileHash := strings.TrimPrefix(fileURL, "sidecar:"); len(res.Sidecar) != 2 || res.Sidecar[hash] != BlobMade || res.Sidecar[fileHash] != BlobUnredacted {
		t.Errorf("fates %v, want the placeholder made and the file unredacted", res.Sidecar)
	}
	if res.Session.Header().Media != agentsession.MediaSidecar {
		t.Error("the redaction changed the media form")
	}
	back, err := agentsession.Read(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range back.Entries() {
		if r, ok := e.(*agentsession.ResponseEntry); ok {
			if err := back.Verify(r.ID); err != nil {
				t.Errorf("the response does not verify: %v", err)
			}
		}
	}
	// A rerun writes the same, and a resume returns no blob for entries
	// it did not write.
	if again := redact(t, testProfile(), s, nil); !bytes.Equal(fileOf(t, again.Session), file) {
		t.Error("a rerun wrote other bytes")
	}
	if up := redact(t, testProfile(), s, res.Session); len(up.Blobs) != 0 || len(up.Entries) != 0 {
		t.Errorf("an up-to-date resume returned blobs %v and %d entries", up.Blobs, len(up.Entries))
	}
}

func TestEnvironment(t *testing.T) {
	c := &clock{}
	s := agentsession.New(agentsession.Header{ID: "orig-env", CreatedAt: t0, CWD: fakeHome})
	ws := func(ref string) *agentsession.EnvEntry {
		e := agentsession.NewEnvEntry(fakeHome)
		e.SetWorkspace(agentsession.WorkspaceContainer, ref)
		e.Unknown = map[string]json.RawMessage{"fake:tree": json.RawMessage(`"` + fakeRevision + `"`)}
		return e
	}
	appendAt(t, s, c, ws("image-a"))
	appendAt(t, s, c, user("one"))
	appendAt(t, s, c, ws("image-b"))
	appendAt(t, s, c, ws("image-a"))
	appendAt(t, s, c, agentsession.NewEnvEntry(fakeHome))
	p := Profile{Name: "env@1", Entries: []EntryRedactor{Environment()}}
	res := redact(t, p, s, nil)
	if cwd := res.Session.Header().CWD; cwd != "" {
		t.Errorf("header cwd %q", cwd)
	}
	var refs []string
	for _, e := range agentsession.FileOrder(res.Session) {
		env, ok := e.(*agentsession.EnvEntry)
		if !ok {
			continue
		}
		if env.CWD != "" || env.VCS != nil || env.Files != nil || env.Tools != nil || len(env.Unknown) != 0 {
			t.Errorf("env entry kept %+v", env)
		}
		if env.Workspace == nil {
			refs = append(refs, "")
			continue
		}
		if env.Workspace.Kind != agentsession.WorkspaceContainer || len(env.Workspace.Unknown) != 0 {
			t.Errorf("workspace %+v", env.Workspace)
		}
		refs = append(refs, env.Workspace.Ref)
	}
	want := []string{"[REDACTED workspace 1]", "[REDACTED workspace 2]", "[REDACTED workspace 1]", ""}
	if !reflect.DeepEqual(refs, want) {
		t.Errorf("workspace refs %q, want %q", refs, want)
	}
	file := fileOf(t, res.Session)
	for _, v := range []string{fakeHome, fakeRevision, "image-a", "image-b"} {
		if bytes.Contains(file, []byte(v)) {
			t.Errorf("kept %q:\n%s", v, file)
		}
	}
}

// TestEnvironmentBlanksCheckouts: an env entry's checkouts come out with
// none, and the normalised records that named them are dropped with
// them, the blanked record naming checkouts.
func TestEnvironmentBlanksCheckouts(t *testing.T) {
	checkouts := []agentsession.Checkout{
		{
			Path:     "/srv/fake-worktree",
			Repo:     "fake-common-dir",
			Branch:   "fake-branch",
			VCS:      &agentsession.VCS{System: "git", Revision: fakeRevision},
			Upstream: &agentsession.Upstream{Name: "origin/fake-upstream", Revision: fakeRevision},
		},
		{Path: "fake-sub/checkout", Repo: "fake-common-dir"},
	}
	fakes := []string{"fake-worktree", "fake-common-dir", "fake-branch", "fake-upstream", "fake-sub"}
	cases := []struct {
		name       string
		id         string
		checkouts  []agentsession.Checkout
		normalised []agentsession.Normalisation
	}{
		{"checkouts", "orig-checkouts-1", checkouts, nil},
		{"a normalised record naming one", "orig-checkouts-2", checkouts, []agentsession.Normalisation{{At: "/checkouts/0/path", Was: `"/srv/fake-worktree"`}}},
		{"an empty list", "orig-checkouts-3", []agentsession.Checkout{}, nil},
	}
	for _, tc := range cases {
		c := &clock{}
		s := newOriginal(tc.id)
		env := agentsession.NewEnvEntry(fakeHome)
		env.Checkouts = tc.checkouts
		env.Normalised = tc.normalised
		appendAt(t, s, c, env)
		res := redact(t, Profile{Name: "checkouts@1", Entries: []EntryRedactor{Environment()}}, s, nil)
		envs := 0
		for _, e := range agentsession.FileOrder(res.Session) {
			got, ok := e.(*agentsession.EnvEntry)
			if !ok {
				continue
			}
			envs++
			if got.Checkouts != nil {
				t.Errorf("%s: kept checkouts %+v", tc.name, got.Checkouts)
			}
			for _, n := range got.Normalised {
				if strings.HasPrefix(n.At, "/checkouts") {
					t.Errorf("%s: kept the normalised record %+v", tc.name, n)
				}
			}
		}
		if envs != 1 {
			t.Errorf("%s: %d env entries, want 1", tc.name, envs)
		}
		file := fileOf(t, res.Session)
		for _, v := range fakes {
			if bytes.Contains(file, []byte(v)) {
				t.Errorf("%s: kept %q:\n%s", tc.name, v, file)
			}
		}
	}
}

func TestImagesPlaceholder(t *testing.T) {
	data := DefaultImagePlaceholder[len("data:image/png;base64,"):]
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
		t.Errorf("DefaultImagePlaceholder is not a PNG: %v", err)
	}
	orig := imageOriginal(t, &clock{})
	res := redact(t, testProfile(), orig, nil)
	found := false
	for _, e := range res.Session.Entries() {
		it, ok := e.(*agentsession.ItemEntry)
		if !ok {
			continue
		}
		if m, ok := it.Item.(*openresponses.Message); ok {
			for _, part := range m.Content {
				if img, ok := part.(*openresponses.InputImage); ok {
					found = true
					if img.ImageURL != DefaultImagePlaceholder || img.Detail != openresponses.ImageDetailHigh {
						t.Errorf("image part %+v", img)
					}
				}
			}
		}
	}
	if !found {
		t.Error("the image part is gone")
	}
	bad := Profile{Name: "bad@1", Entries: []EntryRedactor{Images("not a data url")}}
	if _, err := Redact(bad, testKey, orig, nil); err == nil {
		t.Error("a bad placeholder was accepted")
	}
}

// TestRedactWrapsAgentsessionErrors: a refusal from agentsession names
// the entry that failed by its position, never its hash, and is found
// by errors.Is.
func TestRedactWrapsAgentsessionErrors(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-collide")
	env := agentsession.NewEnvEntry("")
	env.AddRead("/a/one", agentsession.HashText("1"))
	env.AddRead("/a/two", agentsession.HashText("2"))
	appendAt(t, s, c, user("first"))
	id := appendAt(t, s, c, env)
	p := Profile{Name: "collide@1", Strings: []StringRedactor{Plain(func(s string) string {
		return strings.NewReplacer("one", "x", "two", "x").Replace(s)
	})}}
	_, err := Redact(p, testKey, s, nil)
	if !errors.Is(err, agentsession.ErrKeyCollision) {
		t.Fatalf("err %v, want ErrKeyCollision", err)
	}
	if !strings.Contains(err.Error(), "entry 2") || strings.Contains(err.Error(), id) || hashRef.MatchString(err.Error()) {
		t.Errorf("%v does not name entry 2 by its position alone", err)
	}
}

// TestRedactResumeNewRoot: an original that grows a third root after it
// was redacted resumes into a redaction that equals a fresh one.
func TestRedactResumeNewRoot(t *testing.T) {
	c := &clock{}
	orig := twoRootsOriginal(t, c)
	p := testProfile()
	first := redact(t, p, orig, nil)
	orig.ResetLeaf()
	appendAt(t, orig, c, user("third tree, "+fakeKey))
	turn(t, orig, c, "resp-3", "three")
	grown := redact(t, p, orig, first.Session)
	if len(grown.Entries) != 3 {
		t.Errorf("resume wrote %d entries, want 3", len(grown.Entries))
	}
	if roots := grown.Session.Roots(); len(roots) != 3 {
		t.Errorf("the redaction has %d roots, want 3", len(roots))
	}
	fresh := redact(t, p, orig, nil)
	if a, b := fileOf(t, grown.Session), fileOf(t, fresh.Session); !bytes.Equal(a, b) {
		t.Errorf("the resumed redaction differs from a fresh one:\n%s\n---\n%s", a, b)
	}
	checkRedaction(t, p, orig, fresh)
}

func TestChainLeavesBase64DataURLs(t *testing.T) {
	r := Chain(DefaultPatterns(), Secrets("AAA"))
	for _, tt := range []struct{ in, want string }{
		{"data:image/png;base64,AAA+AKIAFAKE0000EXAMPLE0+AAA", "data:image/png;base64,AAA+AKIAFAKE0000EXAMPLE0+AAA"},
		{"DATA:;BASE64,AAA_-=", "DATA:;BASE64,AAA_-="},
		{"data: " + fakeKey, "data: [REDACTED openai_key]"},
		{"data:text/plain," + fakeKey, "data:text/plain,[REDACTED openai_key]"},
		{"data:image/png;base64,AAA " + fakeKey, "data:image/png;base64,[REDACTED] [REDACTED openai_key]"},
		{"see data:image/png;base64,AAA", "see data:image/png;base64,[REDACTED]"},
		{"data:image/png;base64,", "data:image/png;base64,"},
		{"data:x;token=" + fakeKey + ";base64,AA", "data:x;token=[REDACTED openai_key];base64,AA"},
		{"data:application/pdf;name=AAA.pdf;base64,AAA", "data:application/pdf;name=[REDACTED].pdf;base64,AAA"},
	} {
		if got := r(tt.in, nil); got != tt.want {
			t.Errorf("Chain(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestRedactLeavesDataURLsWithoutImages: a profile with patterns and no
// Images leaves an inline image byte for byte, though its payload holds
// a pattern match, and still redacts the text beside it.
func TestRedactLeavesDataURLsWithoutImages(t *testing.T) {
	// "+" is not a word character, so \b holds around the key shape;
	// 28 characters of the base64 alphabet decode.
	payload := "AAA+AKIAFAKE0000EXAMPLE0+AAA"
	if _, err := base64.StdEncoding.DecodeString(payload); err != nil {
		t.Fatalf("the payload is not base64: %v", err)
	}
	url := "data:image/png;base64," + payload
	if DefaultPatterns()(url, nil) == url {
		t.Fatal("the payload holds no pattern match; the case proves nothing")
	}
	c := &clock{}
	s := newOriginal("orig-data-url")
	msg := openresponses.UserMessage(
		&openresponses.InputText{Text: "key " + fakeKey},
		&openresponses.InputImage{ImageURL: url},
	)
	appendAt(t, s, c, agentsession.NewItemEntry(msg))
	p := Profile{Name: "patterns@1", Strings: []StringRedactor{DefaultPatterns()}}
	res := redact(t, p, s, nil)
	m := res.Session.Entries()[0].(*agentsession.ItemEntry).Item.(*openresponses.Message)
	if got := m.Content[1].(*openresponses.InputImage).ImageURL; got != url {
		t.Errorf("image_url %q, want %q", got, url)
	}
	if got := m.Content[0].(*openresponses.InputText).Text; got != "key [REDACTED openai_key#1]" {
		t.Errorf("text %q", got)
	}
}

// TestRedactUnmetPartHash: a part named by the hash of a text no entry
// holds is written as UnmetPartText under its id, never under the
// original's hash (RFC 0001 0.14, Every redacted entry); parts whose
// texts the Rewriter met keep a hash, of the rewritten text, and the
// response after the part verifies over the text written.
func TestRedactUnmetPartHash(t *testing.T) {
	c := &clock{}
	s := newOriginal("orig-unmet")
	keys := "Never print " + fakeKey + "."
	appendAt(t, s, c, agentsession.Settings{}.InstructionsDelta([]agentsession.InstructionPart{{ID: "keys", Text: keys}}))
	appendAt(t, s, c, user("hello"))
	ghost := agentsession.HashText("a fake text no entry holds")
	appendAt(t, s, c, &agentsession.ConfigEntry{InstructionsParts: []agentsession.InstructionPart{
		{ID: "keys", Hash: agentsession.HashText(keys)},
		{ID: "ghost", Hash: ghost},
	}})
	appendAt(t, s, c, user("again"))
	turn(t, s, c, "resp-1", "one")
	res := redact(t, testProfile(), s, nil)
	if len(res.Findings) != 0 {
		t.Errorf("findings %+v, want none", res.Findings)
	}
	file := fileOf(t, res.Session)
	if bytes.Contains(file, []byte(ghost)) || bytes.Contains(file, []byte(agentsession.HashText(keys))) {
		t.Errorf("the redaction keeps an original hash:\n%s", file)
	}
	back, err := agentsession.Read(bytes.NewReader(file))
	if err != nil {
		t.Fatalf("the redaction does not read: %v", err)
	}
	cfg := agentsession.FileOrder(back)[2].(*agentsession.ConfigEntry)
	if p := cfg.InstructionsParts; len(p) != 2 || p[0].Hash == "" || p[1].ID != "ghost" || p[1].Hash != "" || p[1].Text != UnmetPartText {
		t.Errorf("parts %+v", p)
	}
	for _, e := range back.Entries() {
		if r, ok := e.(*agentsession.ResponseEntry); ok && r.RequestHash != "" {
			if err := back.Verify(r.ID); err != nil {
				t.Errorf("the response does not verify: %v", err)
			}
		}
	}
}
