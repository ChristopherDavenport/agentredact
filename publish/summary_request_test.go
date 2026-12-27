package publish

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ChristopherDavenport/agentredact"
	"github.com/ChristopherDavenport/agentsession"
	"github.com/ChristopherDavenport/openresponses"
)

// TestPublishSummaryRequest: no secret of the request of a compaction's
// summary, in its settings, its items or a blob they name, reaches the
// published store or a dataset, and the request published verifies (format
// 0.28).
func TestPublishSummaryRequest(t *testing.T) {
	const secret = "sk-test-0000000000000000000000000000"
	ctx := context.Background()
	private := agentsession.NewMemoryStore()
	h := putBlob(t, private, "notes with "+secret, "text/plain")
	s := agentsession.New(agentsession.Header{ID: "orig-publish-fold", CreatedAt: t0, Media: agentsession.MediaSidecar})
	grow(t, s, 0, "first")
	grow(t, s, 1, "second")
	comp, err := s.Compact(s.Leaf(), openresponses.UserText("summary"))
	if err != nil {
		t.Fatal(err)
	}
	comp.Timestamp = t0.Add(time.Minute)
	comp.Request = &agentsession.SummaryRequest{
		Config: agentsession.Settings{Model: "fake", Instructions: "never print " + secret,
			Omit: agentsession.Omit{Images: &agentsession.OmitImages{Placeholder: "[image of " + secret + "]"}}},
		Items: openresponses.Items{openresponses.UserMessage(&openresponses.InputText{Text: "Summarise, but not " + secret},
			&openresponses.InputFile{Filename: "notes.txt", FileData: "sidecar:" + h})},
	}
	if comp.Request.RequestHash, err = s.SummaryHashFor("", comp); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(comp); err != nil {
		t.Fatal(err)
	}
	load(t, private, s)
	rep := pass(t, private)
	target := agentsession.NewMemoryStore(agentsession.MemoryRedactedOnly())
	res, err := Publish(ctx, private, target, Options{Profile: profile.Name, Report: rep, Unjudged: true})
	if err != nil || len(res.Published) != 1 {
		t.Fatalf("published %+v, %v", res, err)
	}
	red, err := target.Read(ctx, res.Published[0].Session)
	if err != nil {
		t.Fatal(err)
	}
	if out := file(t, red); bytes.Contains(out, []byte(secret)) || !bytes.Contains(out, []byte("Summarise, but not [REDACTED openai_key#1]")) {
		t.Errorf("published:\n%s", out)
	}
	if err := red.Verify(red.Leaf()); err != nil {
		t.Errorf("the published request does not verify: %v", err)
	}
	refs, err := agentredact.SidecarRefs(red)
	if err != nil || len(refs) != 1 || refs[0] == h || holds(t, target, h) {
		t.Fatalf("references %v, %v; want the redacted blob alone", refs, err)
	}
	if data, err := target.Blob(ctx, refs[0]); err != nil || bytes.Contains(data, []byte(secret)) {
		t.Errorf("the published blob %q, %v", data, err)
	}

	dir := filepath.Join(t.TempDir(), "dataset")
	if err := ExportDataset(ctx, private, NewManifest(res, Options{Profile: profile.Name, Report: rep, Unjudged: true}), dir,
		Options{Profile: profile.Name, Report: rep, Unjudged: true}, profile.StringFunc()); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil && bytes.Contains(data, []byte(secret)) {
			t.Errorf("%s holds the secret", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
