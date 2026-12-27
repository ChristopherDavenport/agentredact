# agentredact

Redaction and publishing for agent sessions, built on
[agentsession](https://github.com/ChristopherDavenport/agentsession).
agentredact writes a redacted copy of each session in a store and
decides which of those copies may leave it.

A redacted session, in agentsession's format 0.28, is a session of its
own made from an original:

- every entry the redaction writes carries `redacted`, the positions
  in the original of the entries it was made from (`[n]`, `[[from, to]]`
  for a block left out, `[]` for an added entry);
- its header carries `redacted: true` and
  `redacted_from: {session, profile}`, where `session` is the
  original's pseudonym under a key only the holder of the originals
  has, and its ID is derived from that and the profile, so one original
  under one profile and key has one redacted session, and nobody holding
  the original's native ID can tell which published session came from
  it;
- its hashes, request hashes included, are its own, so it verifies,
  grows as the original grows, and can be resumed like any session;
- it is published by pushing it to a store set to hold only redacted
  entries, which refuses an original sent there by mistake.

agentsession owns the format, the store rules and the helpers;
agentredact holds the policy and the pipeline: deterministic redactors
named by a profile, a pass that keeps a whole store's redactions
current, a TruffleHog scan, an LLM review, a manifest, and a publish to
a redacted-only store or a dataset export. Secrets encoded in base64,
URL encoding or image bytes are not found by the redactors.

## Redacting a session

```go
p := agentredact.Profile{
	Name: "default@4",
	Strings: []agentredact.StringRedactor{
		agentredact.Secrets(apiKey),
		agentredact.HomePaths(home),
		agentredact.DefaultPatterns(),
	},
	Entries: []agentredact.EntryRedactor{
		agentredact.Environment(),
		agentredact.Images(agentredact.DefaultImagePlaceholder),
	},
	Identity: agentredact.ClaudeCodeIdentity(), // the user's values a Claude Code import names
}
key, err := agentredact.ReadKeyFile("/path/beside/the/store/redaction.key")
res, err := agentredact.Redact(p, key, original, nil) // or the earlier redaction, to grow it
```

`Result.Blobs` holds the blobs the redacted session needs beyond the
original's, such as the placeholder that replaced a sidecar image or a
text blob's redacted copy, keyed by hash, each with its media type;
store them beside it with that type (`PutTypedBlob`).

### Blobs

A blob is referenced by a string that is wholly a sidecar URL,
`sidecar:sha256:<hex>` (`SidecarRefs`), wherever an entry holds it: an
`image_url`, an input_file's `file_data`, a tool output that is just
the URL. `Redact` reads each one through `WithBlobs`, once, and decides
it by its bytes, never by its declared type or the member naming it.
`Result.Sidecar` says how, by hash:

- `made`: an entry redactor made it, such as `Images`' placeholder;
- `redacted`: bytes that are UTF-8 with no NUL, whatever the type says
  (an SVG, a script under a vendor type, text an `image_url` names),
  given whole to the profile's string redactors and written as a
  replacement blob of the declared type, or `text/plain` where that
  type names an image, audio, video or binary document;
- `kept-image`: a PNG, JPEG or GIF the profile does not replace, kept
  as its pixels: decoded and encoded again with the standard library
  into a replacement blob, so no metadata (PNG text chunks, EXIF) and
  no bytes after the image leave; reported as `image`;
- `kept-media`: bytes that start as a PDF, audio or video, kept whole
  and reported as `sidecar-media`. The check is the signature alone,
  and nothing after it is read: accepting the kind accepts any bytes
  after a PDF, MP4/MOV, MKV, Ogg, FLAC, ID3, WAV or AVI signature as
  they are, a PDF's text, a video's subtitles and attachments, and the
  free-text tags of audio and video among them;
  a kept blob leaves only where its own kind is accepted, a fork's
  prefix blob included;
- `unredacted`: any other bytes (UTF-16 among them), an archive or
  compressed stream (zip and docx, xlsx, odt on it, gzip, bzip2, xz,
  7z, zstd, tar, rar), an image it cannot re-encode (WebP, TIFF, ICO,
  AVIF, HEIC) or that does not decode, a blob read with
  no `WithBlobs` given, or one over the profile's cap
  (`Profile.BlobLimits`: 8 MiB of text, 32 MiB of media by default;
  `blob-too-large`), kept and reported as `unredacted-blob`; it never
  leaves, whatever is accepted.

A blob the reader cannot read, one the store does not hold yet
included, stops the redaction with `ErrBlobUnread`: nothing is written,
and the next pass tries again, so what is written never depends on a
read that failed. Its error names the reference by its entry's
position and pointer, never the hash, and `Publish` holds the session
saying the blob is missing: restore it, or remove the reference from
the original. agentsession serves a blob whole, so the cap bounds
what the redaction holds, not the store's read.

A hash written inside text, in any case, such as a tool's note naming
where its whole output was kept, is not a reference: the redaction
writes `[REDACTED blob#<n>]` in its place, numbered by hash, reads
nothing for it, and no publisher follows it. So is a sidecar URL in the
header. A member name holding one is kept, as the format keeps names,
and reported (`member-name`, `header-member-name`). The store pass gives `Redact` the
store's blobs, and reports the fates per session, a fork's prefix
included (`SessionReport.Sidecar`, `CarriesBlob`); the public report
leaves them out.

### The key

Since format 0.19 a redaction names sessions under a key (RFC 0001,
The redacted session): `redacted_from.session` is the original's
pseudonym, an HMAC of its ID under the key, and the redacted session's
ID and every reference to another session derive from pseudonyms. A
native session ID, which the harness's own logs and its vendor hold,
then leads to no published redaction.

- **One key per store of originals**, at least 32 random bytes.
  `GenerateKey` makes one and `WriteKeyFile` writes it to a new file,
  mode 0600, refusing a path that exists; `ReadKeyFile` reads it back
  and refuses a file its group or others may read. Keep the file beside
  the store of originals, out of any repository, dataset or log, and
  back it up with the originals.
- **No default.** `Redact` and `RedactStore` refuse the zero `Key`
  (`agentsession.ErrRedactionKey`). A `Key` never prints or marshals its
  bytes, so it does not reach a log by accident; it is in no profile,
  report or redacted session.
- **Losing the key loses the redactions' continuity.** A redaction is
  found again, and resumed, only by deriving its ID under the same key:
  under another key every original gets a new redacted session, written
  beside the old ones, which can no longer grow. `OriginalOf` finds the
  original a redacted session was made from, for the holder of the key.

A profile names one set of rules; change the rules and bump the
version, or two redactions end up mixed in one session.

A store redacted under `default@3` keeps other sessions' native IDs and the
hashes named below in the clear until it is redacted again and the old
redactions are removed: run `agentredact redact`, `scan` and `publish`, which
write new ones under `default@4`, then delete every session whose header has
`"profile":"default@3"` in `redacted_from` (`Store.Delete`, and `Store.Sweep`
in a cas store), in the private store and in the published one.

### Home directories, session IDs and identity values

- `HomePaths(home)` shortens a path under home to `~`, home bounded on
  both sides (a separator or the end after it, a character that is no
  part of a path segment before it, an escaped `\n`, `\t`, `\r`, `\b`
  or `\f` included), and finds home in its dash-encoded form too, the
  directory name Claude Code gives a project (`-home-example-proj`,
  inside `/tmp/claude-<uid>/` scratchpads as well) and an agentsession
  jsonl store's key (`home-example-proj` after a separator):
  `-home-example-proj` becomes `-~-proj`. A harness's encoding writes no
  `~`, so `-~` is never a real directory's name.
- Every redaction rewrites, as text, each session ID the original
  names a session by (its own `id`, `parent_session`, a `parents`
  element's, a link's, a copied item's) to the ID of that session's
  redaction, before the profile's own rules, as RFC 0001 0.19 requires:
  a scratchpad path or a tool output quoting the session ID then names
  its redaction. The IDs come from the original alone. Other spellings
  of a session ID than the ID as written are not looked for.
- `Profile.Identity` lists the members of the originals that name the
  user (an email, an organization's ID, a login name, a home
  directory), by entry type, namespace and JSON Pointer;
  `ClaudeCodeIdentity` is agentimport v0.0.1's Claude Code list. The
  values are read from each original, never written into the profile,
  and every spelling of each is replaced with `[REDACTED identity#<n>]`
  after the profile's string redactors: as written in any ASCII case, a
  path's dash-encoded directory name, the Go module cache's escaping
  (`!example!login` for `ExampleLogin`) and its URL encodings. A value
  is replaced from the entry that names it on, since what a redaction
  writes at a position rests on the entries up to it; the redaction is
  then searched for every value the whole original names, and each
  spelling still held, in a string or a member name, is an
  `identity-value` finding with no value, which blocks `Publishable`.
  Values shorter than three bytes are not harvested, nor are generic
  names: roles and other words of the format, system and service
  accounts and common host names (`root`, `admin`, `dev`, `runner`,
  `test`, `app`, `developer`, `server`, `build` and the like), forges
  and their bots (`GitHub`), and no-reply addresses, since harvested
  they would be replaced across the session, corrupting roles and URLs.
  A login or host that really is one of them goes unreplaced and
  unreported, though `/home/<login>` paths are still found: put such a
  login in `Secrets(...)`.

### Third parties' addresses, and what was replaced

`DefaultPatterns` is secret shapes alone. `PII()` is an opt-in set for
the personal data of others that sessions carry: email addresses, IPv4
and IPv6 addresses outside the loopback, private, link-local,
multicast and documentation ranges, and phone numbers written with
separators, each written `[REDACTED email#1]` and so on. Adding it
changes what a profile writes, so it takes a new version.

`Result.Counts` and `SessionReport.Counts` say how many replacements
each kind of string redactor made in the whole redaction, recounted on
every run: `secret`, each pattern's name, `email`, `ipv4`, `ipv6`,
`phone`, `identity`, `hash`, `data`, `home`, `rules`. A count, never a value: what a
dataset card needs to say how the data was cleaned. A redactor of your
own counts through `Placeholders.For` or `Placeholders.Count`.

### Placeholders

In a redaction, `Secrets` and `Patterns` number what they replace:
`[REDACTED#<n>]` for a secret value and `[REDACTED <name>#<n>]` for a
pattern match, n counting from 1 the distinct values of that kind in
the redacted session (`Placeholders`). One value is one placeholder
throughout a session and two values are two, so a reader can tell that
two redacted values were equal, and two instruction layer ids holding
different secrets stay distinct, as RFC 0001 0.18 requires
(`agentsession.ErrLayersMerged`). The numbers follow the order the
values are met, header first and then the original's entries in file
order, so a resumed redaction numbers as a fresh one does, and a fork
redacted as a fork of its origin's redaction continues its origin's
numbering at the base. Outside a redaction (a nil `*Placeholders`)
they write `[REDACTED]` and `[REDACTED <name>]`. A `StringRedactor` is
`func(s string, ph *Placeholders) string`; `Plain` adapts a function
that ignores `ph`. A rules file's replacements are written as given and
not numbered.
`ParseRules` reads a rules file in git-filter-repo's `--replace-text`
form (`literal==>replacement`, `regex:pattern==>replacement`,
`glob:pattern==>replacement`, a bare line for `***REMOVED***`).

### What a record says of another session

The members the format has name a session or an entry (a `parents` element,
`copied_from`, the `session` of a link without a `url`) are references, and
are re-pointed. The rest is text to it: an origin an agent claimed, a judge's
account of what it judged, the caller a trigger names, an event's data. Every
redaction reads these, whatever the profile:

- **The hash of an entry of this session**, a fork's prefix included,
  `sha256:` and 64 hex or the 64 alone, becomes that of the entry standing for
  it wherever it stands in a string, and `[REDACTED hash#<n>]` when that was
  left out.
- **A session** beside an `entry` or a `call`, and the one a trigger names,
  becomes the ID of its redaction, held or not.
- **Any other such hash** in data the format does not define becomes
  `[REDACTED hash#<n>]` too: a kept hash of what the original held confirms a
  guess at it. That data is a custom entry's `data`, an outcome's `details` and
  the members of an entry or the header the format does not define.
- **In a session that may be about another**, one with a `parent_session` and
  no `spawned_by`, every other such hash in any text does as well, a digest a
  tool printed among them. A judge's session quotes the entries it judged, and
  nothing in its header says that it is a judge's; so a fork's and a continued
  session's own entries are read this way too.
- **What such data holds in base64**, either alphabet, padded or not, in pieces
  of 20 characters or longer, in an armoured block or after a `;base64,`, and
  up to three levels deep, is redacted decoded and encoded again in one piece,
  under a profile with `Strings` or `Identity`. What decodes to no text
  (compressed, UTF-16, Latin-1, a NUL, binary) cannot be read: from 64
  characters on it is `[REDACTED data#<n>]` whole, an `encoded-data` finding
  that holds nothing. Hex stays, and so does what lacks an upper case letter,
  a lower case one or a digit, as most paths and names do.

What is written depends on the session alone, never on which others a store
holds or when they came. What this does not reach:

- in a session with no parent, or one a call started, a hash in the text of an
  item that is no entry of its own is content, and kept: **it can be the hash
  of an entry of another session**, as where a person pasted one;
- another shape of hash: uppercase, 40 hex (SHA-1, a git revision), SHA-512,
  `sha256-…`, a digest in base64, a cut one;
- encoded text in an item or a tool's output, inside a longer text or after a
  prefix that is no data URL's (`patch:…`), with a first piece under 20
  characters, more than three levels deep, or in another encoding (hex, URL
  encoding, base32); and what decodes to no text in under 64 characters. **A
  profile with neither `Strings` nor `Identity` decodes nothing.**

A callee in another system is that system's to name: the `session`, `url`,
`task` and `context` of a link with a `url`, and the `callee` of a trigger,
are text, which the profile's rules reach and which is otherwise kept, as are
call IDs. Where that system is one of yours, a kept `session` is a native ID,
and whoever holds that harness's logs can tie this redaction to it: name such
IDs, or the agents called, in the profile's rules. A judge's own session holds
what the judge was shown of the session it judged: a structural redactor that
leaves entries out of the one leaves the copy in the other, so choose both.

### Leaving entries out

Structural redactors go in `Entries` beside the others; session
redactors in `Sessions`:

```go
// Fold reasoning items into block placeholders, deciding from the entry alone.
p.Entries = append(p.Entries, agentredact.BlockOut(func(c *agentredact.EntryContext, e agentsession.Entry) bool {
	it, ok := c.Entry().(*agentsession.ItemEntry)
	return ok && it.Item.ItemType() == openresponses.ItemTypeReasoning
}))
p.Sessions = []agentredact.SessionRedactor{agentredact.KeepLeafPath()}
```

- `LeaveOut(match)` writes nothing for a matching entry: the entries
  under it hang from the nearest entry kept above it.
- `BlockOut(match)` folds matching entries into block placeholders: a
  run of them along a path becomes one custom entry
  (`"ns":"agentredact"`, `"data":{"redacted":"block","entries":n}`)
  marked with their positions, `[[from, to]]` where they are
  consecutive. A placeholder adds nothing to the model's context, so a
  redacted session's requests are the original's less what was left
  out. A run is written once a kept entry follows it on its path; a
  run at the end of a path is withheld until one does, so a block is
  one placeholder however the original grows.
- `KeepLeafPath()` keeps only the path to the session's leaf (its head
  in a store); `DropBranches(drop)` leaves out each entry `drop`
  selects and everything under it. Session redactors run first, and
  what they leave out reaches no other redactor and needs no
  placeholder.
- Your own: a `StructureRedactor` returns the entries to write in an
  entry's place, none, or `Block()`; a `SessionRedactor` returns which
  entries to leave out, whole branches only.

What is left out never breaks the format. A call leaves with its
output, result, dispatches, decisions and links; a presentation with any
item it was sent in place of; a queued input with the items
drained from it, since it holds the input verbatim; a response with its
items, when every one of them is left out; a run's end with its start.
Leaving out a member of such a group while its head is kept, a config
entry, a compaction, or what a compaction's `first_kept` needs, is
refused with an error naming the position (`ErrSplitsCall`,
`ErrSplitsQueued`, `ErrSplitsResponse`, `ErrSplitsRun`,
`ErrLeavesOutConfig`, `ErrLeavesOutCompaction`, `ErrFirstKept`,
`ErrNoPlace`, `ErrGroupHead`, `ErrBreaksRecords`). Session redactors are
held to the same group rules before anything is written.
`KeepLeafPath` widens its own choice instead: it keeps the path's own
records that sit off it, where they sit, such as the dispatch of a call
on the path made on a branch a retry rewound past, or a run's end, and
nothing else of the abandoned branch. A run's end left out with its
parent, as after a rewind inside the run under any session redactor,
goes with it, and the run reads as open on the kept path, as it does in
the original. Any other record whose parent belongs to the abandoned
conversation cannot be kept in place, and the redaction is refused.

Where leaving out changes a kept entry, `Redact` carries it through. A
reference names the entry's block placeholder; with none, a label or
outcome naming it is left out too, and a `judged_by` target, a
`parents` element, a `queued_from`, a `from_link` or an entry an omit
lists is removed, in the omit of a summary's request too. A run
end's pending list and reason follow its redacted segment, a pinned
item leaves with its entry, and an omit list loses what was left out.

Some kept entries restate what was left out and cannot lose it without
changing requests. `Redact` keeps them and reports each in
`Result.Findings`, with no value:

- a branch summary of a branch left out, which `KeepLeafPath` and
  `DropBranches` leave on the kept path;
- a compaction whose summary, or a provider's encrypted compaction
  item, covers entries left out before its `first_kept`;
- an entry converging a branch left out: what it merged is in its own
  payload;
- an item an agent's link brought in, when the link is left out with its
  call: it keeps the agent's words, and loses its `from_link` and its
  trigger's `callee`;
- an item's `source` or a run start's `trigger` copying the trigger of
  a queued input left out.

Resuming stays equal to a fresh redaction, byte for byte, as long as
each redactor's output rests on the entry and its path, which a fork
and its origin then share too. A resume rebuilds every entry it already
holds and refuses, with `ErrResumeDiverged` and before writing, one
that differs: a profile name reused for changed rules, or
`KeepLeafPath` after the leaf moved to another branch. Redact afresh.

## Redacting a store

```go
rep, err := agentredact.RedactStore(ctx, store, p, key, agentredact.StoreOptions{})
```

`RedactStore` keeps one redaction per original under the profile, in
the same store: it creates the missing ones and appends to the others
what their originals appended since, and a rerun with nothing new writes
nothing. Sessions that are themselves redacted are skipped. A session
goes after those its entries hash over, its fork's origin and any
session a `parents` element names; `StoreOptions.Select` narrows the
originals, and takes their dependencies with them.

- **What is written never depends on arrival order.** A reference to a
  session, `parent_session`, a link's `session` and a `parents`
  element's session, always names the redaction the profile derives for
  it, held or not, so no original session ID is kept. The entry a
  `parents` element names in another session is re-pointed through that
  session's redaction (`WithAlongside` on `Redact`, through
  `Result.Counterparts`); a session naming an entry of one the store
  does not hold waits (`SessionReport.WaitingOn`), with nothing written,
  until it arrives, and its dependents wait with it.
- **Forks.** A fork is redacted as a fork of its origin's redaction
  (`WithOrigin`): its base is the entry standing for the original's
  base, its prefix the origin redaction's own entries, and its own
  entries count positions in the fork's file order, prefix included, as
  RFC 0001 has it. A fork whose origin the store does not hold, or whose
  base the origin's snapshot does not hold yet, waits. Only a fork whose
  base the origin's redaction left out (`ErrBaseLeftOut`) is redacted
  without a base.
- **Writing.** A new redaction is imported whole (`agentsession.Importer`,
  as the store's record); new entries are appended with `Store.Append`,
  and where the store has `SetHead` the head is set to where an
  import would put it. Blobs a redaction made go first, each with its
  media type (`agentsession.TypedBlobWriter`): every store of
  agentsession v0.0.36 takes them, a store that does not is given no
  redaction naming one (`ErrNoBlobWriter`), and the redaction is given
  the types of the blobs it names where the store holds types per
  session. An
  entry whose ancestors were all left out is appended at the universal
  root. The redaction is let go (`Release`) however a write ends.
- **The report** gives, per original, the entries and blobs written,
  whether it was up to date or waits, the findings of the whole
  redaction on every run, each with a stable `Kind`, and how many native
  entries it holds. `Publishable` is false while it holds a native
  entry, waits, or holds a finding of a kind `StoreOptions.AcceptFindings`
  does not accept; it holds for the snapshot the run read. A session
  that fails stops those that depend on it (`ErrDependency`) and no
  other. No error names an entry by a hash.

### What is not found

The string redactors match text as it is written. They do not find:

- a secret encoded in base64, such as one inside a basic-auth header,
  a JWT payload or a base64 blob a tool printed, but where it is a string of
  data the format does not define (above);
- a secret in URL encoding (`%2F`, `+` for a space) or any other
  escaping the session holds as text;
- anything in an image's bytes: inline media reaches a redactor as its
  undecoded data URL, `Images` replaces an image whole or keeps it, and
  nothing reads the text in a screenshot;
- a secret split across two strings, or across an instruction part
  boundary.

Of a string that is wholly a base64 data URL, as inline media is held,
the redactors are given the media type and parameters, which can hold a
file name, and the payload is kept as it is: nothing in it could be
found as written, and a pattern that matched it by chance would only
corrupt the media. A token written as such a payload, base64 characters
alone, is kept too. A data URL that is not base64, or a line that
merely starts `data:`, is redacted like any other string.

### Member names

A member name that is data, such as a file path keying a map in a
custom entry's data, an outcome's details or a member the format does
not define, reaches the string redactors through agentsession's
Rewriter and is renamed (RFC 0001 0.14). Two names a redaction makes
one are refused (`agentsession.ErrKeyCollision`), with a message naming
neither. The names of the header's own members are the format's and
are kept as written, their values rewritten; one the string redactors
would change is reported (`FindingHeaderName`). So, as `FindingMemberName`,
are the names of an entry's own members, the names at any depth inside an
item, a tool (the properties its `parameters` describe) and a text format,
wherever an entry holds one, a summary's request included, and a
presentation's `by`, which the format keeps as the name of a program.

### Kept as written

Some members are kept as the original wrote them, by design, and a
profile's redactors never see them:

- an entry's `legacy_id`, which in a migrated file is its pre-0.5 ID,
  and `parents` beyond its entry and session references;
- `call_id`s, a run's pending call IDs and the header's `spawned_by`,
  which pair calls with their outputs and derive subsession IDs;
- the header's `created_at`, `payload`, `records` and `media`;
- nothing of the entry a `parents` element or a copied item names in
  another session whose counterparts are not given to `Redact`: the
  reference to the entry is removed, as RFC 0001 0.19 has it, and
  reported (`FindingForeignReference`). The store pass waits for such a
  session instead;
- an env entry's file hashes, when the profile has no `Environment`;
- every image, when the profile has no `Images`: each one kept whole,
  inline, sidecar under an `image_url`, or a sidecar blob the store
  types `image/*` under any item (`WithMediaTypes`, which the store
  pass sets), is reported as an `image` finding, since nothing reads
  the text in a screenshot; a publisher that accepts screenshots
  accepts the kind. With `Images` a sidecar image is replaced. Either
  way a sidecar text blob is redacted and other sidecar media, such as
  a PDF, is kept and reported (see Blobs);
- an instruction part named by the hash of a text no entry the
  redaction wrote before it holds is written as `UnmetPartText` under
  its id, never under the original's hash, which can confirm a guessed
  text; a part keeping parts the redaction does not hold is refused
  (`ErrUnmetKeep`);
- inline media that is not an image, such as an input_file's PDF, and
  an image data URL inside a longer string, such as tool output or
  markdown: `Images` replaces whole-string images only; each is
  reported.

`Result.Findings` are local: they name an entry by its position in the
original and hold no value and no original hash, and they are never
published with the redacted session. The scan and the review are the
backstop for what the redactors miss, not a guarantee.

## Verdicts

A scan's or a review's judgement of a redacted session is written, as
RFC 0001 0.19 has a judge write one, as an `outcome` in a fork of the
redacted session at the last entry judged (`WriteVerdict`, at
`JudgedEntry`): the fork's header carries no `redacted`, names the
harness `agentredact` and the member `agentredact:verdict`, and its
`parent_session` is the redacted session; the outcome's `pass` is the
verdict, its `details` the findings by kind and count and the redacted
entries they were found in, never a value. Store it in the private
store beside the session: a store holding only redacted entries refuses
it, so a verdict cannot leave with what it judged, and the store pass
skips it. `Verdicts` lists a redaction's verdicts and `Cleared` says
whether every judge named passed it at its current judged entry: a
session that grew after it was judged waits for a new verdict, since a
verdict covers no entry after its target.

## Scan

`scan.Scanner.Scan` runs the `trufflehog` binary (`os/exec`, never
linked) over what a redacted session would publish: its file, the blobs
it references (`SidecarRefs`, from a store's `BlobReader`), which are
the blobs a publish carries, and, with `ATIF` set, its ATIF
documents exported with `NoPassthrough`, staged in a private temporary
directory and scanned with `filesystem --json --no-verification
--no-update`, so the scan makes no network call. A finding is kept as
its detector, the artifact and the redacted entry it was found in, with
a count; the value TruffleHog reports is never kept, and its log is not
read. `Result.Verdict` is the verdict to record with `WriteVerdict`:
any finding fails it.

## Review

`review.Reviewer{Model, ModelName, MaxTokens, Context}.Review` has a
model of your choosing (any openresponses adapter; there is no default
model) read a redacted session for what the rules missed, within a
token cap you must set, and returns flags by entry and kind, never
text; `Result.Verdict` is recorded with `WriteVerdict` like the scan's,
and `publish.Options{Judges: []string{"scan", "review"}}` requires
both. What the model reads may leave the machine: give it the
redaction's own context (`review.AgentsMD`), not the original's. A
model error, an unreadable answer or the cap fails the review. The
review is advisory: text in the session, a web page or a tool's output,
can steer the model, so the scan stays the gate; the cap counts every
byte as a token so no request passes it. The review reads the
session's entries, not its blobs: a text blob went through the same
string redactors as the entries, and the scan reads it.

## Publish

`publish.Publish(ctx, private, target, publish.Options{Profile, Report,
Judges})` copies to `target` the redacted sessions of `private` under
the profile that the store pass's `Report` holds publishable and every
judge in `Judges` (the scan when none are named; `Unjudged` opts out
by name) cleared in its current state, blobs first with
their types, importing a session the target lacks and appending to one
it holds what it lacks; every other session is held, with its reason.
The blobs carried are those the session references (`SidecarRefs`)
and the report lets it carry (`SessionReport.CarriesBlob`): made or
redacted by the pass, or kept by a rule whose finding is accepted. A
session referencing any other, one the pass could not redact or one
the report does not name, is held, and the reason names the blob. A
hash written in text is never followed or carried. `ExportDataset`
holds a session to the same rule, and writes no blob.
A session with a base, a fork or a subsession that inherited its
parent's conversation, opens with entries of the session it was forked
from, so it is published only with that session and after it: one
whose origin is held is held too, naming the origin, and
`ExportDataset` refuses a manifest that lists it without its origin.
Open the target set to hold only redacted entries (`WithRedactedOnly`,
`MemoryRedactedOnly`): an original, or a verdict, sent there by mistake
is refused. `Result.Published` names each session as a manifest does,
by its own ID and head hash, never by its original.

`NewManifest` lists what a publish published, each session by its
redacted ID and head hash, with the profile, the judges and the
replacement counts (`agentredact/manifest@1`, kept minimal until
agentsession#70 defines the shared manifest object); `Check` holds it
to the published store. `ExportDataset` writes the sessions a manifest
lists, read from the private store and each held to what `Publish`
holds it to, with the profile's string rules run over every document
once more (base64 payloads aside), to a local directory a dataset host
renders: per session its ATIF document (`<id>/atif.json`), the media
its parts show as files beside it (`<id>/images/<sha256>.<ext>`,
`<id>/audio/` for audio), which the document names by path and never
holds as base64 (a sidecar session's blobs the review let through: made
or redacted, or an original whose finding was accepted), and a Session
Trace Simple Format-shaped `<id>/trace.jsonl`; then the manifest and a
card. An export that fails part way writes nothing. Uploading the
directory is your step.

## Status

Profiles, the string redactors (`Secrets`, `HomePaths`, `Patterns`,
`PII`, `ParseRules`), identity members, the entry redactors
`Environment` and `Images`, the structural redactors `LeaveOut` and
`BlockOut`, the session redactors `KeepLeafPath` and `DropBranches`,
`Redact`, which applies a profile to one session, `RedactStore`, which
keeps a store's redactions current, verdicts, the `scan` package and
the `scan`, `review` and `publish` packages (manifest and dataset
export included) and the `agentredact` command are here. The design is [docs/plans/agentredact.md](docs/plans/agentredact.md);
the work is tracked in issues
[#2](https://github.com/ChristopherDavenport/agentredact/issues/2) (redactors),
[#3](https://github.com/ChristopherDavenport/agentredact/issues/3) (the store pass),
[#4](https://github.com/ChristopherDavenport/agentredact/issues/4) (scan),
[#5](https://github.com/ChristopherDavenport/agentredact/issues/5) (review) and
[#6](https://github.com/ChristopherDavenport/agentredact/issues/6) (manifest and publish).

`agentredact/secrets` is a module of its own, standard library only:
the streaming secret redactor, every JSON spelling of each value
replaced with `[REDACTED NAME]`, for a program between a process that
holds secrets and an agent, such as a workspace's MCP server whose
output must not quote its token. `Secrets` above is built on it.

```go
r := secrets.New(map[string]string{"GITHUB_TOKEN": token})
out := r.Reader(server.Stdout(), func(name string, n int) { log.Printf("redacted %s ×%d", name, n) })
```

## Development

Go 1.25 or later.

```sh
make build
make check        # gofmt, tidy, vet, deps, replaces, staticcheck, govulncheck, race tests, guard tests
make extracted    # each module built against the versions it requires, as a consumer gets it
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT; see [LICENSE](LICENSE).
