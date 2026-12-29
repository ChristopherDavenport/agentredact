# Changelog

All user-visible changes to this library. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/); before v1.0.0 minor
versions may break the API.

## v0.0.10 - 2026-12-28

- **Breaking.** The module requires Go 1.26 (was 1.25), as openresponses
  does from v0.0.28. A module that requires this one has to declare Go 1.26
  too.
- Dependencies: agentpolicy v0.0.25, up from v0.0.23; agentsession v0.0.50,
  up from v0.0.49; openresponses v0.0.28, up from v0.0.23.

## v0.0.9 - 2026-12-27

What a redaction writes changes for the sessions named below, so give a
profile a new version; the command's default profile is now `default@4`.
A redaction written under an old version resumes with `ErrResumeDiverged`
where it differs.

### Security

- **What a record says of another session, in words the format does not
  define, kept its native ID and the original hashes**: the `origins` an agent
  claimed (`a2a-mcp:reached`), a judge's assessment and the view and answer in
  its own session, the session a message's trigger names, an event's data. In
  every profile the session is now named by its redaction, and the hash of an
  entry of this session, wherever it stands in a string, is that of the entry
  standing for it, or `[REDACTED hash#<n>]` (counted under `hash`) for one left
  out. So is any other SHA-256 in data the format does not define, whoever
  wrote it, since one of what the original held confirms a guess at it: a
  judge's `view_hash`, the `request_hash` a compaction's `fold` repeats, the
  hashes of memories, skills and rules files; and, in a session with a parent
  that no call started, as a judge's, any in any text, a digest that is
  content among them.
- **Text in base64 in such data, as the patch of an `agenteval:snapshot`, was
  read by no string redactor.** It is now redacted decoded, in either
  alphabet, wrapped or nested. What decodes to no text is removed whole
  (`[REDACTED data#<n>]`), with the new `FindingEncodedData`, which holds
  nothing; hex, and most paths and names, stay.
- **A name the format keeps was reported only at the top level of an `item`
  entry's item.** One the string redactors would change now is at any depth,
  as in an event's data, in every entry that holds an item, in a tool's
  parameters and a text format's schema, a config entry's, a checkpoint's and
  a summary's request's, and in a presentation's `by`. `FindingMemberName`
  blocks publishing unless accepted, so a session holding one is now held.

### Changed

- `agentredact scan`, `publish` and `export` go on with the other sessions when
  the pass could not redact one, and return its error at the end.
  `ErrResumeDiverged` says what to do: delete the redacted session and redact
  again, or give a changed profile a new version.
- **Format 0.28: the request of a compaction's summary is redacted.** Its
  settings (instructions, tools, the texts of its `omit`, `extra`), the
  items it added, and their images and blobs pass the rules, the findings,
  the scan and the review as the same members elsewhere do, and its
  `request_hash` is the one the redacted session rebuilds, given only when
  the original's verified.
- A structural redactor can leave out a call that has a `result` (since
  0.15), an item a `presentation` names (since 0.26), a call whose agent's
  words an item's `from_link` ties to it (a `peer`'s since 0.14, any
  callee's since 0.28): the first two leave with it, and the item loses its
  `from_link` and its trigger's `callee`, and is reported
  (`restates-left-out`). Each was refused before.
- Dependencies: agentsession v0.0.49, up from v0.0.45, so a redacted session
  is now written in format 0.28, which a reader of 0.27 refuses, and
  agentpolicy v0.0.23, up from v0.0.22. An `env` entry's `place` (0.25) is removed whole, whatever the
  profile.

### Fixed

- An `omit` whose listed items were all left out was dropped with the
  `outputs` and `images` it also held; an entry left out of its `outputs`
  lists was named by what stood in its place, or refused; and so was the
  one its `images`' `before` names, which bounds a range from below. The
  lists now lose the entry, and `before` names the first one kept from it
  on, in a config entry, a checkpoint and a summary's request.

## v0.0.8 - 2026-12-15

### Security

- The environment profile now blanks an env entry's checkouts, which it
  left before: their paths, repositories, branches and upstreams, and
  the normalised records that named them (#29).

## v0.0.7 - 2026-12-10

### Changed

- `publish.Publish` publishes a session with a base only with the
  session it was forked from, and after it. A fork, or a subsession
  that inherited its parent's conversation, opens with its origin's
  entries, and was pushed whole once its own judges cleared it, so the
  origin's conversation up to the base could leave while the origin
  itself was held. Such a session is now held while the session its
  header names in `parent_session` is not published in the same run,
  with a reason naming it; origins are pushed first.
  `publish.ExportDataset` refuses a manifest that lists a session with
  a base without its origin. `Result.Published` and `Result.Held` stay
  in order of session ID.
- Dependencies: agentsession v0.0.45, up from v0.0.43, so a redacted
  session is now written in format 0.24, which a reader of 0.22
  refuses; agentpolicy v0.0.22, up from v0.0.21; openresponses v0.0.23,
  up from v0.0.22; and agentturn v0.0.49, up from v0.0.45, with
  agenttool v0.0.36, up from v0.0.32, as indirect requirements. The
  root and `cmd/agentredact` require the same versions.

## v0.0.6 - 2026-12-05

### Changed

- Dependencies: agentsession v0.0.43, up from v0.0.40, openresponses
  v0.0.22, up from v0.0.20, agentpolicy v0.0.20, up from v0.0.19, and
  agentturn v0.0.45, up from v0.0.35, with agenttool v0.0.32, up from
  v0.0.29, as an indirect requirement of the root and `cmd/agentredact`.

## v0.0.5 - 2026-11-16

### Changed

- Dependencies: agentsession v0.0.37 to v0.0.40 and openresponses
  v0.0.18 to v0.0.20, in the root and `cmd/agentredact`. A redacted
  session is now written in format 0.21 (agentsession v0.0.38), whose
  new members (a queued input's trust and layers, a requested fold's
  instructions, the `human` trigger kind) the Rewriter carries or
  rewrites as the RFC asks. agentsession's `SidecarBlobs` and
  `SessionBlobs` now read a sidecar reference as a whole string only
  (v0.0.40, #300), the rule `SidecarRefs` already kept.
- `SidecarRefs` is now agentsession's `SessionBlobs`, which reads a
  reference by the same rule since v0.0.40; within an entry the hashes
  come in the entry's encoding's order rather than sorted member
  order, which no caller depends on.
- **A dataset export writes media an inline session holds as a
  part's base64 data URL as a file beside the document**
  (`<id>/images/<sha256>.<ext>`), which the part names by path, as it
  does a sidecar session's blobs; `atif.json` no longer holds it.
- **A dataset export that fails part way writes nothing.** It is
  written to a directory beside `dir` and renamed to it once whole, so
  a session failing after earlier ones were written (a blob that
  cannot be read, a store that reads no blobs) leaves no partial
  dataset.

### Fixed

- **A dataset export of a sidecar session holding an image named the
  image by a `sidecar:` URL nothing in the dataset resolves**, and
  with agentsession v0.0.38's ATIF export, which resolves part media
  through a blob reader, it was refused (`export.ErrBlobUnread`). The
  export now reads from the store the blobs the review let the session
  carry (made or redacted blobs, and an original only where its
  finding was accepted) and writes each as a file beside the document,
  `<id>/images/<sha256>.<ext>` (`<id>/audio/` for audio), which the
  part names by path; the document holds no base64. The last string
  pass is joined by `Chain` whatever rules it is given, so a base64
  payload never goes through it, while a data URL's media type and
  parameters, and a data URL that is not base64, still do. A store
  that is no `BlobReader` cannot export such a session, and the whole
  export fails. A session with no media exports as before.
- **The scan's ATIF documents of a sidecar session named its media
  by `sidecar:` URL**, and with agentsession v0.0.38 were refused.
  `Scanner.Scan` with `ATIF` set now gives the export the blob reader
  it reads the session's blobs through, so the documents carry the
  media as data URLs.

## v0.0.4 - 2026-11-04

### Fixed

- **Security: publish carried every blob a redacted session named,
  unredacted (#23).** `publish.Publish` copied each hash
  `agentsession.SessionBlobs` found in the session's lines, a hash
  written in text included (such as a tool's note naming where its
  whole output was kept, as dax keeps a cut output), from the store of
  originals to the target with its original bytes; and the redaction
  read no blob, so a text blob a part referenced (an input_file's
  `file_data`, a tool output that is just the URL) left as written, and
  a profile without `Images` kept non-image media with no finding.
  Now:
  - the redaction reads every blob the session references by a string
    that is wholly a sidecar URL (`SidecarRefs`), through `WithBlobs`,
    which the store pass gives, once per blob, and decides it by its
    bytes, not its declared type or member: UTF-8 with no NUL is text,
    given whole to the profile's string redactors and written as a
    replacement blob; a PNG, JPEG or GIF is an image (`image`), kept as
    its pixels alone, decoded and encoded again, so its metadata and any
    bytes after it do not leave; a PDF, audio or video is media
    (`sidecar-media`), kept whole and unread, so accepting the kind
    accepts a PDF's text, subtitles and attachments, and free-text tags; anything else (an archive or
    compressed stream, an image it cannot re-encode), a blob over the
    profile's new `BlobLimits` (8 MiB of text, 32 MiB of media by
    default; `FindingBlobTooLarge`), or any blob with no reader given
    is kept and reported as the new `FindingUnredactedBlob`;
  - a blob the reader cannot read, one not held yet included, stops the
    redaction with the new `ErrBlobUnread`, writing nothing, so the next
    pass decides it afresh; the error names the reference by position
    and pointer, not hash, and `Publish` holds the session saying the
    blob is missing; `StoreReport.Public` elides every hash from an
    error and leaves nothing to unwrap;
  - a hash written inside text, in any case, or a sidecar URL in the
    header, is replaced with `[REDACTED blob#<n>]`, numbered by hash and
    counted under `blob`, and is never followed;
  - `Result.Sidecar` and `SessionReport.Sidecar` give each reference's
    fate (`BlobFate`: made, redacted, kept-image, kept-media,
    unredacted), a fork's prefix included;
    `SessionReport.CarriesBlob` says which may leave, a kept blob only
    where its own kind is accepted, so a fork does not carry a blob its
    prefix kept under a finding no one accepted; `StoreReport.Public`
    leaves the fates out;
  - inspect no longer reports sidecar images by member or type, and,
    under `Images`, an image no `image_url` names is reported as
    `image`, not `sidecar-media`;
  - `Publish` carries only the blobs the session references and the
    report lets it carry, and holds a session referencing any other,
    naming the blob in the reason (the original's hash, for whoever
    holds the private store: do not publish held reasons); an
    `unredacted-blob` or `blob-too-large` blob never leaves, even when
    the kind is accepted. `ExportDataset` holds a session to
    the same rule, and the scan stages the blobs a publish carries.
  The review still reads entries alone: a text blob went through the
  same string redactors, and the scan reads it.

  What the redaction writes changes for any session holding a sidecar
  reference or a hash in text: give profiles a new version. The
  command's default profile is now `default@3`. A redaction written
  under an old version with such a session resumes with
  `ErrResumeDiverged`. A redacted-only store published before this
  release may hold original blobs: check what it holds.

## v0.0.3 - 2026-11-04

### Fixed

- The command release committed the built `cmd/agentredact` binary
  into the `cmd/agentredact/v0.0.2` tag commit, and so into that
  version's module zip: `go build ./...` on the command's main package
  wrote it into the tree and the release took in every change.
  `scripts/release-command.sh` now builds into a temporary directory,
  commits only the commands' go.mod and go.sum, and refuses, before
  committing, when anything else in the tree changed. The next command
  release (v0.0.3) ships without the binary, and it is removed from
  main.
- The command release's second commit rewrote the command's replace
  block as single-line replaces and dropped the comment above it. It
  now puts back the go.mod and go.sum from before the release.
- The release guard checked only the root of a command tag on the
  proxy; it now checks every first-party module the command requires,
  `secrets` included.
- The command release and its guard asked the public proxy alone in
  name only: an empty `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB` reads as
  unset, so a value in the user's go env file still sent the question
  to origin. Both now run with `GOENV=off`, and the guard's proxy check
  clears a `GOPRIVATE` or `GONOPROXY` the shell exports and no longer
  falls back to `direct`.

## v0.0.2 - 2026-11-03

- **Breaking: agentsession v0.0.37, format 0.20** (#19), with
  agentpolicy v0.0.19, openresponses v0.0.18, agentturn v0.0.35 and
  agenttool v0.0.29, in the root and in `cmd/agentredact`. Every
  redaction this version writes is a session of format 0.20 and has a
  new ID (below), so a store pass writes each
  redaction afresh beside the ones v0.0.1 wrote, which it skips and
  never resumes. Profiles should take a new version with this release,
  since what they write changes throughout (below and the entries
  after this one).
- **Breaking: sessions are named under a key (RFC 0001 0.19, The
  redacted session).** `Redact(p, key, original, existing, ...)` and
  `RedactStore(ctx, st, p, key, opts)` take a `Key`, at least 32 random
  bytes held by whoever holds the originals, one per store of them, and
  refuse the zero one with `agentsession.ErrRedactionKey`: there is no
  default. `redacted_from.session` is the original's keyed pseudonym,
  and the redacted session's ID and every reference into another
  session derive from pseudonyms (`RedactedID`), so a native session ID
  no longer leads to its published redaction. Added: `Key`, `NewKey`,
  `GenerateKey`, `WriteKeyFile` (a new file, mode 0600, never
  overwriting one), `ReadKeyFile` (refusing a file its group or others
  may read, `ErrKeyFile`), `RedactedID`, `OriginalOf` and the option
  `WithResolve`, through which a reference to a session that verifies as
  a redaction keeps its ID; the store pass gives it the store. A `Key`
  never prints or marshals its bytes. Losing the key means the
  redactions made under it cannot be resumed: under a new key every
  original gets a new redacted session.
- **Breaking: replacement blobs are stored with their media type (RFC
  0001 0.16, RFC 0002 Media).** `Result.Blobs` maps a hash to a `Blob`
  (`Data`, `MediaType`), `EntryContext.AddBlob` takes the media type,
  and `Images` gives its placeholder's. `RedactStore` writes them with
  `PutTypedBlob` (`agentsession.TypedBlobWriter`, which every store of
  agentsession v0.0.36 implements) and refuses, with `ErrNoBlobWriter`,
  a store that takes no typed blobs; where the store holds types per
  session it gives the redaction the types of the blobs it names.
  Removed: `BlobWriter`.
- **Breaking: an unmet instruction part is written as text (RFC 0001
  0.14, Every redacted entry).** A part named by the hash of a text the
  redaction cannot resolve on its path, which `Rewriter.Unmet` reports,
  is written as `UnmetPartText` under its id rather than under the
  original's hash, and a keep over parts the redaction does not hold is
  refused (`ErrUnmetKeep`); entries left out are told to the Rewriter
  (`LeftOut`). Removed: `FindingOriginalHash`, which reported the hash
  kept.
- **Breaking: member names reach the redactors (RFC 0001 0.14).** A
  member name that is data is renamed through agentsession's Rewriter
  and `RewriteHeaderStrings`, so an entry holding one is redacted rather
  than refused. Removed: `ErrKeyNotRedacted`. A header member's own name
  is the format's and is kept, reported as `FindingHeaderName`
  (`header-member-name`, at position 0) when the string redactors would
  change it. A collision's error no longer quotes the two names.
- **Breaking: an entry of a session not redacted alongside is left out
  (RFC 0001 0.19, Every redacted entry).** A parents element or a
  copied item naming an entry of another session whose counterparts
  `Redact` was not given loses the reference, which agentsession now
  refuses to keep (`ErrUnmappedCopy`); `FindingForeignReference`
  reports the removal.
- **Breaking: a new root is appended.** agentsession v0.0.31 appends an
  entry whose ID is set and whose parent is empty at the universal root,
  so the store pass appends a redaction that grew one. Removed:
  `ErrRootAppend`.
- **Fixed: a fork redacted without a base no longer carries its
  promise of records.** Its prefix became entries of its own, which the
  original's promise never covered, so an answer to a prefix call the
  origin never dispatched failed with `ErrAnswerNotDispatched` mid-build.
  A fork redacted as a fork of its origin's redaction keeps the base and
  the promise.
- **Breaking: numbered placeholders (#20).** In a redaction `Secrets`
  writes `[REDACTED#<n>]` and `Patterns` `[REDACTED <name>#<n>]`, n
  numbering the distinct values of that kind in the redacted session in
  the order met (`Placeholders`, `NewPlaceholders`), so two instruction
  layer ids holding different values of one kind stay distinct and
  agentsession's `ErrLayersMerged` does not fire, and a reader can tell
  equal values apart from different ones. A resume numbers as a fresh
  redaction does, and a fork of an origin's redaction continues its
  origin's numbering at the base. `StringRedactor` is now `func(s
  string, ph *Placeholders) string`; `Plain` adapts a `func(string)
  string`. Outside a redaction (nil `ph`) the placeholders are
  unnumbered, as before. This changes what every profile using
  `Secrets` or `Patterns` writes.
- Added: `FindingImage` (`image`, #17). A profile with no `Images`
  keeps every image, and each is now reported, once per image, with no
  value: an inline image data URL, a sidecar under an `image_url`, and
  a sidecar blob whose stored type is `image/*` under any item, which
  `Redact` learns through the new `WithMediaTypes` and `RedactStore`
  from the store. `Publishable` is false for such a session unless the
  publisher accepts `image`. It adds a finding and changes no output.
- **Breaking (output): `HomePaths` finds the home in more spellings
  (#12).** After a backslash and an escape letter (`\n`, `\t`, `\r`,
  `\b`, `\f`), as a string holding JSON or shell source writes a newline
  before a path; and in its dash-encoded form, every character but a
  letter or a digit written `-`, as Claude Code names a project
  directory (`-home-example-proj` becomes `-~-proj`) and an agentsession
  jsonl store keys a session (`home-example-proj` after a separator
  becomes `~-proj`), bounded so that `-srv-home-example` and
  `-home-example2` are left alone. agentsession's `export.HomePaths`
  does not do either; this is the one to use.
- **Breaking (output): session IDs in text name their redactions (RFC
  0001 0.19, #11).** Every redaction rewrites, as text, the original's
  own ID and each session ID it references, before the profile's own
  string redactors, to the ID the key and profile derive for that
  session (`agentsession.RedactionNames.ReplaceIDs` over
  `SessionIDsNamed`), so a scratchpad path or a tool output quoting one
  names the redaction. The IDs come from the original alone.
- **Added: identity values (#13).** `Profile.Identity` lists the members
  that name the user (`IdentityMember`: header or entry type,
  namespace, JSON Pointer with `*`, an optional `Extract` pattern,
  `Home` for a path's home directory), and `ClaudeCodeIdentity` is the
  list agentimport v0.0.1's Claude Code converter documents. The values
  are read from each original as the redaction reaches them and every
  spelling of each (any ASCII case, a path's dash encoding, the Go module
  cache's `!` escaping, URL encodings) is replaced with `[REDACTED
  identity#<n>]` after the profile's string redactors; the redacted
  session is then searched for every value the whole original names,
  and what it still holds is reported as `FindingIdentity`
  (`identity-value`), by pointer, with no value.
- **Added: `PII` and replacement counts (#18).** `PII()` is an opt-in
  string redactor for third parties' email addresses, public IPv4 and
  IPv6 addresses (loopback, private, link-local, multicast and
  documentation ranges kept) and separated phone numbers, each written
  `[REDACTED <name>#<n>]`. `Result.Counts` and `SessionReport.Counts`
  count, by kind and with no value, the replacements the string
  redactors made in the whole redaction, recounted on every run
  (`Placeholders.Count` for a redactor writing fixed text, as
  `HomePaths` and a rules file do).
- **Added: verdicts (RFC 0001 0.19).** `Verdict`, `WriteVerdict`,
  `JudgedEntry`, `VerdictID`, `Verdicts`, `RecordedVerdict` and
  `Cleared`: a scan's or a review's judgement is an `outcome` in a fork
  of the redacted session at the last entry judged, with no `redacted`,
  which a redacted-only store refuses; its details count findings by
  kind and name redacted entries, never values. A session that grew
  after it was judged is not cleared until judged again. `RedactStore`
  skips verdict sessions (`StoreReport.Skipped`).
- **Added: the `scan` package (#4).** `Scanner.Scan` runs the
  `trufflehog` binary over a redacted session's file, the blobs it names
  and, optionally, its ATIF documents (`NoPassthrough`), with
  verification and updates off, and keeps each finding as a detector,
  an artifact, the redacted entry and a count, never the value;
  `Result.Verdict` is the scan's verdict (kind `test`), failing on any
  finding. Tests run a stub binary; the real one is used when installed.
- **Added: the `publish` package (#6, the publish part).** `Publish`
  copies a profile's redacted sessions that the store pass holds
  publishable and the required judges cleared to a store holding only
  redacted entries, blobs first with their types, importing or growing
  each, and holds the rest with their reasons; `Published` names each
  by its own ID and head hash, never its original.
- **A verdict clears only the state it judged.** `State`/`StateOf`: the
  head and a digest over every entry on every branch, leaf labels
  aside. `WriteVerdict` records it (`agentredact:covered`) and `Cleared`
  requires it to equal the session's current state, so an entry
  appended on a branch after a scan, which leaves the head in place, is
  not published on the old verdict.
- **A report is tied to the state it read.** `SessionReport.State` is
  the redaction's state when the run left it, and `publish.Publish`
  holds a session whose state is not the report's.
- **Publishing requires a scan by default.** With no `Judges` named,
  `Publish` requires the scan's verdict (`DefaultJudges`); publishing
  with no verdict at all takes `Options.Unjudged`, set by name.
- **The scan fails closed.** A run whose log has no "finished scanning"
  line, a line of output that is not a finding, and a session naming
  blobs scanned without a blob reader are `ErrScan`, never a pass.
- **More found under the default profile.** `HomePaths` finds the home
  through a WSL share (`\\wsl.localhost\<distro>`, `\\wsl$`) and the same
  user's Windows profile (`C:\Users\<name>`, `/mnt/<drive>/Users/<name>`).
  `DefaultPatterns` adds `ExtraSecretPatterns`, applied first: private
  key blocks, PEM or PGP, whole or cut off (to the end of the string),
  Bearer tokens, Hugging Face, Stripe live, GitLab and Slack webhook
  tokens, AWS secret keys named as such and URL passwords; a pattern's
  group named `secret` is replaced alone. `Secrets` finds a value in
  its JSON spellings, once and twice escaped. `TextIdentity`, part of
  `ClaudeCodeIdentity`, harvests the login and host names of shell
  prompts, `ls -l` owners and groups and an env workspace's host
  (system accounts excepted), and `Home` members find a home anywhere
  in a string. `IdentityMember.Anywhere` reads every string of an
  entry.
- A `Key` holds its bytes behind a pointer to a type that formats as
  "…", so one in a caller's unexported field prints no byte under `%+v`
  or slog.
- **Errors name no original.** `Redact` and `RedactStore` write each
  native session ID an error would name as its redaction's ID.
  `SessionReport.Original` and `WaitingOn` are private linking data
  (JSON `private_original`, `private_waiting_on`), and
  `StoreReport.Public` is the report with them taken out, for anywhere
  a report is published.
- Added: `FindingMemberName` (`member-name`): the name of a member the
  format does not define, or of an item's own member, which the format
  keeps, reported when the string redactors would change it, as
  `ErrKeyNotRedacted` once refused it. Such checks run the rules without
  numbering or counting.
- An entry the redaction leaves out takes no placeholder number, so the
  numbers kept do not tell how many distinct values it held.
- **Added: the manifest and the dataset export (#6).** `Manifest`
  (`agentredact/manifest@1`, minimal until agentsession#70 defines the
  shared object) names each published session by its redacted ID and
  head hash, never an original, with the profile, the judges and the
  replacement counts; `NewManifest` builds it from a publish and
  `Check` holds it to the published store. `ExportDataset` writes a
  local directory: per session its ATIF document (NoPassthrough) and a
  Session Trace Simple Format-shaped `trace.jsonl` (sub-agents in
  `subagents/`), an optional backstop through `export.RewriteStrings`,
  the manifest and a dataset card. Nothing is uploaded.
- **Added: the `review` package (#5).** `Reviewer.Review` has the
  caller's model (an openresponses adapter, with the model name the
  caller gives; no default) read a redacted session in chunks with the
  project context the caller passes (`AgentsMD` reads a session's
  AGENTS.md parts), within a token cap the caller must set (no default),
  and keeps each flag as an entry and a kind, never text.
  `Result.Verdict` is a verdict of kind `eval`. A model error, an answer
  it cannot read, a flag naming an entry not shown, and the cap fail
  the review closed.
- **Added: the `agentredact` command (#6)**, a nested module
  (`cmd/agentredact`): `keygen` writes a key file; `redact` runs the
  store pass under the built-in profile (`-profile`, default
  `default@2`: home, default patterns, Claude Code identity members,
  environment and images, plus `-rules`); `scan` runs TruffleHog and
  records verdicts; `publish` pushes to a redacted-only store and writes
  the manifest; `export` writes a local dataset. Every command but
  `export` needs `-key`.
- **A verdict records the state its judge read.** The scan's and the
  review's `Result.State` is the session's state as read, their
  `Verdict` carries it, and `WriteVerdict` requires it and refuses, with
  `ErrStateChanged`, a session in another state.
- **The review's cap counts a byte as a token**, or the response's
  usage where that is more, and caps each request's output to what is
  left, so no request passes it. The review is documented as advisory:
  text in a session can steer the model, and the scan stays the gate.
- **An export is held to what a publish is.** `ExportDataset(ctx,
  private, manifest, dir, opts, rules)` checks each session against the
  store pass's report in its current state, its native entries and the
  judges' verdicts on that exact state (the scan by default), as
  `Publish` does through the same gate, and runs the profile's string
  rules over every document once more. `agentredact export` takes
  `-key` and the profile, and never exports unchecked.
- **More found under the default profile (re-check).** `HomePaths`
  takes any `/mnt/<drive>/Users/<name>` as a home, whatever the name or
  its case (shared profiles aside). `ExtraSecretPatterns` adds
  `redis://:pw@` URLs, `password=` keywords, `curl -u` and Basic
  authorization, AWS secret keys in name/value pairs and session tokens,
  Google `ya29.` tokens and `GOCSPX-` secrets, base64 PEM blocks, and
  Slack webhooks written with `\/`. `TextIdentity` adds prompts without a
  colon, `id`'s names, git author and committer names and emails, and
  what `whoami`, `hostname` and `uname -n` printed, in a transcript or as
  a call's output paired by `call_id` (`IdentityMember.Commands`).
- **Two-step release.** `make release` tags the root and the libraries;
  `make release-command` then releases `cmd/agentredact` with its
  replaces dropped and tidied against the proxy, and restores them for
  the tree. The release guard refuses a command tag holding a replace
  or whose root version the proxy does not serve; the release workflow
  runs `go install` at a command tag.
- **Fixed: identity harvesting no longer takes generic names.** Roles
  and other format vocabulary, system and service accounts, common host
  names, forges and their bots (`GitHub`, `runner`, …), no-reply and
  dotless-domain addresses are never harvested (a real login or host of
  that kind goes unreplaced and unreported, `/home/<login>` paths aside;
  give it to `Secrets`), and a string that is wholly a role or a type is
  never replaced, so a session quoting
  `user@host:~$` keeps its roles and `Committer: GitHub` its github.com
  URLs. A call's output is harvested only for the identity commands it
  runs first (`whoami && ls` takes the login, not the files).
- **Round 4 forms.** `HomePaths` takes any `<drive>:\Users\<name>`
  (JSON-escaped too) as a home, and a profile name holding spaces up to
  the separator after it; `Home` identity members find such homes.
  Prompts `user@host dir %` with no `~` or `/`, `*PASSWORD=`/`*_PWD=`
  keys, JSON `"password": "x"` and YAML `password: x`, AWS secret keys
  in YAML `name:`/`value:` pairs, and every line of a wrapped base64
  PEM block are found.
- **Less over-redaction.** A Basic credential is found only after
  `Authorization`, so "a basic implementation" is kept; a password that
  is the word itself (`password=password`) and a comparison
  (`password==""`) are kept.
- `make release-command` refuses before changing anything unless HEAD
  contains `origin/main`, the command tag is new locally and on origin,
  and the public proxy serves the root and every library at the version
  (`GOPROXY` forced, `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB` cleared); a
  later failure prints how to undo it. `make guard-test` runs its tests.
- `make release-command` refuses a branch other than `main`, and
  honours `RELEASE_PROXY` only under `RELEASE_COMMAND_TEST=1` with a
  `file://` origin, refusing it otherwise; its undo line prints once.
- A Windows profile name holding spaces is taken up to its separator,
  the end of the string or line, or a quote, so a surname no longer
  survives at the end; `bash -lc whoami` (as Codex runs it) is
  harvested; a password from a shell expansion, a variable or an
  environment lookup (`pwd=$(pwd)`, `password=os.environ[...]`) is kept
  as code.
- **Closed-set members are kept (agentsession v0.0.37, format 0.20).**
  The Rewriter no longer hands a redactor the members whose value is
  drawn from a closed set (an item's `role`, `status` and `type`,
  `omit.reasoning`, `include` elements, …), so a rule matching such a
  word, `Secrets("assistant")` say, leaves roles as written. The
  identity redactor's own guard against replacing a role or a type is
  kept.
- **Profiles take a new version.** #20, #12, #11 and #13 change what a
  profile writes (with the keyed names, every redaction is a new session
  anyway): name the profiles you redact with under a new version, such
  as `default@2`, so `redacted_from.profile` names the rules that wrote
  the session.
- Tests: a custom entry carrying a call's `call_id` leaves with the call
  (RFC 0001 0.15), and a compaction keeps its `trust` when its entries
  are left out.

## v0.0.1 - 2026-10-25

- Added: the repository scaffold. `docs/plans/agentredact.md` is the
  design, written against agentsession v0.0.28 (format 0.13): the
  redactors (#2), the store-wide pass (#3), the scan (#4), the review
  (#5), and the manifest and publish (#6). The `agentredact` package
  holds its documentation alone; no API yet. `make deps` holds the
  module to the standard library, agentsession, openresponses and
  agentpolicy.
- Added: `Profile`, a named, versioned redactor set, and
  `ValidateProfileName` (`<name>@<version>`, version an integer from 1).
- Added: the string redactors `Secrets` (exact values, longest first);
  `HomePaths` (paths under home become `~`-relative, home bounded on
  both sides, any of `/`, `\`, `\\` and `\/` between segments, a drive
  letter in either case); `Patterns` and `DefaultPatterns`, each match
  written `[REDACTED <name>]`, over `DefaultSecretPatterns`, a copy of
  agentpolicy v0.0.17's `guard.DefaultSecrets` that a test pins; and
  `ParseRules`, git-filter-repo's `--replace-text` format, `glob:`
  included, refusing what filter-repo would silently misread, with
  errors naming the line.
- Added: a profile's joined string function (`Profile.StringFunc`,
  `Chain`) keeps a base64 data URL's payload as it is and gives its
  media type and parameters to the redactors, so a pattern matching an
  inline image's payload by chance does not corrupt it.
- Added: the `EntryRedactor` and `HeaderRedactor` interfaces;
  `Environment`, which blanks an env entry's cwd, vcs, files, tools and
  harness members, keeps workspace substitutions as placeholders
  numbered along the entry's path, and blanks the header's cwd; and
  `Images`, which replaces whole-string inline images with a placeholder
  data URL and reports sidecar ones.
- Added: `Redact`, which applies a profile to one session in memory: a
  new header with `redacted`, `redacted_from` and the derived ID, its
  unknown members' names renamed; one redacted entry per original entry
  marked `[n]`, references re-pointed, request hashes recomputed
  (cleared where the original's did not verify); an entry holding a
  member name the redactors would change refused with
  `ErrKeyNotRedacted`; and resuming an existing redaction by appending
  only the entries past its highest position. A fork is written without
  a base; writing a fork of a redaction is the store pass's (#3), which
  adds that mode.
- Added: `Finding`, local reports of what `Redact` kept: sidecar
  references, inline non-image media, image data URLs inside longer
  strings, references into other sessions, extension entries, and
  instruction parts that keep the original's hash.
- Changed: `make deps` checks what the tests import too.
- Added: structural redactors. `StructureRedactor`, an `EntryRedactor`
  that `Redact` finds by type assertion in `Profile.Entries`, returns
  the entries to write in an entry's place (`Made`, `[]` for one
  added), none to leave it out, or `Block()` to fold it into a block
  placeholder; `LeaveOut` and `BlockOut` are the built-ins, and
  `StructureRedactorFunc` the adapter. A block placeholder is a custom
  entry under `PlaceholderNS` (`agentredact`) marked with the positions
  it stands for, `[[from, to]]` where consecutive, written once a kept
  entry follows its run on the path and withheld while the run is open.
- Added: session redactors, in the new `Profile.Sessions`:
  `SessionRedactor`, `KeepLeafPath` and `DropBranches`. They leave out
  whole branches before any entry is redacted, held to the group rules
  before anything is written. `KeepLeafPath` keeps the path's own
  records that sit off it, such as a call's dispatch on a branch a retry
  rewound past, where they sit, and refuses one it cannot keep in place.
  A run's end left out with its parent leaves the run open on the kept
  path, under any session redactor.
- Added: what is left out stays valid. A call leaves with its output,
  dispatches, decisions and links, a queued input with the items drained
  from it, a response with all its items, a run's end with its start. A
  reference to an entry left out names its block placeholder; with
  none, a label or outcome naming it is left out too, and a `judged_by`
  target, a `parents` element, a `queued_from` or an omit item is
  removed. A run end's pending list and reason, a compaction's pinned
  items (failing closed) and first_kept, and omit lists are carried
  through; a resumed run whose segment is left out whole gets no
  placeholder. What would break a rule is refused by name:
  `ErrSplitsCall`, `ErrSplitsQueued`, `ErrSplitsResponse`,
  `ErrSplitsRun`, `ErrLeavesOutConfig`, `ErrLeavesOutCompaction`,
  `ErrGroupHead`, `ErrFirstKept`, `ErrNoPlace`, `ErrBreaksRecords`,
  `ErrSessionRedactor`.
- Added: findings, with no value, for what restates entries left out:
  a branch summary of a branch left out, a compaction over entries left
  out before `first_kept`, an entry converging one left out, a pinned
  item matching no entry, and a trigger copied from a queued input left
  out.
- Changed: `Redact` resumes by replaying the positions an existing
  redaction covers, ranges included, rebuilding each entry a fresh
  redaction writes there and requiring an entry of the same ID, so a
  resume equals a fresh redaction byte for byte with entries left out
  and runs withheld. One that differs, as with a profile reused for
  changed rules or after a `KeepLeafPath` leaf moved to another branch,
  is refused with `ErrResumeDiverged` before anything is written.
- Changed: `Images` replaces sidecar images too, with a sidecar
  reference to the placeholder's bytes, and `Redact` returns the blobs
  the redacted session needs in `Result.Blobs`, keyed by hash, through
  the new `EntryContext.AddBlob`. Sidecar media that is not an image is
  kept and reported.
- Added: `RedactStore`, the store-wide pass (#3). It keeps one
  redaction per original under a profile in the same store, creating
  the missing ones through the store's `agentsession.Importer` and
  appending what originals added since with `Store.Append`; a rerun
  with nothing new writes nothing. Redacted sessions are skipped. Each
  original is redacted after the sessions it hashes over (its fork's
  origin, those its `parents` name), and `StoreOptions.Select` narrows
  the originals, taking their dependencies along. Blobs a redaction
  made are written first through the store's `PutBlob` (`BlobWriter`,
  which the cas store has); in a store without one such a redaction is
  not written (`ErrNoBlobWriter`). `StoreReport` gives per session the
  entries and blobs written, whether it was up to date, the findings of
  the whole redaction on every run, its warnings and the native entries
  its redaction holds. `Publishable` is false while it holds a native
  entry, waits, or holds a finding of a kind
  `StoreOptions.AcceptFindings` does not accept. A session that fails
  stops its dependents (`ErrDependency`) and no other; sessions in a
  cycle report `ErrCycle`. A session naming an entry of a session the
  store does not hold, or a fork whose origin the store does not hold
  or whose base its snapshot lacks, waits (`WaitingOn`), with nothing
  written, and so do its dependents. A redaction that grew a new root
  is refused before writing (`ErrRootAppend`), a known limit until
  agentsession appends a root. The redaction is released however a
  write ends; after appends, where the store has `SetHead`, its head is
  set to where an import of the same file puts it. Planning reads one
  session at a time; each is read in full at its turn.
- Added: `WithOrigin` and `Origin`: `Redact` writes a fork as a fork of
  its origin's redaction, at the entry standing for its base, sharing
  its prefix, with its own entries counting positions in the fork's
  file order. The prefix's fates come from replaying the origin's
  redaction up to the base (`ErrOriginBehind` when it does not reach
  it); a base the origin's redaction dropped is `ErrBaseLeftOut`. A
  redaction resumes in the mode it was written in.
- Changed: `Redact` writes every reference to another session,
  `parent_session`, a link's `session` and a `parents` element's
  session, as the redaction the profile derives for it, whether or not
  that session is at hand, so no original session ID is kept.
- Added: `WithAlongside` and `Alongside`: the entry a `parents` element
  names in another session is re-pointed through that session's new
  `Result.Counterparts`; one left out there is removed and reported,
  one it does not hold is `ErrUnmappedRef`, and without the
  counterparts it is kept and reported.
- Added: `Finding.Kind`, a stable `FindingKind` (`sidecar-media`,
  `inline-media`, `embedded-image`, `original-hash`,
  `foreign-reference`, `extension-entry`, `restates-left-out`,
  `redactor`). `Redact` reports the findings of the whole redaction on
  every call, a resume's replayed entries included.
- Changed: no error from `Redact` names an entry of the original by its
  hash: it is named by its position, and any other hash is elided.
- Changed: a redaction whose append stopped between a block placeholder
  and the kept entry closing its run resumes, rather than reading as
  diverged.
- Added: the nested module `agentredact/secrets`, standard library
  only (`make deps` and a test hold it there): a streaming secret
  redactor for what a process holding secrets writes back. `New` takes
  the values by name and finds each in every spelling a JSON encoder
  writes it in (Go's with and without HTML escaping, `\/`, Python's and
  PHP's ASCII forms, JavaScript's); `Redact`, `String` and `Reader`
  (a line at a time, a long line in pieces split where no spelling
  reaches across, following a value whose end begins another back past
  both, so the reader's output is the whole line's)
  replace them with `[REDACTED NAME]`, and a callback hears each by
  name; `Exact` and `WithPlaceholder` change what is matched and
  written. It is dax's box host's redactor, moved here so agentworkspace
  and the box host share one (#14). A backstop: a value encoded
  otherwise is not found.
- Changed: `Secrets` is built on `agentredact/secrets` (exact, one
  placeholder); its output is unchanged.
- Changed: the repository releases two modules at one version from one
  commit, `vX.Y.Z` and `secrets/vX.Y.Z`; the root requires secrets at
  exactly that version. `make release` bumps, guards and tags both,
  `make extracted` builds each module the way a consumer gets it, and
  `make replaces` and `make guard-test` join `make check`.
