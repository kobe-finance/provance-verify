# provance-verify

Check a Provance evidence bundle **offline**, without trusting Provance's
database or servers. Apache-2.0 (see `LICENSE` and `NOTICE`). One dependency:
`cryptography`; everything else is the Python standard library.

Public repository: <https://github.com/kobe-finance/provance-verify>.
More about Provance evidence: <https://provancelabs.org/evidence>.

An evidence bundle is what Provance gives you for an export or a Synthetic
batch: every provenance record needed to trace each exported line back to its
first inputs (gold standards, ontology, scenario register, domain
configuration, model calls), the chains they are on, the signed seal over the
output, and a signed checkpoint timestamped by an RFC 3161 time-stamp
authority. It holds hashes, ids, versions, counts and verdicts only: no
conversation text, prompt or reviewer note. Hashes of guessable values
(drafts before de-identification, raw uploads, review decisions) are the
organisation's keyed hashes (HMAC-SHA256, `keyed_by` names the key).

## Install

Python 3.12 or later.

```bash
pip install git+https://github.com/kobe-finance/provance-verify
pip install 'provance-verify[parquet,xlsx] @ git+https://github.com/kobe-finance/provance-verify'
#   [parquet] also reads Parquet files in an export archive or a sealed output (pyarrow)
#   [xlsx] also reads Excel workbooks in an export archive or a sealed output (openpyxl)
```

Pin a release with `@<tag>` after the URL. A PyPI release
(`pip install provance-verify`) will follow.

## Offline by design

The verifier makes no network connection unless you ask it to fetch the key
set (`--fetch-keys`, below). It reads only the files you give it: the bundle,
your copy of Provance's public key set, the timestamp authority's certificate
and, optionally, the export archive. Fetch the key set and the TSA certificate
yourself, once, from their sources; then verification can run on an
air-gapped machine.

### Where the key set comes from

Provance publishes its production key set (the current key and every retired
key) in two places:

| Source | URL |
|---|---|
| Static mirror on the website (kept when the API is unavailable; never drops a retired key) | `https://provancelabs.org/.well-known/provance/keys.json` |
| The API | `https://api.provancelabs.org/v1/engine/provenance/public-key` |

Both hold the same JSON. The verifier uses, in order:

1. `--keys FILE`: your saved copy. Nothing is fetched.
2. `--fetch-keys`: the mirror, then the API if the mirror cannot be read or
   does not hold a valid key set. `--keys-url URL` (repeatable) replaces that
   list, for example with a staging API. When a signature names a key the
   first set does not hold (a new key that signed before the mirror was
   refreshed), the later sources are asked once and only the missing keys
   are added; a key the first set holds is never replaced. Only https URLs
   are fetched, and the sources used are printed with the result (`Key set: ...`). TLS uses your
   Python's certificate store: on a python.org build for macOS, run its
   `Install Certificates.command` once, or set `SSL_CERT_FILE`.

Every key's id is recomputed from the key itself whichever source it came
from. The TSA certificate is never fetched: get it from the TSA itself.
`https://provancelabs.org/.well-known/provance/index.json` lists the TSA
certificates production pins, with their SHA-256 fingerprints, so you can
check the one you have.

URIs inside a bundle (in-toto predicate types, statement types, PROV
namespaces) are identifiers, never fetched. Bundles sealed before 2026-10-22
name Provance's predicates under the earlier `.com` domain in place of
`provancelabs.org`; sealed evidence is append-only, so those bundles keep
their URIs and the verifier accepts both forms (`provance_verify/legacy.py`).
Nothing is ever contacted at either domain.

## Verify an export

```bash
# 1. Download the bundle and the export from Provance (signed in, or with an API key):
#    GET /v1/format/export/{job_id}/evidence  -> ds_evidence.zip
#    GET /v1/format/export/{job_id}/download  -> ds_export.zip
# 2. Get Provance's key set yourself (it is public); never use the copy inside the bundle:
curl -s https://<provance-api>/v1/engine/provenance/public-key > provance-keys.json
# 3. Get the timestamp authority's certificate from the TSA itself
#    (development uses FreeTSA: https://freetsa.org/files/cacert.pem).
# 4. Verify:
provance-verify ds_evidence.zip --keys provance-keys.json --tsa-cert tsa.pem --export ds_export.zip
```

A batch's bundle (`GET /v1/synthetic/batches/{batch_id}/evidence`) is checked
the same way, without `--export`.

A `/convert` or `/dispatch` output carries its own seal (in the response, and
in the dispatch manifest). Check the files you received against it:

```bash
provance-verify --seal seal.json --keys provance-keys.json output.jsonl
# dispatch: give the files in the order of the response's `locations`
provance-verify --seal seal.json --keys provance-keys.json ds_openai_chat.jsonl ds_parquet.parquet ds_xlsx.xlsx
```

A `.parquet` or `.xlsx` file's leaves are its rows, read back (Parquet needs
`provance-verify[parquet]`, Excel `provance-verify[xlsx]`); any other file's
are its lines. Keep the extension: save a `/convert` Excel output (its
base64 `content`, decoded) as `.xlsx`.

## Verify an evidence pack

An Engine project's technical-file evidence pack (EU AI Act Annex IV, Cyber
Resilience Act Annex VII) comes as a bundle of scope `evidence_pack`: the
pack, the provider's statements, the cited document in Markdown, HTML, DOCX
and PDF, every record the pack cites, and the pack's seal.

```bash
# GET /v1/engine/projects/{project_id}/evidence-packs/{pack_id}/download?format=bundle -> pack.zip
provance-verify pack.zip --keys provance-keys.json --tsa-cert tsa.pem
#   Evidence pack <id> (eu_ai_act_annex_iv): 23 section(s): ...; each status follows from its evidence and statement.
#   All 23 citation(s) resolve to records in this bundle with the cited hashes (9 format-1 record(s) recomputed ...
```

Engine artefact versions, approvals, the Concept Prompt and intake are
**format-1** records. A pack that cites one carries it as a *legacy line* in
`legacy/<chain>.jsonl`, and the verifier recomputes its hash with the
published rule:

```
record_hash = SHA-256( prev_hash | project_id | record_type | subject_id | content_sha256 | details | created_at_utc )
```

joined by `|` as UTF-8 text, with `prev_hash` and `content_sha256` empty when
absent, `details` exactly as given in the line (the database's own JSON text,
never re-serialised) and `created_at_utc` as `YYYY-MM-DDTHH:MM:SS.ffffff`.
Every field except `details` has a shape without a `|` (64 hex, a UUID, a
lower-case type, a time; `subject_id` must not hold one), so the text splits
back into the fields one way only; a line that breaks a shape fails. The line
must be the leaf at its `position` in the chain the checkpoint signed, and its
`prev_hash` the leaf before it.

The documents are not re-rendered: their SHA-256 are in the signed manifest
(`subject.evidence_pack.documents`), and the Markdown and HTML documents must
name the pack and its result hash. Provider statements are the provider's own
words: their hashes are checked, their truth is not.

**Standard forms.** Bundles made since the in-toto and OSCAL alignment also
list three more documents of the pack. A verifier that predates them checks
their SHA-256 like any document; this one also checks what they say:

| File | Check |
|---|---|
| `pack/pack.intoto.json` | a DSSE envelope around an in-toto Statement v1 with the predicate type `https://provancelabs.org/attestations/evidence-pack/v1`, signed by a key in **your** key set; its subject is `provance:evidence_pack/<pack id>` with the pack's result hash, and its predicate (the pack's ids, hashes, catalogue, totals and section statuses) agrees with the pack |
| `pack/oscal-assessment-results.json`, `pack/oscal-assessment-plan.json` | OSCAL 1.1.2 Assessment Results and Plan naming this pack and result hash (props in `https://provancelabs.org/ns/oscal`): one finding per section with the section's status and the OSCAL state it maps to, one observation per cited record with its hash, and the plan reviewing exactly the pack's sections |

A record's attestation (`attestations.dsse.jsonl`) may also be written as
SLSA Provenance v1 (`https://slsa.dev/provenance/v1`) with the build type
`https://provancelabs.org/buildtypes/<record_type>/v1`; it is read back to
the generation form and checked the same way (`provance_verify/slsa.py`
documents the mapping).

## Verify a rule release or pack version

Provance's rule library signs each imported catalogue version (a **rule
release**, `https://provancelabs.org/rules/release/v1`) and each rule pack
version (`https://provancelabs.org/rules/pack-version/v1`). Saved as JSON
(`statement`, `signature`, and optionally `statement_sha256`, the release's
`rules` as digest views, the pack version's `members` and its `release`):

```bash
provance-verify rule-pack-version.json --keys provance-keys.json
```

| Layer | Check |
|---|---|
| signature | the statement is a release or pack version signed by a key in **your** key set, at its `created_at` |
| statement | it names its release (source, version, file SHA-256, rule count, `rules_sha256`) or its pack version (pack, version, file SHA-256, release, members in position order with unique refs) |
| content | the unsigned parts agree: `statement_sha256`; a release's rules hash to `rules_sha256` (RFC 8785 of the digest views in position order) and are `rule_count` many; a pack version's members are the signed ones |
| release | a pack version given with its release: the release checks out, is the one the pack version names, and holds every member's rule |

It proves Provance's key signed the release or pack version and that the
rules or members given are the ones signed; not that a rule's text is the
publisher's (only its SHA-256 is pinned) or that the release is published.

## Verify an AI register snapshot

A signed snapshot of an organisation's AI register comes as a bundle of scope
`register_snapshot`: `register/snapshot.json` (every AI system's current
version and its EU AI Act tier decision, with the second person's approval
when an override needed one), each entry's `ai_system` record and its
`ai_risk_classification` records, and the seal on the organisation's chain
`register:org`, whose record cites the document by its SHA-256.

```bash
# POST /v1/platform/ai-register/snapshots, then
# GET /v1/platform/ai-register/snapshots/{snapshot_id}/download -> snapshot.zip
provance-verify snapshot.zip --keys provance-keys.json --tsa-cert tsa.pem
#   The register snapshot <id> lists 3 AI system(s): each one's current version and tier decision is the one ...
```

Each entry's content and each decision body are re-hashed (RFC 8785, SHA-256)
and must be what their records on `register:<entry id>` name. The snapshot
proves which systems and decisions the organisation had recorded, not that
the register is complete or a tier right: each tier is a person's decision,
evidence and not legal advice.

## Where the keys come from

Use a key set you obtained yourself. Provance publishes its production keys in three places run by different
parties: [`keys/production.json`](keys/production.json) in this repository, the website mirror
`https://provancelabs.org/.well-known/provance/keys.json`, and the API. [KEYS.md](KEYS.md) lists each key's id and
fingerprint and says how to compare the three.

## Verify a Scan attestation

A completed Provance Scan run is attested by an in-toto Statement about the
repository at the commit, signed in DSSE and recorded on the repository's
provenance chain. The predicate type says who produced the results:

| Predicate type | Trigger | Results |
|---|---|---|
| `https://provancelabs.org/attestations/scan/v1` | `push`, `manual`, `pull_request`, `merge_group` | scanned by Provance from GitHub |
| `https://provancelabs.org/attestations/scan-self-reported/v1` | `cli` | reported by the uploader's `provance scan` CLI; Provance received them (for a repository connected to the organisation, at a commit GitHub confirmed on its default branch) but did not scan the commit |
| `https://provancelabs.org/attestations/scan/v0` | `push`, `manual` | scanned by Provance from GitHub (runs attested before Scan v1) |
| `https://provancelabs.org/attestations/scan-self-reported/v0` | `cli` | as `scan-self-reported/v1` (uploads attested before Scan v1) |

A v1 Statement also attests the run's obligation results (`obligations`: the
obligation set version, the SHA-256 of the rule map and of the results, a
`total` that must equal the sum of `by_status` and of `by_obligation`, and an
optional `extensions_sha256` for the policy's run-time extensions), the
detector engine version, and for a pull request's run `pull_request`
(`number`, null for a merge queue run, and `base_sha`). The verifier checks
the extensions hash's format only: it does not hold the policy.

provance-verify prints the trigger and the kind of results, and **fails a
self-reported (CLI) attestation unless you pass `--allow-self-reported`**:

```bash
# GET /v1/scan/runs/{run_id}/attestation  -> attestation.json
provance-verify attestation.json --keys provance-keys.json --tsa-cert tsa.pem \
    --repository acme/api --commit 0123456789abcdef0123456789abcdef01234567
#   Trigger: push; results: provance_scanned (scanned by Provance from GitHub).

# A CLI upload's attestation: accept self-reported results explicitly.
provance-verify cli-attestation.json --keys provance-keys.json --tsa-cert tsa.pem --allow-self-reported
#   Trigger: cli; results: self_reported (reported by the uploader's CLI, not scanned by Provance).
```

| Layer | Check |
|---|---|
| envelope | the DSSE signature over the pre-authentication encoding is by a key in **your** key set |
| statement | an in-toto Statement v1 with a scan predicate type, one subject `git+https://github.com/<owner>/<repo>` with a `gitCommit` digest, and every predicate member; for v1, the engine version, the obligations (counts that add up; null only for `cli`) and `pull_request` exactly for `pull_request` and `merge_group` runs |
| results | the trigger matches the predicate type (`cli` is self-reported; `push` and `manual`, and under v1 `pull_request` and `merge_group`, are Provance's scan); self-reported results fail unless `--allow-self-reported` is given |
| record | the `scan_attestation` record's hash recomputes; it is this run's, on the repository's chain `scan:<GitHub repository id>`, and its subject is the SHA-256 of the envelope's payload (a statement changed and re-signed fails here) |
| chain | the record's leaf is at its position in the chain's tree (RFC 9162 inclusion path) |
| checkpoint | the checkpoint is signed, holds this chain's tree for the same tenant, and that entry is in its signed root |
| timestamp | the checkpoint's RFC 3161 token, as for a bundle |
| expected | with `--repository` or `--commit`: the attestation is about that repository and commit |

Exit status: `0` verified, `1` a check failed, `2` the input could not be
read. `--json` prints the result as JSON. `--require-timestamp` fails when a
checkpoint is not timestamped (or no `--tsa-cert` is given) instead of
warning.

### A public repository's latest attestation

A public repository with a Provance Scan badge also serves the attestation of
the run its badge dates, with no account:
`GET /v1/scan/public/{owner}/{repo}/attestation` (format
`provance-scan-public-attestation`). It is the signed Statement: the run's
record, its chain path and the checkpoint's chain entries carry the
organisation's id, so they are withheld. provance-verify checks layers
`envelope`, `statement`, `results` and `expected`.

Format version 2 adds an `anchor` once a checkpoint covers the run (at most
an hour after it). Provance keeps a second Merkle tree with no organisation
id: one leaf per attested push or manual run of a public repository, naming
the repository, its GitHub id, the commit, the run, the SHA-256 of the signed
Statement and its `scanned_at`. Every checkpoint (statement version 2) signs
and RFC 3161-timestamps that tree's size and root. The anchor holds the leaf,
its inclusion path in the first checkpoint that covers it, that checkpoint's
statement, signature and token, and a consistency proof to the latest
checkpoint. provance-verify then also checks layers `anchor` (the leaf names
this Statement, the checkpoint signature, the inclusion and consistency
proofs) and `timestamp` (the token, against `--tsa-cert`), so the Statement
is shown to exist by the timestamp's time. `--require-timestamp` fails a
document with no anchor, or whose checkpoint has no valid token.

Version 1 (no anchor yet) gets a warning that the Statement is not shown to
be committed or when it was made; ask the organisation for the full
attestation, or fetch it again after the next checkpoint.

```bash
# GET /v1/scan/public/acme/api/attestation  -> acme-api-attestation.json
provance-verify acme-api-attestation.json --keys provance-keys.json --repository acme/api \
  --tsa-cert tsa-root.pem --require-timestamp
```

### A pull request's check

Provance's check on a pull request (`GET /v1/scan/checks/{id}/proof`, format
`provance-scan-check`) proves what the check decided, about which run, and
who overrode it. It holds the check's `result`, its `scan_check` record with
the record's chain path and checkpoint, the head run's full attestation, and
each override's `scan_check_override` record with its own proof.

```bash
# GET /v1/scan/checks/{check_id}/proof  -> check-proof.json
provance-verify check-proof.json --keys provance-keys.json --tsa-cert tsa.pem --require-timestamp
#   Check <id> (pull_request, pull request #9) at head commit aaaa...: conclusion failure, 1 blocking ...
#   Overridden by a person 1 time(s) at this head commit.
```

| Layer | Check |
|---|---|
| record, chain, checkpoint, timestamp | the `scan_check` record, as for an attestation |
| head_attestation | the head run's attestation verifies, every layer |
| check | the SHA-256 of the result's RFC 8785 form is the record's subject; the record is on `scan:<GitHub repository id>`; the head attestation is the head run's, about the repository at the head commit, and the record names its Statement by the payload's SHA-256; each override names this check, its head commit, its reason's SHA-256 and the blocking results it overrode, and was made by a person |
| override_record, override_chain, override_checkpoint, override_timestamp | each override's record, as for the check's |

The proof cannot show that no override was left out: a later override is a
later record on the same chain, which the organisation's evidence bundle
shows.

## Verify a Monitor hour, incident or report

Three more Monitor proofs carry an item, its record on the system's chain `monitor:<system id>`, the record's
chain path and the timestamped checkpoint that holds it. provance-verify reads each by its `format`:

| Proof | Format | Layers |
|---|---|---|
| An hour's seal | `provance-monitor-window-proof` | `seal` (this system's signed seal of this hour; an hour with no events has tree size 0 and the empty tree's root), `record`, `chain`, `checkpoint`, `timestamp` |
| An incident | `provance-monitor-incident-proof` | `incident` (every action of this incident, numbered from 1, opened first and then only the workflow's steps), `record` (each action's record names its body by SHA-256), `chain`, `checkpoint`, `timestamp` |
| A post-market report | `provance-monitor-report-proof` | `report` (the content hashes to `content_sha256` and is this system's report for the period), `record`, `chain`, `checkpoint`, `timestamp` |

```bash
provance-verify incident-proof.json --keys provance-keys.json --tsa-cert tsa.pem --require-timestamp
```

An incident proof shows the actions recorded, in order; it cannot show that a late report was not due earlier
(the clocks are the organisation's to read), and a report proof shows the report as built, not that its
figures are complete.

## Verify one Monitor event

`GET /v1/monitor/events/{id}/proof` proves that one runtime event was recorded as stored, without the rest
of its hour. The proof holds:
- the event in its canonical form;
- its leaf index and RFC 9162 audit path;
- the hour's signed `monitor_window` seal.

provance-verify checks seven layers:
- `event`: the event's RFC 8785 SHA-256 is its leaf;
- `inclusion`: the path leads to the sealed root;
- `seal`: the statement is this system's seal of this hour with that root, and its signature verifies;
- `record`: the seal's ledger record is intact and names this seal;
- `chain`: the record is in the system's chain tree;
- `checkpoint`: the first checkpoint covering it is signed and holds that tree;
- `timestamp`: the checkpoint's RFC 3161 token checks against `--tsa-cert`.

A proof made before the API carried its checkpoint (it has no `format`) gets only the first three layers,
with a warning.

```bash
provance-verify event-proof.json --keys provance-keys.json --tsa-cert tsa-root.pem --require-timestamp
```

## Verify a matrix approval statement on its own

When a compliance matrix is approved, the Rules page lets a member download
the signed statement (`matrix-approval-<score>.json`: the statement, its
signature and key id, and unsigned copies of the approval id, project, score,
approver, time, statement SHA-256 and ledger record id). Check it offline
with only your key set:

```bash
provance-verify matrix-approval-1a2b3c4d.json --keys provance-keys.json
```

| Layer | Check |
|---|---|
| signature | the statement is a compliance matrix approval (`https://provancelabs.org/rules/matrix-approval/v1`) signed by a key in **your** key set, by `key_id`, at the statement's `approved_at` (a key retired before then fails) |
| statement | it names its approval, tenant, project, score (with input and result SHA-256), rule set and decisions, and signs no decision on a high-severity gap that was carried from an earlier score and not confirmed by a person |
| file | the unsigned members (`id`, `project_id`, `score_id`, `approved_by`, `approved_at`, `key_id`, `statement_sha256`) agree with the signed statement |

**What this does not prove without the evidence bundle:** that the signed
score hashes are those of the score recorded in the project's ledger, that
the signed gap decisions are exactly the decisions recorded before the
approval (and none after), or that the ledger records this approval at all.
The verifier prints this with every verified statement. For those, verify the
project's evidence bundle (its `rules` layer checks the same approval against
the recorded score and decisions). The statement carries no timestamp, so
`--require-timestamp`, `--export`, `--repository`, `--commit` and
`--allow-self-reported` are refused for it.

## What is checked

| Layer | Check |
|---|---|
| manifest | `manifest.json` is signed by a key in **your** key set (chosen by `key_id`; a key inside the bundle is never used; a retired key only verifies what was made before it was retired; a signing time that is missing, unreadable or has no time zone fails as `malformed` against a retired key), and every other file matches its SHA-256 there, with none missing or added |
| records | every record's hash is SHA-256 over its RFC 8785 (JCS) form |
| chains | each chain's record hashes (`chains/*.leaves`) give the RFC 9162 Merkle root the anchor checkpoint signed; every record is at its position; every record links to the one before it (`prev_hash`) |
| checkpoints | each checkpoint's statement is signed, and each chain entry is included in its signed root; after a database restore, each restore note the bundle carries is signed by a key in your key set and is the statement its record names |
| timestamp | each checkpoint's RFC 3161 token is over SHA-256 of exactly that statement, with its nonce; the CMS signature verifies; the signer has the critical time-stamping key usage and chains to the certificate you gave, valid at the token's time |
| consistency | each earlier checkpoint's tree of a chain is a prefix of the anchor's (RFC 9162 consistency proof) |
| seal | the seal is signed, its leaf kind is one its scope seals (`record_hash` for a batch or evidence pack; `line_or_row`, or `jsonl_line` on output seals stored before SDK-020, for an export), its leaves give its root, and it is recorded on the chain |
| lines | every exported line names the record of its version, or carries a label such as "recorded before provenance tracking"; with `--export`, every line's bytes, every file and the archive match |
| trace | every input a record cites (another record, a stored version) is in the bundle with the hash it was cited with, or is listed as having no record |
| attestations | every in-toto Statement in `attestations.dsse.jsonl` is DSSE-signed by a key in your set and agrees with the record or output it describes; a retired key is checked against the manifest's `created_at`, since the envelopes are signed when the bundle is made |
| assurance | the signed assurance summary names this seal and archive |
| evidence_pack | format-1 records carried as legacy lines recompute by the format-1 rule and sit at their place on their chain. For a bundle of scope `evidence_pack`: `pack/pack.json` hashes to the result its `evidence_pack` record names (with its input hash, seal and statements); every provider statement matches its SHA-256, the statements are the ones the sections name, and each was written for the section that shows it (or, for a section that shares another's statement, such as the CRA's Annex I Part II(5) to (7) showing Annex VII 2(b)'s, for the section it names); every citation resolves to a record in the bundle with the cited hash and type, and each section's facts cite exactly its evidence; the seal covers exactly the cited records in citation order; each section's status follows from its evidence and statement; the documents match the manifest. Other bundles pass it |
| register | For a bundle of scope `register_snapshot`: `register/snapshot.json` hashes to the result the seal's record cites; the seal is the snapshot's on `register:org`; every entry's content and tier decision (and approval) hash to what their `ai_system` and `ai_risk_classification` records on the entry's chain name; an approval approves the decision it is listed with, and the tier shown is the one decided; the seal covers exactly those records in document order. Other bundles pass it |
| rules | Engine rule records (`rule_set`, `rule_score`, `gap_decision`, `matrix_approval`) agree with each other; each compliance matrix approval's statement is signed by a key in your set, is the one its record names, names a score whose record is in the bundle with the signed hashes, and signs exactly the latest gap decisions recorded before it, with none recorded after it. A gap decision carried to a new score (`source` `carried`) must copy a decision that is in the bundle, earlier on the chain, with the SHA-256 it names and the same rule, decision and reason hash; no approval may sign a carried decision on a high-severity gap that a person has not confirmed. Bundles without rule records pass it |

What it shows: the output is exactly what was sealed; the records behind it
are the ones on Provance's chains; those chains were as they are now when the
timestamp authority stamped the checkpoint, so they were not rewritten
afterwards, even by someone holding Provance's signing key.

What it does not show: anything a record does not say. Lines labelled
"recorded before provenance tracking" have no records, and nothing is
claimed about how they were made.

## Bundle format (`provance-evidence-bundle`, version 1)

| File | Content |
|---|---|
| `manifest.json` | scope (`export`, `batch`, `evidence_pack` or `register_snapshot`) and id, tenant, the output (archive and file hashes), the seal, each chain (tree size and root), the checkpoints used, stored versions cited without a record (with their label), every other file's SHA-256; `signature` over its RFC 8785 form without the signature |
| `records/<chain>.jsonl` | one record per line: `position` on the chain, `seq`, `record_id`, `record_hash`, `record` (format 2: subject, activity, inputs, model call, policies, actor, outcome) |
| `chains/<chain>.leaves` | the chain's record hashes, 32 bytes each, in chain order, up to the anchor checkpoint's tree size |
| `checkpoints/<id>.json` | `statement` (checkpoint type, sequence, previous checkpoint, time, chain count, `chains_root`), `signature`, `tsa` (status, base64 DER `token`, `nonce`, time), and this tenant's chain entries with their `leaf_index` and inclusion `path`. Chain entry leaf: RFC 8785 bytes of `{chain_id, head_hash, head_seq, tenant_id, tree_root, tree_size}` |
| `consistency.json` | RFC 9162 consistency proofs from each earlier checkpoint to the anchor |
| `seal.json` | the seal: signed statement (scope, root, tree size, leaf kind, time), its leaves (batch: record hashes; export: each file's lines or table rows, leaf kind `line_or_row`), its chain record |
| `lines.json` | exports: every line (`file`, `line`, `sha256`, `leaf_hash` = SHA-256(0x00 ‖ line bytes)) and the record it names, or its `label` |
| `attestations.dsse.jsonl` | DSSE envelopes (payload type `application/vnd.in-toto+json`) around in-toto Statements v1: predicate `https://provancelabs.org/attestations/generation/v1` per record (SLSA-shaped: `buildDefinition`, `runDetails`, the model call, policies, actor and outcome) and `https://provancelabs.org/attestations/output/v1` for the export or batch. Bundles sealed before 2026-10-22 name the same predicates with `.com` in place of `.org` (A-218); they are accepted unchanged, because a predicate URI is an identifier and is never fetched |
| `prov.json` | a W3C PROV-JSON view of the same records |
| `legacy/<chain>.jsonl` | evidence packs: each cited format-1 record as a line: `position`, `seq`, `chain_id`, `record_hash`, `prev_hash`, `project_id`, `record_type`, `subject_id`, `content_sha256`, `details` (verbatim text), `created_at_utc`; the manifest's chain entry names the file (`legacy_file`) and the rule (`legacy_rule`) |
| `pack/pack.json`, `pack/statements.json`, `pack/document.*` | evidence packs: the pack's result (sections, statuses, citations as `[[record:<key>]]`, gaps), the provider's statements verbatim with their SHA-256, and the cited document (Markdown, HTML, DOCX, PDF) |
| `dataset_card.json` | exports: a Croissant 1.1 + RAI 1.0 card, from the records only |
| `assurance.json` | exports: the assurance summary bound to the seal and archive, signed |
| `keys.json`, `tsa-certificates.pem` | copies for reference only |

Merkle trees follow RFC 9162: leaf hash SHA-256(0x00 ‖ leaf), node hash
SHA-256(0x01 ‖ left ‖ right). Chain tree leaves are the 32 raw bytes of each
record hash.

## Development

```bash
poetry install && poetry run pytest -q
```

The conformance vectors in `conformance/` (indexed in
[conformance/README.md](conformance/README.md), each with the result a
verifier must give in `expect.json`) are real bundles, seals and timestamp
tokens made by Provance's API test suite with synthetic data: a local test
TSA, and a development signing key made for the run. They hold public keys
and certificates only. `tests/test_conformance.py` checks every set; the
other tests tamper with them.

## Contributing and security

Report a vulnerability privately as described in [SECURITY.md](SECURITY.md).
This repository is published from Provance's SDK monorepo, where the verifier
is maintained; pull requests are welcome here and are carried over there.
