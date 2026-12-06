# Provance Record conformance vectors

Vectors for the Provance Record specification (section 12.3, "Conformance
vectors"). Each folder is one set: real output of Provance's API test suite
(synthetic data, a local test TSA and a signing key made for the run; public
keys and certificates only), and an `expect.json` naming the result a
verifier must give. `tests/test_conformance.py` checks every set against its
`expect.json`; the other tests tamper with the same sets to exercise each
failure in turn.

A set is written by the API test named below with
`PROVANCE_WRITE_BUNDLE_FIXTURES=<dir>` and copied here unchanged.

## File format

Every set has `provance-keys.json` (the key set to verify with, except
`tsa_token` sets) and `expect.json`:

| `kind` | Inputs | Expected result |
|---|---|---|
| `bundle` (the default when `kind` is absent) | `bundle` (default `bundle.zip`), `tsa_cert` (default `tsa.pem`), `export` (an export archive, optional), `require_timestamp` (default `false`) | `valid` and `failed_layers` (sorted layer names) |
| `seal` | `seal` (default `seal.json`), `files` in delivered order (a `.parquet` or `.xlsx` file's leaves are its rows, any other file's its lines; leaf kind `line_or_row`, or `jsonl_line` on seals stored before SDK-020) | `valid` and `failed_layers` |
| `tsa_token` | `digest` (hex), `nonce`, and per token file its `tsa_cert` | per token, `valid` and `reason` (`valid` or the verifier's reason) |
| `scan_attestation` | `vectors`: files of the shape `{record_type, record, record_hash, expected, expect, attestation, options?}`, or, for a public attestation (`attestation.format` `provance-scan-public-attestation`, spec 8.4 and 9.18; no record, checkpoint or timestamp), `{format, expected, expect, attestation}` | each vector's own `expect` |
| `monitor_record_proof` | `vectors`: per file `{valid, failed_layers}`, each file a Monitor window, incident or report proof (spec 8.6, 9.20), checked with `tsa.pem` and `require_timestamp` | per file |
| `scan_check` | `vectors`: files of the shape `{document_format, expect, check}`, `check` a `provance-scan-check` document (spec 8.5, 9.19), checked with `tsa.pem` and `require_timestamp` | each vector's own `expect` |

| `rule_statement` | `vectors`: per file `{valid, failed_layers}`, each file a saved rule release or rule pack version statement (spec 9.21: `statement`, `signature`, optional `statement_sha256`, `rules`, `members`, `release`) | per file |
| `slsa_mapping` | `vectors`: per file `{valid}`, each file `{from_set, generation, slsa}`: a record's generation Statement from the named set's bundle and the same Statement as SLSA Provenance v1 (spec 14.3). `valid` is whether each maps exactly to the other | per file |

A record vector, `conformance-<type>.json` with `{record_type, record,
record_hash}`, passes when SHA-256 of the RFC 8785 form of `record` equals
`record_hash` (spec 4.1).

Other files in a set (`other-tsa.pem`, a saved matrix approval statement)
are inputs for the tests that tamper with it.

## Index

| Set | Kind | What it shows | Expect | Written by (provance-api) |
|---|---|---|---|---|
| `batch/` | bundle | A Synthetic batch bundle, every layer but `lines` and `assurance` (gaps P1) | valid | tests/synthetic/test_evidence_bundle.py |
| `batch-restore-note/` | bundle | A batch bundle made after a database restore: every chain carries its signed `restore_note` record (PROV-042) | valid | tests/synthetic/test_evidence_bundle.py |
| `export/` | bundle | An export bundle and its archive (P2) | valid | tests/synthetic/test_evidence_bundle.py |
| `export-consistency/` | bundle | An export with an earlier checkpoint and a consistency proof (P3) | valid | tests/synthetic/test_evidence_bundle.py |
| `export-labelled/` | bundle | Lines without records carry a label (P4) | valid | tests/synthetic/test_evidence_bundle.py |
| `export-formats/` | bundle | CSV, Markdown, Bedrock and OpenAI files (P5) | valid | tests/synthetic/test_evidence_bundle.py |
| `export-parquet/` | bundle | Parquet rows read back as leaves (P6); seal leaf kind `line_or_row` (SDK-020, SDK-021) | valid | tests/synthetic/test_evidence_bundle.py (test_an_export_in_every_kind_of_format_checks_out_line_by_line[export-parquet]) |
| `export-xlsx/` | bundle | Excel rows beside Parquet (P7) | valid | tests/synthetic/test_evidence_bundle.py |
| `studio/` | bundle | An Engine Studio chain with format-1 leaves (P8); record vector `conformance-thread_message.json` (R26) | valid | tests/engine/test_studio_evidence_bundle.py |
| `convert/` | seal | A /convert JSONL output and its seal (B10, F33) | valid | tests/formatter/test_output_seals.py |
| `convert-xlsx/` | seal | A /convert Excel output, sealed row by row; leaf kind `line_or_row` (D1, D10, SDK-012, SDK-020) | valid | tests/formatter/test_export_xlsx.py |
| `dispatch-tables/` | seal | A /dispatch of JSONL, Parquet and Excel, in delivered order; leaf kind `line_or_row` (D1, D10, SDK-012, SDK-020) | valid | tests/formatter/test_output_seals.py |
| `dispatch-tables-jsonl-line/` | seal | The same /dispatch sealed before SDK-020: leaf kind `jsonl_line` over lines and table rows, kept as stored (D10) | valid | tests/formatter/test_output_seals.py, before SDK-020 (the earlier `dispatch-tables/`) |
| `tsa-non-der/` | tsa_token | Signed attributes sent out of DER order: signed over their DER (valid) and over the bytes as sent (`bad_signature`) (B9, D6, SDK-017) | per token | tests/platform/test_provenance_tsa.py |
| `unrecorded-null-version/` | bundle | A stored-version input with `version` null and one never stored, both in `unrecorded_inputs` (P11, D4, SDK-015) | valid | tests/engine/test_engine_evidence_bundle.py |
| `unrecorded-null-version-unlisted/` | bundle | The null-version entry left out of `unrecorded_inputs`, manifest re-signed (F41, D4) | `trace` fails | tests/engine/test_engine_evidence_bundle.py |
| `scan/` | scan_attestation | `conformance-scan_attestation*.json`: a passing Scan attestation, the CLI-reported ones (their `ai_provenance` is `not_read`, reason `cli_run`, with the CLI's Agent Trace summary, SCAN-045), one CLI upload attested before SCAN-045 (both null, passing with self-reported results allowed), S1 to S3 (R30), one attested before the predicate carried `detector_engine_version` (passing, SCAN-032); Scan v1 (SCAN-042): the passing vector is `scan/v1` with its obligation results, `-v0` a run attested before v1 (passing), `-v1-no_obligations` and `-v1-bad_counts` (`statement` fails), `-v1-extensions` with the policy's run-time extensions hash (passing, SCAN-049) and `-v1-bad_extensions` an uppercase one (`statement` fails) | per vector | tests/scan/test_scan_attestation.py |
| `scan/` (public) | scan_attestation | `conformance-scan_public_attestation*.json`: a public repository's latest attestation, the signed Statement only (passing), a tampered predicate and a wrong key (`envelope` fails), the wrong expected repository (`expected` fails) (SCAN-018), and one signed before the predicate carried `detector_engine_version` (a `scan/v0` Statement, passing, SCAN-032) | per vector | tests/scan/test_scan_public_attestation.py, in the same run as tests/scan/test_scan_attestation.py (one key set) |
| `scan/` (anchored) | scan_attestation | `conformance-scan_public_attestation-anchored*.json`: format version 2 with the `anchor` (SCAN-028): the run's leaf in the tenant-free public Scan tree, its inclusion path in a signed, RFC 3161-timestamped checkpoint statement v2, and a consistency proof to the latest checkpoint (passing with `--require-timestamp` and `anchor-tsa.pem`); a leaf naming another commit, a forged inclusion path, a checkpoint signed by a key not in the key set, and a forged consistency proof (`anchor` fails) | per vector | tests/scan/test_scan_public_anchor_route.py, in the same run as the two above |
| `scan-check/` | scan_check | `conformance-scan_check-*.json`: a pull request's check proof (`GET /v1/scan/checks/{id}/proof`, SCAN-042) for a passing, a failing and an overridden check (valid, every layer to the timestamp); an override's record changed (`check`, `override_record` fail); the head attestation swapped for another run's, which verifies on its own (`check` fails) | per vector | tests/scan/test_scan_check_proof.py, in the same run as the scan/ sets |
| `monitor/` | monitor_event_proof | `conformance-monitor_event_proof*.json`: a Monitor event proof (`GET /v1/monitor/events/{id}/proof`, MON-006) that verifies; the event changed after sealing (`event` fails), a forged audit path (`inclusion`), the seal signed by a key not in the set and a seal of another hour (`seal`), the seal record changed (`record`), a forged chain path (`chain`), the checkpoint signed by a key not in the set (`checkpoint`), all with `require_timestamp` against `tsa.pem`; and one proof of the older shape without `format` (passing, three layers) | per vector | tests/monitor/test_monitor_proof_vectors.py (with L4's WP-M8 proof) |
| `monitor-window/` | monitor_record_proof | A Monitor hour's seal proof (`provance-monitor-window-proof`, MON-012): an empty hour (tree size 0, the empty tree's root) and an hour of 3 events (valid); the empty hour's seal claiming 1 event (`seal` fails) | per file | tests/monitor/test_monitor_record_proofs.py |
| `monitor-incident/` | monitor_record_proof | An incident's proof (`provance-monitor-incident-proof`): opened, triaged, reported and closed (valid); the triage's classification changed (`record` fails) | per file | tests/monitor/test_monitor_record_proofs.py |
| `monitor-report/` | monitor_record_proof | A post-market report's proof (`provance-monitor-report-proof`) (valid); the content's sealed-hour count changed (`record`, `report` fail) | per file | tests/monitor/test_monitor_record_proofs.py |
| `evidence-pack-monitor/` | bundle | An EU AI Act Annex IV evidence pack that cites a Monitor post-market report (`monitor.runtime`, MON-011): its bundle carries the system's `monitor:<system id>` chain, with an hour's `monitor_window` seal record (no leaves listed), and checks out to the timestamp | valid | tests/engine/evidence_packs/test_monitor_runtime_source.py |
| `rules/` | bundle | Rule set, score, two decisions and a signed approval (RU1); record vectors for `rule_set`, `rule_score`, `gap_decision`, `matrix_approval` (R32 to R34, R36) | valid | tests/engine/test_rule_approvals.py |
| `rules-tampered-statement/` | bundle | The approval statement changed after signing (RU2) | `rules` fails | tests/engine/test_rule_approvals.py |
| `rules-decision-after-approval/` | bundle | A decision recorded after the approval (RU3) | `rules` fails | tests/engine/test_rule_approvals.py |
| `rules-carried/` | bundle | A carried decision, confirmed, then approved | valid | tests/engine/test_rule_gap_carry.py |
| `rules-carried-original-missing/` | bundle | A carried decision whose original is not on the chain | `rules` fails | tests/engine/test_rule_gap_carry.py |
| `rules-carried-unconfirmed-approval/` | bundle | An approval signing an unconfirmed high-severity carried decision | `rules` fails | tests/engine/test_rule_gap_carry.py |
| `matrix-approval-statement/` | bundle | The project's bundle; beside it the saved statement `matrix-approval-*.json` (spec 9.17) | valid | tests/engine/test_rule_approvals.py (SDK-021) |
| `evidence-pack/` | bundle | An EU AI Act evidence pack with format-1 legacy lines and every source | valid | tests/engine/evidence_packs/test_evidence_pack_exports.py |
| `evidence-pack-carried/` | bundle | A pack citing carried gap decisions and their originals (EVD-023) | valid | tests/engine/evidence_packs/test_evidence_pack_exports.py |
| `evidence-pack-cra/` | bundle | A CRA pack citing an attested Scan run and SBOM; Annex I Part II(5) to (7) show the Annex VII 2(b) statement (EVD-011) | valid | tests/engine/evidence_packs/test_cra_pack.py |
| `evidence-pack-tampered-status/` | bundle | A section's status changed, re-signed | `evidence_pack` fails | tests/engine/evidence_packs/test_evidence_pack_exports.py |
| `evidence-pack-removed-record/` | bundle | A cited record and its attestation removed, re-signed | `evidence_pack`, `seal` fail | tests/engine/evidence_packs/test_evidence_pack_exports.py |
| `evidence-pack-wrong-seal/` | bundle | A seal over all but the last cited record, re-signed | `evidence_pack`, `seal` fail | tests/engine/evidence_packs/test_evidence_pack_exports.py |
| `evidence-pack-tampered-citation/` | bundle | A citation in pack.json names another bundled record's hash, re-signed (EVD-025) | `evidence_pack` fails | tests/engine/evidence_packs/test_evidence_pack_exports.py |
| `evidence-pack-edited-statement/` | bundle | A provider statement's text edited in statements.json, its hash kept, re-signed (EVD-025) | `evidence_pack` fails | tests/engine/evidence_packs/test_evidence_pack_exports.py |
| `evidence-pack-history/` | bundle | History kinds (artefact versions, Studio messages, Scan attestations, Synthetic batch seals, EVD-030) cite their latest records and state how many earlier ones their chains hold (EVD-026) | valid | tests/engine/evidence_packs/test_evidence_pack_bounds.py |
| `evidence-pack-earlier-overstated/` | bundle | A signed pack stating more earlier records than the chain holds before the oldest one cited (EVD-026) | `evidence_pack` fails | tests/engine/evidence_packs/test_evidence_pack_bounds.py |
| `register-snapshot/` | bundle | An AI register snapshot of three systems: one confirmed tier, one lower-tier override with the second person's approval, one with no decision (ORG-007, ORG-008) | valid | tests/platform/ai_register/test_register_snapshots.py |
| `register-snapshot-tampered-tier/` | bundle | A decision's tier changed in snapshot.json, re-signed by the producer's key | `register` fails | tests/platform/ai_register/test_register_snapshots.py |
| `register-snapshot-removed-entry/` | bundle | An entry removed from snapshot.json, re-signed by the producer's key | `register` fails | tests/platform/ai_register/test_register_snapshots.py |
| `evidence-pack-standard-forms/` | bundle | An EU AI Act pack whose bundle also carries the pack as a signed in-toto Statement (`pack/pack.intoto.json`, predicate `evidence-pack/v1`, SPEC-010) and as OSCAL 1.1.2 Assessment Results and Plan (`pack/oscal-*.json`, SPEC-007), all listed among its documents; a verifier from before these files verifies it too | valid | tests/engine/evidence_packs/test_standard_forms.py |
| `evidence-pack-intoto-tampered/` | bundle | The in-toto Statement's predicate states another total, envelope and manifest re-signed by the producer | `evidence_pack` fails | tests/engine/evidence_packs/test_standard_forms.py |
| `evidence-pack-oscal-tampered/` | bundle | A finding of the OSCAL Assessment Results turned `satisfied`, re-signed | `evidence_pack` fails | tests/engine/evidence_packs/test_standard_forms.py |
| `rule-statements/` | rule_statement | A signed rule release with its rules' digest views, a pack version with its members and release, and the pack version alone (valid); a rule edited (`content`), a member's parameters edited (`content`, `signature`), and a pack version given with another release (`release`) (PACK-006) | per file | tests/engine/evidence_packs/test_standard_forms.py |
| `slsa-generation/` | slsa_mapping | One record of each type found in `rules/`, `studio/`, `evidence-pack-cra/` (generation Statements under the provancelabs.org predicate): its Statement and the same as SLSA Provenance v1 with build type `https://provancelabs.org/buildtypes/<record_type>/v1` (exact both ways); one whose build type names another record type (no mapping) (SPEC-006). Derived from those sets' bundles by the mapping in `provance_verify/slsa.py`, not written by the API | per file | provance-sdks (from the sets named) |

Sets written before SDK-020 (`convert/`, `export*/` other than `export-parquet/`)
keep the seal leaf kind `jsonl_line` they were signed with; a verifier reads
it as `line_or_row` (spec 7.5).

The P, F, R, B, RU, S and D numbers are those of the conformance gap list
that accompanies the specification.
