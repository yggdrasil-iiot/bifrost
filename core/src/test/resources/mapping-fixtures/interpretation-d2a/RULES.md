# Receiving a 2.29.0 proposal: integrity and references (P4-F D2a)

Bifrost's own rules for the first half of receiving Tyr's proposed wire 2.29.0 (an `interpretation-evidence` manifest that
carries one stage C candidate). This half checks capability, integrity and the references between the carried documents.
It does not judge the content (the generation contract against the wire mapping, plan axes, run records): that is the
second half. Until the second half exists, a 2.29.0 proposal that passes every check here is still refused (section 9).

Inputs: the bundle folder (`proposal.json`, `submission.json` and every listed file). The fixtures are data copies of
Tyr's D1a bundles (`../interpretation-d1a/<scenario>/`); the test harness adds `submission.json` (section 10).

## 1. Base checks

A 2.29.0 proposal goes through the same base checks as a 2.28.0 one (proposal and submission schemas, file hashes,
document kinds and schemas, references, graphs, mappings). Document schemas are chosen by each document's own
`schemaVersion` as before. 2.21.0, 2.22.0, 2.26.0 and 2.27.0 documents may travel in a 2.29.0 proposal, and a 2.29.0
proposal is a version that may carry a semantic lifecycle instead of a mapping set. A 2.29.0 document travels only in a
2.29.0 proposal (`interpretation.envelope`); a 2.28.0 document still travels only in a 2.28.0 proposal. The 2.28.0
receiving check (D0) runs only for 2.28.0 proposals and is unchanged.

A document the base schema check refuses gives `mapping.schema:<schemaVersion>/<kind>` (the document's own version and kind) and nothing else is checked.

The receiving check below runs after the base checks, only for a 2.29.0 proposal, and only when the base checks found
nothing (a base failure throws first, as for 2.28.0). It refuses with exactly one code: the first failing check in the
order of this document. "Equal" for JSON values means equal JSON values.

## 2. Manifest

1. The proposal carries exactly one `interpretation-evidence` document (`interpretation.manifest-cardinality`).
2. Its top-level field names are exactly `kind`, `schemaVersion`, `id`, `version`, `mimir`, `inputManifest`, `endpoint`,
   `closure`, `captureScope`, `exclusions`, `scope`, `editor`, `planInputs`, `planBasis`, `status`, `equivalence`,
   `unconfirmed`, `targets`, `adoption` (`capability.interpretation-manifest-field`).
3. `mimir.contractVersion` is `1.1.0` (`capability.interpretation-contract-version`).
4. `mimir.profileClass` is `synthetic` (`capability.interpretation-profile-class`). Bifrost receives 2.29.0 only for
   synthetic profiles: a PASS is never product support.
5. The subject: `editor.generationContract.document.contractVersion` with `targets.shape` is `2.3.0` with `mapping`, or
   `2.11.0` with `source` (`capability.interpretation-subject`).
6. `scope.policy` is `one-endpoint-closure` (`capability.interpretation-scope`).

## 3. Loading the carried documents

The roles, in this order: `snapshot`, `bundle`, `profile` (the pins under `mimir`), then `semanticContext`, each of
`decisions` in list order, `generationContract`, `virtualRun`, `conversionPlan` (the pins under `editor`). A pin is
`{evidence {id, version}, sha256, document {kind, contractVersion, id, version, digest}}`.

For each pin in that order: exactly one `evidence-artifact` document of the proposal has the pin's evidence id and version
(`interpretation.evidence-missing`), and the file it names parses as restricted JSON (strict UTF-8, no duplicate keys,
integers within +/-(2^53-1), no decimals or exponents) to an object (`interpretation.document-invalid`). Loading stops at
the first pin that fails.

## 4. Capability of the documents

1. Each document's `contractVersion` is its role's: `1.1.0` for `snapshot`, `bundle`, `profile`
   (`capability.interpretation-contract-version`); `2.3.0` for `semanticContext`; `2.0.0` for each decision; the subject
   version (section 2.5) for `generationContract`; `2.10.0` for `virtualRun` when the subject is `2.3.0` and `2.13.0` when
   it is `2.11.0`; `2.16.0` for `conversionPlan` (`capability.interpretation-editor-version`). Checked in role order; the
   first wrong version gives its code.
2. The profile is synthetic: `body.supports` is a non-empty list and each entry's `inputFormats` is exactly
   `["synthetic"]` (`capability.interpretation-profile`).

## 5. Integrity

Each step covers every carried document in role order before the next step starts.

1. No two pins name the same evidence id and version (`interpretation.evidence-duplicate`).
2. Each artifact has `schemaVersion` `1.1.0`, an id starting with `interp-`, and `file.mediaType` of its role:
   `application/vnd.yggdrasil.mimir.interpretation-snapshot+json`, `...mimir.source-bundle+json`,
   `...mimir.interpretation-profile+json`, `application/vnd.yggdrasil.tyr.semantic-context+json`,
   `...tyr.review-decision+json`, `...tyr.generation-contract+json`, `...tyr.virtual-run+json`,
   `...tyr.conversion-plan+json` (`interpretation.evidence-media-type`).
3. The SHA-256 of the file's raw bytes equals the pin's `sha256` and the artifact's `file.sha256`
   (`interpretation.file-digest`).
4. Every `evidence-artifact` of the proposal whose id starts with `interp-` is one of the pinned artifacts
   (`interpretation.evidence-unlisted`).
5. The document's `kind` is its role's (`interpretation-snapshot`, `source-bundle`, `interpretation-profile`,
   `semantic-context`, `review-decision`, `generation-contract`, `virtual-run`, `conversion-plan`) and equals the pin's
   `document.kind`; its `id` and `version` equal the pin's; the pin's `document.contractVersion` is `null` for the three
   Mimir roles and equals the document's `contractVersion` otherwise (`interpretation.document-identity`).
6. The document validates against Bifrost's bundled copy of its schema (Mimir 1.1.0; Tyr editor 2.0.0 review decision,
   2.3.0 semantic context and generation contract, 2.10.0 and 2.13.0 virtual run, 2.11.0 generation contract, 2.16.0
   conversion plan) (`interpretation.document-schema`).
7. The document's digest (SHA-256 of the RFC 8785 form of the document without its top-level `digest`, Bifrost's
   restricted implementation) equals its `digest` field and the pin's `document.digest`
   (`interpretation.document-digest`).

## 6. References

A reference matches a carried document when its `kind`, `id`, `version` and `digest` equal the document's, and, when the
reference has a `contractVersion`, that too.

1. The snapshot's `body.bundleRef` and `body.profileRef` match the carried bundle and profile (`interpretation.snapshot-ref`).
2. The generation contract's `body.snapshotRef`, `body.bundleRef`, `body.profileRef` and `body.semanticContextRef` match
   the carried snapshot, bundle, profile and semantic context, and each decision's `body.snapshotRef` matches the carried
   snapshot (`interpretation.editor-ref`).
3. Every JSON object anywhere in the generation contract's `body` whose `kind` is `review-decision` matches a carried
   decision (`interpretation.decision-ref`).
4. The virtual run's `body.contract` matches the carried generation contract (`interpretation.run-ref`).
5. The plan's `body.subject` matches the carried generation contract and `body.run` the carried virtual run
   (`interpretation.plan-ref`).
6. The plan's `body.basis` equals the manifest's `planBasis` (`interpretation.plan-basis`).
7. The plan's `body.target` and the generation contract's `body.assembly` both equal the manifest's `targets`
   (`interpretation.plan-target`).

## 7. Wire targets

The wire pins of `targets`: `sourceDefinition` (shape `mapping`) or each of `sources` then each of `graphs` (shape
`source`), then `semanticDefinition`, `targetInstance`, `mappingSet`. Each pin `{kind, id, version, sha256}` names a
proposal entry with that kind, id and version (`interpretation.target-missing`) whose `sha256` equals the pin's
(`interpretation.target-digest`). Pins are checked in this order; the first failure gives its code.

## 8. Plan inputs and the workspace

1. No two rows of `planInputs` share `(kind, id, version)`, and the set of rows `(kind, id, version, sha256)` equals the
   union of: each carried document except the conversion plan, as `(kind, id, version, digest)`; and each proposal entry
   whose kind is neither `evidence-artifact` nor `interpretation-evidence`, as `(kind, id, version, sha256)`
   (`interpretation.plan-inputs`). The plan is not one of its own inputs.
2. The workspace SHA-256 is the SHA-256 of the RFC 8785 form of the list of `[kind, id, version, sha256]` arrays of the
   rows, sorted by comparing the four strings in order. It equals `planBasis.workspace`
   (`interpretation.plan-workspace`).

## 9. Claims, submission and support

1. `status.signedApproval` is `not-requested`, `status.runtimeConfirmation` is `unknown` and `inputManifest.bytesCarried`
   is `false` (`interpretation.status-claim`).
2. `adoption.workspaceSha256` equals the submission's `workspaceSha256` (`interpretation.workspace`). Bifrost cannot
   compute Tyr's workspace SHA-256; this only binds the manifest to the submission that carries it.
3. Every check passed: the proposal is still refused with `capability.interpretation-support-pending` until the support
   rules (second half) are added.

## 10. Fixtures and cases

The harness copies a scenario folder (`g23-temp` or `g211-recipe-a`), writes `submission.json` (`kind`
`mapping-submission`, `schemaVersion` `2.9.0`, `id` `<proposal id>-submission`, `streamId` `line1`, `version` `1.0.0`,
`workspaceSha256` the manifest's `adoption.workspaceSha256`, `proposalSha256` the SHA-256 of `proposal.json`,
`baseRelease` `null`, `proposedBy` `proposer`, `execution` `excluded`, `context` `{equipment: [{id, label}] for each
distinct non-empty `equipmentInstanceId` of the wire documents, sorted, label equal to id; connections: one {id, label, equipmentInstanceId, accessProfileRef} for each distinct non-null `connectionProfileRef` of the source definitions, sorted by id, with `label` equal to id and the other two fields from the first source definition (in proposal order) that names it}`), applies the
case's changes in order, then re-seals.

A change is one of: `set` (JSON pointer, value), `remove` (pointer), `append` (pointer to a list, value) on one bundle
file; `raw` (replace one file's bytes with the given UTF-8 text); `copy` (copy one file to a new path and add a proposal
entry for it). Files are written as UTF-8 JSON with no extra whitespace (compact), keys in their existing order. After
the changes, every proposal entry takes the `kind`, `id` and `version` of its file (when it parses as JSON).

Re-sealing, unless the case sets `noReseal`:

1. If the case sets `redigest` (one file, or a list of files taken in order): for each file, its `digest` is recomputed
   (section 5.7), and every occurrence of its old digest string is replaced with the new one in the manifest and in the
   files that come later in the list (before they are recomputed). Other files are not touched.
2. For every changed file under `data/interp/` (a file the changes or step 1 wrote): the `file.sha256` of each
   evidence-artifact naming it and the manifest pin `sha256` whose evidence id is that artifact's id are set to its raw
   SHA-256.
3. Every proposal entry's `sha256` is set to its file's raw SHA-256, then the submission's `proposalSha256` to the
   SHA-256 of `proposal.json`.

Wire pins in `targets`, wire rows of `planInputs`, `planBasis` and the plan's `basis` are never re-sealed.

A case's `mode` is `full` (the whole receiver: base checks then the receiving check) or `stage` (only the receiving check
of sections 2 to 9, on the proposal, the submission and every file the proposal lists, read as JSON; other files are read
only as the data files that evidence-artifacts name, and base checks do not run). Stage mode exists because the base schema check already refuses many
of the values the receiving check refuses again; the receiving check must refuse them on its own.

The expected result of a case is the list of rule codes of the report: `[]` is never expected; a refusal is one code.
