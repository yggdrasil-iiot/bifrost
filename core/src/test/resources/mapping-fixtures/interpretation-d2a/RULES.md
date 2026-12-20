# Receiving a 2.29.0 proposal (P4-F D2a and D2b)

Bifrost's own rules for receiving Tyr's proposed wire 2.29.0 (an `interpretation-evidence` manifest that carries one
stage C candidate). The first half (D2a, sections 2 to 9) checks capability, integrity and the references between the
carried documents. The second half (D2b, section 11) judges the content from the carried documents: the closure against
the snapshot, the run records, the plan axes, the statuses, and the generation contract against the wire mapping. Bifrost
does not run the virtual cases again: that would claim an equivalence nobody declared. A proposal that passes every check
is accepted; a PASS is never product support (synthetic profiles only).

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
3. The support rules of section 11 follow. A proposal that passes them is accepted (no finding).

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

0. If the case sets `rewire`: for every changed file that is a wire document (a proposal entry whose kind is neither
   `evidence-artifact` nor `interpretation-evidence`), its entry's `sha256` as it stands before re-sealing is replaced,
   as a string, with the file's new raw SHA-256 in the manifest, the generation contract file and the plan file (this
   updates the wire pins, the plan-input rows, the plan's target and the contract's assembly). The generation contract
   and plan files then count as changed. A `rewire` case also lists them in `redigest`.
1. If the case sets `redigest` (one file, or a list of files taken in order): for each file, its `digest` is recomputed
   (section 5.7), and every occurrence of its old digest string is replaced with the new one in the manifest and in the
   files that come later in the list (before they are recomputed). Other files are not touched. When the case sets
   `rewire` or `reworkspace`, right before the plan file (`data/interp/interp-conversion-plan.json`) is recomputed in
   this list, the workspace SHA-256 is recomputed from the manifest's `planInputs` as they stand then (section 8.2), and
   the manifest's `planBasis.workspace` string is replaced with it in the manifest and the plan file.
2. For every changed file under `data/interp/` (a file the changes or step 1 wrote): the `file.sha256` of each
   evidence-artifact naming it and the manifest pin `sha256` whose evidence id is that artifact's id are set to its raw
   SHA-256.
3. Every proposal entry's `sha256` is set to its file's raw SHA-256, then the submission's `proposalSha256` to the
   SHA-256 of `proposal.json`.

Except through `rewire`, wire pins in `targets`, wire rows of `planInputs`, `planBasis` and the plan's `basis` are never re-sealed.

A case's `mode` is `full` (the whole receiver: base checks then the receiving check) or `stage` (only the receiving check
of sections 2 to 9, on the proposal, the submission and every file the proposal lists, read as JSON; other files are read
only as the data files that evidence-artifacts name, and base checks do not run). Stage mode exists because the base schema check already refuses many
of the values the receiving check refuses again; the receiving check must refuse them on its own.

The expected result of a case is the list of rule codes of the report: `[]` when accepted; a refusal is one code.

## 11. Support rules (D2b)

Checked in this order after section 9.2; the first failure refuses with its code. "The snapshot" is the carried snapshot's
`body`; `G` is the generation contract's `body`, `P` the plan's `body`, `R` the virtual run's `body`; `M` is the manifest.

### 11.1 Closure, judged from the snapshot

1. `M.endpoint` equals `G.endpoint`, and the snapshot has exactly one native node whose `nodeId` is
   `M.endpoint.nativeNodeId`, with `namespace` and `nativeId` equal to `M.endpoint.nodeKey`'s (`interpretation.closure-endpoint`).
2. `M.closure` equals `G.closure` (`interpretation.closure-mismatch`).
3. Bifrost computes the closure. An evaluation edge is a snapshot `referenceEdges` entry whose `relation` is `input`,
   `reference`, `inherits`, `overrides`, `policy` or `external`. Starting from the endpoint, a node joins the closure when a
   closure node owns (`owner.nodeId`) a `resolved` evaluation edge whose `targetNodeId` is that node. The computed edge
   set is every evaluation edge owned by a closure node. Every such edge must be `resolved`
   (`interpretation.closure-incomplete`); the computed node and edge id sets must equal `M.closure.nodeIds` and
   `M.closure.edgeIds`, each a list without repeats, (`interpretation.closure-mismatch`); the closure edges must form no cycle (a closure node reachable
   from itself through closure edges) (`interpretation.closure-cycle`). There is no depth limit here: a closure Tyr cut at
   a depth limit is smaller than the computed one and is refused as a mismatch.
4. Every closure node either has no `state` or has `state` `stateless` (`interpretation.closure-state`), and no closure
   edge has `access` `write` (`interpretation.closure-write`).
5. No snapshot edge with `access` `write` has a `resolution` other than `resolved` or a `targetNodeId` in the closure
   (`interpretation.inbound-write`).
6. `M.captureScope`, `G.captureScope` and the snapshot's `coverage.capture` are equal (`interpretation.capture-mismatch`).
7. `M.exclusions` and `G.exclusions`, each as a set of `(unresolvedId, relation)` pairs without a repeated
   `unresolvedId`, equal the expected set: every snapshot `unresolved` item that touches no closure node (by `nodeId` or
   `affectedNodeIds`) and no closure edge (by `edgeId`), with relation `contained-by-endpoint` when its `nodeId` or an
   affected node is a node the endpoint contains through resolved `contains` edges (transitively, the endpoint itself not
   counted), else `outside-closure`. An unresolved item that touches the closure refuses with
   `interpretation.closure-touched` before the comparison (`interpretation.exclusions-mismatch`).
8. The closure digest (SHA-256 of the RFC 8785 form of `{snapshotDigest: the snapshot's digest, endpoint: the endpoint
   node id, nodeIds, edgeIds}`, both lists sorted) equals `M.closure.digest` (`interpretation.closure-digest`).

### 11.2 The virtual run

`R.engine` and `M.equivalence.engine` are `preview`; `R.status` is `passed-in-scope`; the case ids of `R.cases` are
unique and equal `M.equivalence.caseIds` in order; `R.summary.cases` and `R.summary.matched` equal the number of cases and
`R.summary.mismatched` is 0; `R.notCovered` equals `M.equivalence.notCovered` (`interpretation.run-record`).

### 11.3 The plan

`P.status` is `candidate`, `P.blockers` is empty, and `P.axes` has exactly the axes `dependencies` `complete`,
`structure` `interpreted`, `representability` `representable`, `virtualTest` `passed-in-scope`, `meaning` `confirmed`,
`approval` `not-requested` (each axis's `status`) (`interpretation.plan-axes`).

### 11.4 Statuses (MG08 keeps them apart)

1. `M.status.businessFit` equals `G.businessFit.status`, and `G.businessFit.decisionRef` matches a carried decision whose
   `body.decision` is `confirm` (`interpretation.business-fit`).
2. `M.status.virtualTest` equals `R.status` and `P.axes.virtualTest.status` (`interpretation.virtual-test`).
3. `G.interpretationLoss` is `none` (`interpretation.loss`).

### 11.5 The generation contract against the wire mapping

The documents are the proposal's documents named by the wire pins of `M.targets` (section 7).

1. The mapping set's `targetInstanceRef` names the target instance (id and version) and the target instance's
   `semanticDefinitionRef` names the semantic definition (`interpretation.target-chain`).
2. Shape `source` is supported with exactly one entry in `sources` and none in `graphs` (`capability.interpretation-subject`).
3. Exactly one mapping of the mapping set has `mappingId` `M.targets.mappingId` (`interpretation.mapping-missing`).
4. Its `valueRef` is `{kind: "source", sourceRef: {id, version}}` naming the source pin (`sourceDefinition`, or the one
   entry of `sources`) (`interpretation.mapping-source`).
5. Its `memberPath` equals `M.targets.memberPath`; every element has `kind` `member`; and the path resolves in the
   semantic definition, the first element among its `members` and each next one among the `members` of the member before
   it (`interpretation.member-path`).
6. The source is `status` `ready`, and the source, the target instance and the mapping set have the same
   `equipmentInstanceId` (`interpretation.equipment`).
7. Value facts: let the `valueType` facts and the `unit` facts be the `G.valueFacts` entries with that `field`, in list
   order; both lists are non-empty. The first `valueType` fact's `wireValue` equals the source's
   `rawRepresentation.valueType`; the last one's equals the resolved member's `valueType`. The first `unit` fact's
   `wireValue` equals the source's `unit.code`; the last one's equals the member's `unit.code` and the mapping's
   `outputUnit.code`. When a `transform` fact exists, its `wireValue` is the RFC 8785 form of the mapping's `transform`
   (`interpretation.value-facts`).
