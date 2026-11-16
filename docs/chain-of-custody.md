# Chain of Custody

## Meaning and scope

Phase 1C implements the transfer protocol below. See [concrete APIs, 24-hour explicit expiry policy, version/sequence rules, permissions, database safeguards and limits](phase-1c.md). Initial assignments from earlier phases are preserved and represented as sequence zero; requests and resolutions append history atomically with current custody and audit. Earlier phase-only descriptions below are historical.

Acquisition records immutable initial custody with READY and the ingestion audit.
V6 adds sequenced history and transfer transitions without changing that original
assignment. Browser custody integration remains unimplemented.

Custody means accountable responsibility for an evidence item inside the vault.
It does not mean exclusive possession of its digital bytes, physical possession
of the source device, or proof that copies do not exist. The vault remains the
storage custodian; one identified principal holds application responsibility for
each acquired item. Account deactivation blocks access but does not erase or
automatically transfer that existing responsibility or its historical attribution.

At successful ingestion, the submitting investigator becomes the initial custodian
in the same transaction that publishes evidence. History records `INGESTED` at
sequence zero. Pre-ingestion collection/provenance inputs are not implemented;
receipt time does not assert an earlier witnessed collection event.

Backend transfers follow the rules below. Custody records internal responsibility,
not browser delivery or physical handover.

## Transfer protocol

1. The current custodian requests transfer to a different active eligible principal with appropriate case membership. Require an explicit reason, expected custody version, and unique request identifier.
2. Record `TRANSFER_REQUESTED`, naming current and proposed custodians. Only one pending request may exist per evidence item. The current custodian remains responsible while it is pending.
3. Only the named recipient can accept. At acceptance, recheck recipient eligibility, current custodian, pending request state, case policy, and custody version. A request is not acceptance and cannot be accepted on the recipient's behalf by an ordinary administrator.
4. In one transaction, append `TRANSFER_ACCEPTED`, change the current custodian projection, advance its version/sequence, resolve the request, and append the required audit event.
5. The recipient may reject; the requester may cancel before the deadline. After 24 hours, an eligible participant must explicitly expire the request. These terminal outcomes append history and retain the current custodian. There is no background expiry worker.

Acceptance acknowledges responsibility for the identified vault item and its history. It does not assert independent verification of pre-ingestion provenance or prove receipt of an external physical device. Any verification performed during acceptance is recorded as a separate observation.

Custody does not itself grant access: the custodian must retain the necessary case permissions. Normal membership removal or account deactivation must be preceded by resolution of active custody; emergency credential revocation may still block access immediately. Preserve attribution and unresolved responsibility during emergencies. Exceptional reassignment for departure or incapacity needs a separately approved, attributable policy and is not an implicit admin override.

## Access is not custody

Phase 1B.2 implements download and verification observations in the separate V5 `evidence_read_event` table. These operations never update initial custody, acquisition facts or ingestion state. RELEASE_AUTHORIZED and SERVER_WRITE_COMPLETED describe server permission and writing only; neither constitutes transfer or recipient acknowledgment. Failed verification preserves the baseline and current custodian. See [read protocol and audit limitations](phase-1b-2.md).

Reading metadata, downloading bytes, analyzing a copy, exporting a report, or checking integrity does not change the responsible custodian. Record these actions in audit/verification history. A combined case timeline may display them alongside custody events while retaining their distinct meanings.

A download record describes server authorization and delivery outcome, not proof of client receipt or exclusive possession. External handover or physical-device transfer needs a future workflow with its own acknowledgments and supporting records.

## Immutable history and attribution

Each custody event contains event ID, evidence ID, evidence-local sequence,
event type, actor ID, server recording time, reason, applicable
previous/proposed/new custodian IDs, transfer request ID, and correlation ID.
V6 stores the server recording timestamp as `recorded_at`; stable actor
attribution is preserved after account deactivation. External occurrence-time
and collection-provenance fields are proposed future work, not implemented
custody fields. Future claims must remain separate from server recording time.

Custody events cannot be edited or deleted through application operations or
runtime privileges. A general correction-event workflow is future work; existing
history must not be rewritten. Current custodian and pending status are
transactional projections, not editable shortcuts.

These restrictions protect against ordinary and malicious application users. A privileged database attacker can rewrite records; a compromised host can forge observations. Later audit chaining and independent checkpoints improve detectable-tampering coverage only under the assumptions in [security-model.md](security-model.md).

## Concurrency and retry behavior

Transitions serialize under the evidence row lock, checked custody versions, and
a partial unique index allowing one PENDING request per item. Event sequences,
projection changes, terminal outcomes and required audit commit atomically.

Acceptance, rejection, cancellation, and expiry compete for one transition from pending to a terminal state. Exactly one may commit. Stale requests fail with an explicit conflict and must not append a successful transfer event. Retrying an already successful request with the same identity and request ID returns its recorded result; it does not transfer again.

Tests must cover simultaneous requests, acceptance versus cancellation, duplicate acceptance, stale versions, changed membership, database rollback, and required audit-write failure. No transfer is successful unless the custody projection, history, request outcome, and audit event commit together.
