# Chain of Custody

## Meaning and scope

Phase 1C implements the transfer protocol below. See [concrete APIs, 24-hour explicit expiry policy, version/sequence rules, permissions, database safeguards and limits](phase-1c.md). Initial assignments from earlier phases are preserved and represented as sequence zero; requests and resolutions append history atomically with current custody and audit. Earlier phase-only descriptions below are historical.

Phase 1B.1 implements only the immutable initial custody assignment to the submitting investigator, committed with READY and the ingestion audit. Full sequenced custody events and all transfer operations below remain planned; see [phase-1b-1.md](phase-1b-1.md).

Custody means accountable responsibility for an evidence item inside the vault. It does not mean exclusive possession of its digital bytes, physical possession of the source device, or proof that copies do not exist. The vault remains the storage custodian; one active identified principal is the accountable application custodian for each acquired item.

At successful ingestion, the submitting investigator becomes the initial custodian in the same database transaction that makes the evidence available. The application records `INGESTED` and the initial responsibility assignment. Claimed earlier collection is recorded as attributed provenance with separate claimed occurrence and server recording times, not invented as a witnessed vault event.

Phase 1 supports initial custody only. Transfer operations arrive in the next slice under the rules below.

## Transfer protocol

1. The current custodian requests transfer to a different active eligible principal with appropriate case membership. Require an explicit reason, expected custody version, and unique request identifier.
2. Record `TRANSFER_REQUESTED`, naming current and proposed custodians. Only one pending request may exist per evidence item. The current custodian remains responsible while it is pending.
3. Only the named recipient can accept. At acceptance, recheck recipient eligibility, current custodian, pending request state, case policy, and custody version. A request is not acceptance and cannot be accepted on the recipient's behalf by an ordinary administrator.
4. In one transaction, append `TRANSFER_ACCEPTED`, change the current custodian projection, advance its version/sequence, resolve the request, and append the required audit event.
5. The recipient may reject; the requester may cancel before acceptance. Append the corresponding event and retain the current custodian. If expiry is introduced, it is an explicit recorded transition and never an automatic transfer.

Acceptance acknowledges responsibility for the identified vault item and its history. It does not assert independent verification of pre-ingestion provenance or prove receipt of an external physical device. Any verification performed during acceptance is recorded as a separate observation.

Custody does not itself grant access: the custodian must retain the necessary case permissions. Normal membership removal or account deactivation must be preceded by resolution of active custody; emergency credential revocation may still block access immediately. Preserve attribution and unresolved responsibility during emergencies. Exceptional reassignment for departure or incapacity needs a separately approved, attributable policy and is not an implicit admin override.

## Access is not custody

Phase 1B.2 implements download and verification observations in the separate V5 `evidence_read_event` table. These operations never update initial custody, acquisition facts or ingestion state. RELEASE_AUTHORIZED and SERVER_WRITE_COMPLETED describe server permission and writing only; neither constitutes transfer or recipient acknowledgment. Failed verification preserves the baseline and current custodian. See [read protocol and audit limitations](phase-1b-2.md).

Reading metadata, downloading bytes, analyzing a copy, exporting a report, or checking integrity does not change the responsible custodian. Record these actions in audit/verification history. A combined case timeline may display them alongside custody events while retaining their distinct meanings.

A download record describes server authorization and delivery outcome, not proof of client receipt or exclusive possession. External handover or physical-device transfer needs a future workflow with its own acknowledgments and supporting records.

## Immutable history and attribution

Each custody event contains event ID, evidence ID, evidence-local sequence, event type, actor ID, server recording time, reason, applicable previous/proposed/new custodian IDs, transfer request ID, and correlation ID. Preserve stable actor attribution after account deactivation. Claimed external occurrence times are additional fields and never replace server recording time.

Custody events cannot be edited or deleted through application operations or runtime database privileges. Correct errors with a new attributable event referencing the earlier statement; do not rewrite history. Current custodian and pending request status are transactional projections of accepted historical events, not editable shortcuts.

These restrictions protect against ordinary and malicious application users. A privileged database attacker can rewrite records; a compromised host can forge observations. Later audit chaining and independent checkpoints improve detectable-tampering coverage only under the assumptions in [security-model.md](security-model.md).

## Concurrency and retry behavior

Serialize transitions per evidence item using database row locking or a checked custody version, plus database constraints enforcing at most one pending request. Allocate event sequence numbers inside the same transaction. The concrete locking mechanism must be selected before transfer implementation.

Acceptance, rejection, cancellation, and expiry compete for one transition from pending to a terminal state. Exactly one may commit. Stale requests fail with an explicit conflict and must not append a successful transfer event. Retrying an already successful request with the same identity and request ID returns its recorded result; it does not transfer again.

Tests must cover simultaneous requests, acceptance versus cancellation, duplicate acceptance, stale versions, changed membership, database rollback, and required audit-write failure. No transfer is successful unless the custody projection, history, request outcome, and audit event commit together.
