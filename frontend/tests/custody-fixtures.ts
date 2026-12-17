import type { Attempt, CustodyEvent, History, Observation, Transfer } from '../src/evidence/custody.ts'

export const id = (value: number) => `00000000-0000-4000-8000-${value.toString(16).padStart(12, '0')}`
export const caseId = id(1001), evidenceId = id(1002), ownerId = id(1003), recipientId = id(1004), otherId = id(1005)
export const custodyPath = `/api/cases/${caseId}/evidence/${evidenceId}/custody`
export const custodyPage = custodyPath.slice(4)
export const instant = '2026-11-16T12:00:00.123456+00:00'
export function eventAt(sequence: number): CustodyEvent {
  const initial = sequence === 0, request = sequence % 2 === 1
  return { id: id(100000 + sequence), evidence_id: evidenceId, sequence,
    action: initial ? 'INGESTED' : request ? 'TRANSFER_REQUESTED' : 'TRANSFER_CANCELLED',
    actor_id: ownerId, previous_custodian: initial ? null : ownerId, proposed_custodian: initial ? null : recipientId,
    custodian_id: ownerId, transfer_id: initial ? null : id(200000 + Math.ceil(sequence / 2)), correlation_id: id(300000 + sequence),
    reason: initial ? 'Initial vault responsibility' : request ? 'Request reason' : 'Resolution reason', recorded_at: instant }
}
export function history(version = 0, after = -1): History {
  return { custodianId: ownerId, version, events: Array.from({ length: Math.max(0, Math.min(100, version - after)) }, (_, i) => eventAt(after + i + 1)) }
}
export function observation(version = 0): Observation {
  const first = history(version), current = version < 100 ? first : history(version, version - 1)
  return { history: first, current, consistent: true }
}
export function receipt(attempt: Attempt, state: Transfer['state'] = 'PENDING'): Transfer {
  return { id: attempt.requestId, evidence_id: attempt.evidenceId, requester_id: attempt.requesterId, recipient_id: attempt.recipientId,
    expected_version: attempt.requestVersion, reason: attempt.requestReason, expires_at: '2026-11-17T12:00:00+00:00', state }
}
