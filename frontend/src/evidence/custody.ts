import { authentication, AuthenticationClient, AuthenticationError, type Identity } from '../auth/client.ts'
import { isCaseId } from '../cases/api.ts'

export const custodyActions = ['INGESTED', 'TRANSFER_REQUESTED', 'TRANSFER_ACCEPTED', 'TRANSFER_REJECTED', 'TRANSFER_CANCELLED', 'TRANSFER_EXPIRED'] as const
export const transferStates = ['PENDING', 'ACCEPTED', 'REJECTED', 'CANCELLED', 'EXPIRED'] as const
export type Operation = 'request' | 'accept' | 'reject' | 'cancel' | 'expire'
export type CustodyEvent = Readonly<{
  id: string; evidence_id: string; sequence: number; action: typeof custodyActions[number]
  actor_id: string; previous_custodian: string | null; proposed_custodian: string | null
  custodian_id: string; transfer_id: string | null; correlation_id: string; reason: string; recorded_at: string
}>
export type History = Readonly<{ custodianId: string; version: number; events: readonly CustodyEvent[] }>
export type Transfer = Readonly<{
  id: string; evidence_id: string; requester_id: string; recipient_id: string
  expected_version: number; reason: string; expires_at: string; state: typeof transferStates[number]
}>
export type Observation = Readonly<{ history: History; current: History; consistent: boolean }>
type Context = ReturnType<AuthenticationClient['getSnapshot']>
export type Attempt = Readonly<{
  context: Context; caseId: string; evidenceId: string; operation: Operation; requestId: string
  recipientId: string; requesterId: string; expectedVersion: number; reason: string; requestVersion: number; requestReason: string
}>
const invalid = (): never => { throw new AuthenticationError('unavailable') }
const uuid = (value: unknown): value is string => typeof value === 'string' && isCaseId(value)
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()
const integer = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
function record(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== keys.length ||
      !keys.every(key => Object.hasOwn(value, key))) return invalid()
  return value as Record<string, unknown>
}
export function validReason(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 1000 && Boolean(value.trim()) &&
    !Array.from(value).some(char => { const n = char.charCodeAt(0); return n < 32 || n >= 127 && n <= 159 })
}
function timestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) || !Number.isFinite(Date.parse(value))) return false
  const local = value.slice(0, 19), date = new Date(local + 'Z')
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 19) === local
}
function eventFrom(value: unknown, evidenceId: string): CustodyEvent {
  const d = record(value, ['id', 'evidence_id', 'sequence', 'action', 'actor_id', 'previous_custodian', 'proposed_custodian', 'custodian_id', 'transfer_id', 'correlation_id', 'reason', 'recorded_at'])
  if (!uuid(d.id) || !uuid(d.evidence_id) || !same(d.evidence_id, evidenceId) || !integer(d.sequence) ||
      !custodyActions.includes(d.action as CustodyEvent['action']) || !uuid(d.actor_id) || !uuid(d.custodian_id) || !uuid(d.correlation_id) ||
      ![d.previous_custodian, d.proposed_custodian, d.transfer_id].every(v => v === null || uuid(v)) || !validReason(d.reason) || !timestamp(d.recorded_at)) return invalid()
  const event = d as unknown as CustodyEvent
  if (event.action === 'INGESTED') {
    if (event.sequence !== 0 || event.previous_custodian !== null || event.proposed_custodian !== null || event.transfer_id !== null || !same(event.actor_id, event.custodian_id)) return invalid()
  } else {
    if (event.sequence === 0 || !event.previous_custodian || !event.proposed_custodian || !event.transfer_id || same(event.previous_custodian, event.proposed_custodian)) return invalid()
    if (!same(event.custodian_id, event.action === 'TRANSFER_ACCEPTED' ? event.proposed_custodian : event.previous_custodian)) return invalid()
    if (event.action === 'TRANSFER_REQUESTED' && !same(event.actor_id, event.previous_custodian) ||
        ['TRANSFER_ACCEPTED', 'TRANSFER_REJECTED'].includes(event.action) && !same(event.actor_id, event.proposed_custodian) ||
        event.action === 'TRANSFER_CANCELLED' && !same(event.actor_id, event.previous_custodian)) return invalid()
  }
  return Object.freeze({ ...event })
}

export function decodeHistory(value: unknown, evidenceId: string, after = -1): History {
  const d = record(value, ['custodianId', 'version', 'events'])
  if (!uuid(evidenceId) || !Number.isSafeInteger(after) || after < -1 || !uuid(d.custodianId) || !integer(d.version) || !Array.isArray(d.events) || d.events.length > 100) return invalid()
  const events = d.events.map(value => eventFrom(value, evidenceId))
  if (new Set(events.map(event => event.id.toLowerCase())).size !== events.length ||
      events.some((event, index) => event.sequence !== after + index + 1 || event.sequence > (d.version as number)) ||
      (after < d.version && events.length === 0) || (after >= d.version && events.length !== 0)) return invalid()
  const last = events.at(-1)
  if (last?.sequence === d.version && !same(last.custodian_id, d.custodianId)) return invalid()
  return Object.freeze({ custodianId: d.custodianId, version: d.version, events: Object.freeze(events) })
}
export function decodeTransfer(value: unknown): Transfer {
  const d = record(value, ['id', 'evidence_id', 'requester_id', 'recipient_id', 'expected_version', 'reason', 'expires_at', 'state'])
  if (![d.id, d.evidence_id, d.requester_id, d.recipient_id].every(uuid) || same(d.requester_id as string, d.recipient_id as string) ||
      !integer(d.expected_version) || !validReason(d.reason) || !timestamp(d.expires_at) || !transferStates.includes(d.state as Transfer['state'])) return invalid()
  return Object.freeze({ ...d }) as Transfer
}
function root(caseId: string, evidenceId: string) {
  if (!uuid(caseId) || !uuid(evidenceId)) throw new AuthenticationError('badRequest')
  return `/api/cases/${caseId}/evidence/${evidenceId}/custody`
}
export async function getCustody(caseId: string, evidenceId: string, after: number, signal: AbortSignal,
  client: AuthenticationClient = authentication, isCurrent: () => boolean = () => true): Promise<History> {
  if (!Number.isSafeInteger(after) || after < -1) throw new AuthenticationError('badRequest')
  const value = await client.request<unknown>(`${root(caseId, evidenceId)}${after === -1 ? '' : `?after=${after}`}`, {
    expectedStatus: 200, signal, isCurrent, maxResponseBytes: 524288, strictJson: true, responseMode: 'custody-history',
  })
  if (signal.aborted || !isCurrent()) throw new AuthenticationError('cancelled')
  return decodeHistory(value, evidenceId, after)
}
export async function loadCustody(caseId: string, evidenceId: string, signal: AbortSignal,
  client: AuthenticationClient = authentication, isCurrent: () => boolean = () => true): Promise<Observation> {
  const history = await getCustody(caseId, evidenceId, -1, signal, client, isCurrent)
  const current = history.events.at(-1)?.sequence === history.version ? history :
    await getCustody(caseId, evidenceId, history.version - 1, signal, client, isCurrent)
  return Object.freeze({ history, current, consistent: history.version === current.version && current.events.at(-1)?.sequence === current.version })
}
export function pendingEvent(observation: Observation): CustodyEvent | null {
  const last = observation.current.events.at(-1)
  return observation.consistent && last?.sequence === observation.current.version && last.action === 'TRANSFER_REQUESTED' ? last : null
}
export function availableOperations(observation: Observation, identity: Identity | null): readonly Operation[] {
  if (!observation.consistent || observation.current.version >= Number.MAX_SAFE_INTEGER || !identity || !uuid(identity.id) || !identity.roles.some(role => role === 'INVESTIGATOR' || role === 'ANALYST')) return []
  const pending = pendingEvent(observation)
  if (!pending) return same(identity.id, observation.current.custodianId) ? ['request'] : []
  return [ ...(same(identity.id, pending.proposed_custodian!) ? ['accept', 'reject'] as const : []),
    ...(same(identity.id, pending.actor_id) ? ['cancel'] as const : []), 'expire' ]
}

export function prepareAttempt(caseId: string, evidenceId: string, observation: Observation, operation: Operation,
  reason: string, recipientId = '', client: AuthenticationClient = authentication): Attempt {
  root(caseId, evidenceId)
  const context = client.getSnapshot(), pending = pendingEvent(observation)
  if (!availableOperations(observation, context.identity).includes(operation)) throw new AuthenticationError('forbidden')
  if (!validReason(reason) || operation === 'request' && (!uuid(recipientId) || same(recipientId, context.identity!.id))) throw new AuthenticationError('badRequest')
  return Object.freeze({ context, caseId, evidenceId, operation, requestId: operation === 'request' ? crypto.randomUUID() : pending!.transfer_id!,
    recipientId: operation === 'request' ? recipientId : pending!.proposed_custodian!, requesterId: operation === 'request' ? context.identity!.id : pending!.actor_id,
    expectedVersion: observation.current.version, reason,
    requestVersion: operation === 'request' ? observation.current.version : pending!.sequence - 1,
    requestReason: operation === 'request' ? reason : pending!.reason })
}

// One instance per custody screen, shared by every action and explicit retry.
export class CustodyMutation {
  #busy = false
  #client: AuthenticationClient
  constructor(client: AuthenticationClient = authentication) { this.#client = client }
  async run(attempt: Attempt, signal: AbortSignal, isCurrent: () => boolean): Promise<Transfer> {
    if (this.#busy || this.#client.getSnapshot() !== attempt.context || !isCurrent() || signal.aborted ||
        !attempt.context.identity?.roles.some(role => role === 'INVESTIGATOR' || role === 'ANALYST')) throw new AuthenticationError('cancelled')
    if (!['request', 'accept', 'reject', 'cancel', 'expire'].includes(attempt.operation) ||
        ![attempt.requestId, attempt.recipientId, attempt.requesterId].every(uuid) || !integer(attempt.expectedVersion) || !validReason(attempt.reason)) throw new AuthenticationError('badRequest')
    this.#busy = true
    try {
      const body = attempt.operation === 'request' ? { requestId: attempt.requestId, recipientId: attempt.recipientId, expectedVersion: attempt.expectedVersion, reason: attempt.reason } :
        { expectedVersion: attempt.expectedVersion, reason: attempt.reason }
      const path = root(attempt.caseId, attempt.evidenceId) + '/requests' + (attempt.operation === 'request' ? '' : `/${attempt.requestId}/${attempt.operation}`)
      const value = await this.#client.request<unknown>(path, { method: 'POST', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json' }, expectedStatus: 200, signal, isCurrent, maxResponseBytes: 4096, strictJson: true })
      if (signal.aborted || !isCurrent() || this.#client.getSnapshot() !== attempt.context) throw new AuthenticationError('cancelled')
      const transfer = decodeTransfer(value)
      const state = { accept: 'ACCEPTED', reject: 'REJECTED', cancel: 'CANCELLED', expire: 'EXPIRED' } as const
      if (!same(transfer.id, attempt.requestId) || !same(transfer.evidence_id, attempt.evidenceId) ||
          !same(transfer.requester_id, attempt.requesterId) || !same(transfer.recipient_id, attempt.recipientId) ||
          transfer.expected_version !== attempt.requestVersion || transfer.reason !== attempt.requestReason ||
          attempt.operation !== 'request' && transfer.state !== state[attempt.operation]) return invalid()
      return transfer
    } finally { this.#busy = false }
  }
}
export function uncertainMutation(error: unknown): boolean {
  return !(error instanceof AuthenticationError && ['badRequest', 'forbidden', 'notFound', 'conflict', 'credentials'].includes(error.code))
}
export function custodyFailure(error: unknown, mutation = false): string {
  const code = error instanceof AuthenticationError ? error.code : ''
  if (code === 'forbidden' || code === 'notFound') return 'Custody access is denied or the resource is unavailable. Refresh to check current access.'
  if (code === 'conflict') return 'Custody conflict: the version, transfer state or expiry timing changed. Refresh before another action.'
  if (code === 'badRequest') return 'The custody request was rejected. Check the UUID, reason and version, then refresh.'
  if (code === 'credentials') return 'Authentication is no longer valid.'
  return mutation ? 'Outcome uncertain. If the command was sent, it may have committed. Refresh custody or explicitly retry this exact attempt; do not submit a replacement request.' :
    'Custody could not be loaded or validated. Refresh to obtain a new observation.'
}
