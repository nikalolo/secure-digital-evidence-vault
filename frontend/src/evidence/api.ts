import { authentication, AuthenticationError, type AuthenticationClient } from '../auth/client.ts'
import { isCaseId } from '../cases/api.ts'

export const EVIDENCE_PAGE_SIZE = 50
export type EvidenceMetadata = Readonly<{
  id: string; originalFilename: string; receivedAt: string; submittedBy: string
  byteCount: number; sha256: string; status: 'READY'
}>
// Attach local scope without decoding or interpreting the server's position token.
export type EvidenceCursor = Readonly<{ caseId: string; value: string }>
export type EvidencePage = Readonly<{ items: readonly EvidenceMetadata[]; nextCursor: EvidenceCursor | null }>
const cursorValue = (value: unknown): value is string => typeof value === 'string' && !/\s/.test(value) && /^[A-Za-z0-9_-]{1,200}$/.test(value)
const invalid = (): never => { throw new AuthenticationError('unavailable') }
function record(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== keys.length || !keys.every(key => Object.hasOwn(value, key))) return invalid()
  return value as Record<string, unknown>
}
function metadataFrom(value: unknown): EvidenceMetadata {
  const data = record(value, ['id', 'originalFilename', 'receivedAt', 'submittedBy', 'byteCount', 'sha256', 'status'])
  if (typeof data.id !== 'string' || !isCaseId(data.id) ||
      typeof data.submittedBy !== 'string' || !isCaseId(data.submittedBy) ||
      typeof data.originalFilename !== 'string' || !data.originalFilename.replace(/^ +| +$/g, '') ||
      Array.from(data.originalFilename).length > 200 || data.originalFilename.includes('\0') ||
      typeof data.receivedAt !== 'string' || /\s/.test(data.receivedAt) || !/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(data.receivedAt) ||
      !Number.isFinite(Date.parse(data.receivedAt)) || new Date(data.receivedAt).toISOString().slice(0, 19) !== data.receivedAt.slice(0, 19) ||
      typeof data.byteCount !== 'number' || !Number.isSafeInteger(data.byteCount) || data.byteCount < 1 ||
      typeof data.sha256 !== 'string' || data.sha256.length !== 64 || !/^[0-9a-f]{64}$/.test(data.sha256) || data.status !== 'READY') return invalid()
  return Object.freeze({ id: data.id, originalFilename: data.originalFilename, receivedAt: data.receivedAt,
    submittedBy: data.submittedBy, byteCount: data.byteCount, sha256: data.sha256, status: data.status })
}

export async function listEvidence(caseId: string, cursor: EvidenceCursor | null = null, client: AuthenticationClient = authentication): Promise<EvidencePage> {
  if (!isCaseId(caseId)) throw new AuthenticationError('notFound')
  if (cursor && (typeof cursor.caseId !== 'string' || cursor.caseId.toLowerCase() !== caseId.toLowerCase() || !cursorValue(cursor.value))) throw new AuthenticationError('badRequest')
  const path = `/api/cases/${caseId}/evidence?limit=${EVIDENCE_PAGE_SIZE}${cursor ? `&cursor=${encodeURIComponent(cursor.value)}` : ''}`
  const data = record(await client.request<unknown>(path, { expectedStatus: 200 }), ['items', 'nextCursor'])
  if (!Array.isArray(data.items) || data.items.length > EVIDENCE_PAGE_SIZE ||
      data.nextCursor !== null && !cursorValue(data.nextCursor)) return invalid()
  const items = Object.freeze(data.items.map(metadataFrom))
  if (new Set(items.map(item => item.id.toLowerCase())).size !== items.length ||
      data.nextCursor !== null && (items.length === 0 || data.nextCursor === cursor?.value)) return invalid()
  return Object.freeze({ items, nextCursor: data.nextCursor === null ? null : Object.freeze({ caseId, value: data.nextCursor as string }) })
}

export async function getEvidence(caseId: string, evidenceId: string, client: AuthenticationClient = authentication): Promise<EvidenceMetadata> {
  if (!isCaseId(caseId) || !isCaseId(evidenceId)) throw new AuthenticationError('notFound')
  const data = metadataFrom(await client.request<unknown>(`/api/cases/${caseId}/evidence/${evidenceId}`, { expectedStatus: 200 }))
  if (data.id.toLowerCase() !== evidenceId.toLowerCase()) return invalid()
  return data
}

export function evidenceFailure(error: unknown): string {
  if (error instanceof AuthenticationError) {
    if (error.code === 'notFound') return 'Evidence metadata is unavailable or you do not have access. Unknown, unpublished and inaccessible resources are concealed.'
    if (error.code === 'forbidden') return 'Evidence metadata access was denied. Check your current case access.'
    if (error.code === 'badRequest') return 'The server rejected this page position. Start over to request a fresh first page.'
  }
  return 'Unable to load evidence metadata. The response may be invalid or the service unavailable. No evidence bytes were requested.'
}
