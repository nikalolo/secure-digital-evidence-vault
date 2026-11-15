import { authentication, AuthenticationError, type AuthenticationClient } from '../auth/client.ts'
import { isCaseId } from '../cases/api.ts'

// Conservative UI budget matching the server default. Deployments may lower it.
export const UPLOAD_MAX_BYTES = 10 * 1024 * 1024
type Context = ReturnType<AuthenticationClient['getSnapshot']>
export type UploadAttempt = Readonly<{ caseId: string; file: File; key: string; context: Context }>
export type UploadReceipt = Readonly<{ id: string; caseId: string; submittedBy: string; originalFilename: string; receivedAt: string; byteCount: number; sha256: string }>

export function uploadFileError(file: File | null): string {
  if (!file) return 'Select one evidence file.'
  if (!Number.isSafeInteger(file.size) || file.size < 1 || file.size > UPLOAD_MAX_BYTES) return 'Select a nonempty file no larger than 10 MiB (10,485,760 bytes). The server may enforce a lower limit.'
  // The backend accepts a literal header, not RFC 5987 or percent encoding.
  // Restrict to lossless printable ASCII, including no header-edge whitespace.
  if (!file.name || file.name.length > 200 || file.name !== file.name.trim() ||
      /[^\x20-\x7e]|[/\\:]/.test(file.name) || file.name === '.' || file.name === '..') return 'Use a filename of 1–200 printable ASCII characters, without leading/trailing spaces, path separators or colon. Rename a local copy before selecting it; this form never changes the file.'
  return ''
}

export function prepareUpload(caseId: string, file: File, client: AuthenticationClient = authentication): UploadAttempt {
  const context = client.getSnapshot()
  if (!isCaseId(caseId) || uploadFileError(file)) throw new AuthenticationError('badRequest')
  if (context.status !== 'authenticated' || !context.identity?.roles.includes('INVESTIGATOR')) throw new AuthenticationError('forbidden')
  return Object.freeze({ caseId, file, key: crypto.randomUUID(), context })
}

export async function uploadEvidence(attempt: UploadAttempt, client: AuthenticationClient = authentication): Promise<UploadReceipt> {
  if (client.getSnapshot() !== attempt.context) throw new AuthenticationError('cancelled')
  if (!isCaseId(attempt.caseId) || !isCaseId(attempt.key) || uploadFileError(attempt.file)) throw new AuthenticationError('badRequest')
  const value = await client.request<unknown>(`/api/cases/${attempt.caseId}/evidence`, { method: 'POST', expectedStatus: 201,
    headers: { 'Content-Type': 'application/octet-stream', 'X-Evidence-Filename': attempt.file.name, 'Idempotency-Key': attempt.key }, body: attempt.file })
  if (client.getSnapshot() !== attempt.context) throw new AuthenticationError('cancelled')
  const data = value as Partial<UploadReceipt> | null
  const keys = ['id', 'caseId', 'submittedBy', 'originalFilename', 'receivedAt', 'byteCount', 'sha256']
  if (!data || typeof data !== 'object' || Array.isArray(data) || Object.keys(data).length !== keys.length || !keys.every(key => Object.hasOwn(data, key)) ||
      typeof data.id !== 'string' || !isCaseId(data.id) || typeof data.caseId !== 'string' || data.caseId.toLowerCase() !== attempt.caseId.toLowerCase() ||
      typeof data.submittedBy !== 'string' || !isCaseId(data.submittedBy) || data.submittedBy.toLowerCase() !== attempt.context.identity?.id.toLowerCase() ||
      data.originalFilename !== attempt.file.name || data.byteCount !== attempt.file.size ||
      typeof data.receivedAt !== 'string' || /\s/.test(data.receivedAt) || !/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(data.receivedAt) ||
      !Number.isFinite(Date.parse(data.receivedAt)) || new Date(data.receivedAt).toISOString().slice(0, 19) !== data.receivedAt.slice(0, 19) ||
      typeof data.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(data.sha256) || data.sha256.length !== 64) throw new AuthenticationError('uncertain')
  return Object.freeze({ id: data.id, caseId: data.caseId, submittedBy: data.submittedBy, originalFilename: data.originalFilename,
    receivedAt: data.receivedAt, byteCount: data.byteCount, sha256: data.sha256 }) as UploadReceipt
}

export function uploadFailure(error: unknown): string {
  if (error instanceof AuthenticationError) {
    if (error.code === 'badRequest') return 'Upload rejected. Check the filename and nonempty file size.'
    if (error.code === 'tooLarge') return 'The server rejected the file size. Its configured limit may be lower than 10 MiB.'
    if (error.code === 'forbidden') return 'Upload denied. Your case permission or CSRF session may have changed.'
    if (error.code === 'notFound') return 'The case is unavailable or upload access is denied. Only an active case investigator or manager may upload.'
    if (error.code === 'conflict') return 'Idempotency conflict: this key has a different payload or a STAGING/FAILED attempt. Do not assume failure or submit under a new key; ask an operator to reconcile it.'
  }
  return 'Upload could not be confirmed. Ingestion may already have completed. No automatic retry was made. You may explicitly retry this same file and key, or ask an operator to reconcile it. Leaving this page loses the in-memory retry key.'
}
