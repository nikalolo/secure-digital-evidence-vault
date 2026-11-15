import { authentication, AuthenticationError, type AuthenticationClient } from '../auth/client.ts'
import { isCaseId } from '../cases/api.ts'

export function attachmentFilename(disposition: string, original: string): string {
  const match = /^attachment; filename="([A-Za-z0-9._ -]{1,200})"$/.exec(disposition)
  let expected = original.replace(/[^A-Za-z0-9._ -]/gu, '_')
  if (!expected.trim() || expected === '.' || expected === '..') expected = 'evidence.bin'
  if (!match || match[0] !== disposition || match[1] !== expected) throw new AuthenticationError('unavailable')
  const name = match[1].replace(/^[ .]+|[ .]+$/g, '')
  // Avoid Windows device names as well as dot/empty names on all platforms.
  return !name || /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(name) ? 'evidence.bin' : name
}

export async function downloadEvidence(caseId: string, evidenceId: string, byteCount: number, originalFilename: string,
  signal: AbortSignal, client: AuthenticationClient = authentication, isCurrent: () => boolean = () => true) {
  if (!isCaseId(caseId) || !isCaseId(evidenceId)) throw new AuthenticationError('notFound')
  const context = client.getSnapshot()
  if (!context.identity?.roles.some(role => role === 'INVESTIGATOR' || role === 'ANALYST')) throw new AuthenticationError('forbidden')
  const result = await client.requestBinary(`/api/cases/${caseId}/evidence/${evidenceId}/download`, byteCount, signal, isCurrent)
  if (client.getSnapshot() !== context || signal.aborted || !isCurrent()) throw new AuthenticationError('cancelled')
  return { blob: result.blob, filename: attachmentFilename(result.disposition, originalFilename) }
}

export function downloadFailure(error: unknown): string {
  if (error instanceof AuthenticationError) {
    if (error.code === 'notFound') return 'Evidence is unavailable or download access is denied.'
    if (error.code === 'forbidden') return 'Download access was denied.'
    if (error.code === 'conflict') return 'The server could not release this evidence. It may be unpublished or its integrity/storage checks did not pass. Ask an operator to investigate.'
  }
  return 'Download could not be completed. No browser handoff was made. The server may have recorded this read attempt. No automatic retry was made.'
}
