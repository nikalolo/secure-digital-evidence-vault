import { authentication, AuthenticationClient, AuthenticationError } from '../auth/client.ts'
import { isCaseId } from '../cases/api.ts'

export const verificationOutcomes = ['VERIFIED', 'MISMATCH', 'MISSING', 'AUTHENTICATION_FAILED', 'ERROR'] as const
export type VerificationOutcome = typeof verificationOutcomes[number]
export const verificationDescriptions: Record<VerificationOutcome, string> = {
  VERIFIED: 'The backend authenticated AES-GCM encryption and matched the plaintext SHA-256 to the acquisition digest for this observation.',
  MISMATCH: 'The backend authenticated the encrypted content, but its plaintext SHA-256 did not match the acquisition digest. Integrity was not confirmed.',
  MISSING: 'The backend could not find the encrypted evidence object. Integrity was not confirmed.',
  AUTHENTICATION_FAILED: 'AES-GCM authentication failed. Content, metadata or key problems may be involved; this result does not identify a cause. Integrity was not confirmed.',
  ERROR: 'The backend could not complete the integrity checks. Storage, format, metadata or key problems may be involved. Integrity was not confirmed.',
}

export async function verifyEvidence(caseId: string, evidenceId: string, signal: AbortSignal,
  client: AuthenticationClient = authentication, isCurrent: () => boolean = () => true): Promise<VerificationOutcome> {
  if (!isCaseId(caseId) || !isCaseId(evidenceId) || !client.getSnapshot().identity?.roles.some(role => role === 'INVESTIGATOR' || role === 'ANALYST')) throw new AuthenticationError('forbidden')
  const result = await client.request<unknown>(`/api/cases/${caseId}/evidence/${evidenceId}/verify`, {
    method: 'POST', expectedStatus: 200, signal, isCurrent, maxResponseBytes: 4096, strictJson: true,
  })
  if (signal.aborted || !isCurrent()) throw new AuthenticationError('cancelled')
  if (!result || typeof result !== 'object' || Array.isArray(result) || Object.keys(result).length !== 1 ||
      !Object.hasOwn(result, 'outcome') || !verificationOutcomes.includes((result as { outcome: VerificationOutcome }).outcome)) throw new AuthenticationError('unavailable')
  return (result as { outcome: VerificationOutcome }).outcome
}

export function verificationFailure(error: unknown): string {
  const code = error instanceof AuthenticationError ? error.code : ''
  if (code === 'notFound' || code === 'forbidden') return 'Verification access is denied or the evidence is unavailable. No completed observation is available here.'
  if (code === 'conflict') return 'The evidence is not ready for verification. No completed observation is available here.'
  if (code === 'badRequest') return 'The server rejected the verification request. No completed observation is available here.'
  return 'No completed verification observation could be confirmed. If a request was sent, the backend may have recorded an audit operation. Check access and service availability before explicitly trying again; another attempt creates another audit operation.'
}
