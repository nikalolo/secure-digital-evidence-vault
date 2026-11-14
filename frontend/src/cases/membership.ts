import { authentication, AuthenticationError, type AuthenticationClient } from '../auth/client.ts'
import { isCaseId } from './api.ts'

export const responsibilities = ['MANAGER', 'INVESTIGATOR', 'ANALYST', 'AUDITOR'] as const
export type MembershipFields = { userId: string; responsibility: string }
export type Membership = Readonly<MembershipFields & { caseId: string; active: true; assignedBy: string; assignedAt: string }>

export function membershipErrors(fields: MembershipFields): Partial<MembershipFields> {
  return {
    ...(!isCaseId(fields.userId) ? { userId: 'Enter the target user UUID in full (36 characters).' } : {}),
    ...(!responsibilities.some(role => role === fields.responsibility) ? { responsibility: 'Choose a supported responsibility.' } : {}),
  }
}

export function membershipFailure(error: unknown): string {
  if (error instanceof AuthenticationError) {
    switch (error.code) {
      case 'badRequest': return 'The server rejected the grant. Check the user UUID and responsibility. The target must be active and have a compatible global role.'
      case 'conflict': return 'A membership record already exists for this user, possibly inactive. This form cannot edit or reactivate it. Ask an authorized case manager to check access.'
      case 'forbidden': return 'Grant denied. You need active INVESTIGATOR identity and MANAGER membership in this case. Your permission or CSRF session may have changed.'
      case 'notFound': return 'The case or grant endpoint is unavailable. Check your case access.'
      case 'unavailable': return 'The request could not be prepared. Check your connection and access before submitting again.'
      case 'credentials': return 'Authentication failed. Sign in again.'
      case 'cancelled': return 'The authentication context changed.'
    }
  }
  return 'Membership grant could not be confirmed. Access may already have been granted. Ask an authorized case manager to check before submitting again. No automatic retry was made.'
}

export async function grantMembership(caseId: string, fields: MembershipFields, client: AuthenticationClient = authentication): Promise<Membership> {
  if (!isCaseId(caseId) || Object.keys(membershipErrors(fields)).length) throw new AuthenticationError('badRequest')
  const actor = client.getSnapshot().identity?.id
  const data = await client.request<unknown>(`/api/cases/${caseId}/memberships`, { method: 'POST', expectedStatus: 201,
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ userId: fields.userId, responsibility: fields.responsibility }) }) as Partial<Membership> | null
  if (!data || typeof data.caseId !== 'string' || data.caseId.toLowerCase() !== caseId.toLowerCase() ||
      typeof data.userId !== 'string' || data.userId.toLowerCase() !== fields.userId.toLowerCase() ||
      data.responsibility !== fields.responsibility || data.active !== true ||
      typeof data.assignedBy !== 'string' || !isCaseId(data.assignedBy) || data.assignedBy.toLowerCase() !== actor?.toLowerCase() ||
      typeof data.assignedAt !== 'string' || !/^\d{4}-\d{2}-\d{2}T.*Z$/.test(data.assignedAt) || !Number.isFinite(Date.parse(data.assignedAt))) throw new AuthenticationError('uncertain')
  return Object.freeze({ caseId: data.caseId, userId: data.userId, responsibility: data.responsibility,
    active: true, assignedBy: data.assignedBy, assignedAt: data.assignedAt })
}
