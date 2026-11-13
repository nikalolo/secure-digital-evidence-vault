import { authentication, AuthenticationError, type AuthenticationClient } from '../auth/client.ts'

export type InvestigationCase = Readonly<{
  id: string
  title: string
  description: string
  responsibleInvestigator: string
  createdBy: string
  createdAt: string
}>

export const CASE_LIMIT = 100
export type CreateCaseFields = { title: string; description: string }
// Java String.length and HTML lengths both count UTF-16 code units. Java's
// isBlank uses Character.isWhitespace (NBSP is not whitespace there).
// eslint-disable-next-line no-control-regex -- exact backend whitespace contract
const javaBlank = /^[\u0009-\u000d\u001c-\u0020\u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]*$/
export function caseFieldErrors(fields: CreateCaseFields): Partial<CreateCaseFields> {
  return {
    ...(javaBlank.test(fields.title) ? { title: 'Enter a title.' } : fields.title.length > 200 ? { title: 'Use at most 200 characters for the title.' } : fields.title.includes('\0') ? { title: 'Remove the NUL character from the title.' } : {}),
    ...(fields.description.length > 4000 ? { description: 'Use at most 4,000 characters for the description.' } : fields.description.includes('\0') ? { description: 'Remove the NUL character from the description.' } : {}),
  }
}

export async function createCase(fields: CreateCaseFields, client: AuthenticationClient = authentication): Promise<InvestigationCase> {
  if (Object.keys(caseFieldErrors(fields)).length) throw new AuthenticationError('badRequest')
  const data = await client.request<unknown>('/api/cases', { method: 'POST', expectedStatus: 201,
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: fields.title, description: fields.description }) })
  try { return caseFrom(data) } catch { throw new AuthenticationError('uncertain') }
}
export const isCaseId = (value: string): boolean => value.length === 36 && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)

function caseFrom(value: unknown): InvestigationCase {
  const data = value as Partial<InvestigationCase> | null
  if (!data || typeof data.id !== 'string' || !isCaseId(data.id) ||
      typeof data.title !== 'string' || javaBlank.test(data.title) || data.title.includes('\0') || data.title.length > 200 ||
      typeof data.description !== 'string' || data.description.length > 4000 ||
      typeof data.responsibleInvestigator !== 'string' || !isCaseId(data.responsibleInvestigator) ||
      typeof data.createdBy !== 'string' || !isCaseId(data.createdBy) ||
      typeof data.createdAt !== 'string' || !/^\d{4}-\d{2}-\d{2}T.*Z$/.test(data.createdAt) ||
      !Number.isFinite(Date.parse(data.createdAt))) throw new AuthenticationError('unavailable')
  // Copy only the public contract. Never retain arbitrary server properties.
  return Object.freeze({ id: data.id, title: data.title, description: data.description,
    responsibleInvestigator: data.responsibleInvestigator, createdBy: data.createdBy, createdAt: data.createdAt })
}

export async function listCases(client: AuthenticationClient = authentication): Promise<readonly InvestigationCase[]> {
  const data = await client.request<unknown>('/api/cases')
  if (!Array.isArray(data) || data.length > CASE_LIMIT) throw new AuthenticationError('unavailable')
  const cases = data.map(caseFrom)
  if (new Set(cases.map(item => item.id)).size !== cases.length) throw new AuthenticationError('unavailable')
  return Object.freeze(cases)
}

export async function getCase(id: string, client: AuthenticationClient = authentication): Promise<InvestigationCase> {
  if (!isCaseId(id)) throw new AuthenticationError('notFound')
  const data = caseFrom(await client.request<unknown>(`/api/cases/${id}`))
  if (data.id.toLowerCase() !== id.toLowerCase()) throw new AuthenticationError('unavailable')
  return data
}
