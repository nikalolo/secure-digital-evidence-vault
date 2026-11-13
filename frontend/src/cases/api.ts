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
export const isCaseId = (value: string): boolean => value.length === 36 && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)

function caseFrom(value: unknown): InvestigationCase {
  const data = value as Partial<InvestigationCase> | null
  if (!data || typeof data.id !== 'string' || !isCaseId(data.id) ||
      typeof data.title !== 'string' || !data.title.trim() || data.title.length > 200 ||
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
