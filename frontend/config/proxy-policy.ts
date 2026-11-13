// Exact read endpoints for authentication and Milestone 3A case discovery/details.
const uuid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
const supported = new RegExp(`^/api/(?:auth/(?:me|csrf)|cases(?:/${uuid})?)$`)

export function isAllowedBackendRequest(method: string | undefined, rawUrl: string | undefined): boolean {
  if (method !== 'GET' || !rawUrl || /\s/.test(rawUrl)) return false
  return rawUrl === '/actuator/health' || supported.test(rawUrl)
}
