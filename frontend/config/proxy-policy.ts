// Read-only foundation proxy. Extend deliberately when API integration is authorized.
const uuid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
const supported = new RegExp(`^/api/(?:auth/(?:me|csrf)|cases(?:/${uuid}(?:/evidence(?:/${uuid}(?:/(?:download|custody))?)?)?)?)$`)

export function isAllowedBackendRequest(method: string | undefined, rawUrl: string | undefined): boolean {
  if (method !== 'GET' || !rawUrl) return false
  const path = rawUrl.split('?')[0]
  return path === '/actuator/health' || supported.test(path)
}
