// Exact authentication/case reads and supported case commands.
const uuid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
const supported = new RegExp(`^/api/(?:auth/(?:me|csrf)|cases(?:/${uuid})?)$`)
const membership = new RegExp(`^/api/cases/${uuid}/memberships$`)
const upload = new RegExp(`^/api/cases/${uuid}/evidence$`)
const isUpload = (url: string | undefined) => Boolean(url && !/\s/.test(url) && upload.test(url))
const token = '[A-Za-z0-9_-]{1,200}'
const limit = '(?:[1-9]|[1-9][0-9]|100)'
// Canonical list queries only: limit, cursor, or limit followed by cursor.
const evidence = new RegExp(`^/api/cases/${uuid}/evidence(?:/${uuid}|\\?limit=${limit}(?:&cursor=${token})?|\\?cursor=${token})?$`)
const download = new RegExp(`^/api/cases/${uuid}/evidence/${uuid}/download$`)
const verification = new RegExp(`^/api/cases/${uuid}/evidence/${uuid}/verify$`)
const isVerification = (url: string | undefined) => Boolean(url && !/\s/.test(url) && verification.test(url))
const isMembership = (url: string | undefined) => Boolean(url && !/\s/.test(url) && membership.test(url))

export function isAllowedBackendRequest(method: string | undefined, rawUrl: string | undefined): boolean {
  if (method === 'POST') return rawUrl === '/api/cases' || isMembership(rawUrl) || isUpload(rawUrl) || isVerification(rawUrl)
  if (method !== 'GET' || !rawUrl || /\s/.test(rawUrl)) return false
  return rawUrl === '/actuator/health' || supported.test(rawUrl) || evidence.test(rawUrl) || download.test(rawUrl)
}

// Fetch cannot retain an HttpOnly CSRF cookie while omitting browser-managed
// HTTP authentication. On these cookie-bearing UI calls only, keep the denial
// but let the private login form handle it instead of a native Basic dialog.
export function suppressNativeChallenge(method: string | undefined, rawUrl: string | undefined,
  authorization: string | undefined, status: number | undefined): boolean {
  return status === 401 && Boolean(authorization?.startsWith('Basic ')) &&
    (method === 'GET' && rawUrl === '/api/auth/csrf' || method === 'POST' && (rawUrl === '/api/cases' || isMembership(rawUrl) || isUpload(rawUrl) || isVerification(rawUrl)))
}
