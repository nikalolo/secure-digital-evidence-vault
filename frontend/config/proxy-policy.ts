// Exact authentication/case reads and the sole authorized creation command.
const uuid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
const supported = new RegExp(`^/api/(?:auth/(?:me|csrf)|cases(?:/${uuid})?)$`)

export function isAllowedBackendRequest(method: string | undefined, rawUrl: string | undefined): boolean {
  if (method === 'POST') return rawUrl === '/api/cases'
  if (method !== 'GET' || !rawUrl || /\s/.test(rawUrl)) return false
  return rawUrl === '/actuator/health' || supported.test(rawUrl)
}

// Fetch cannot retain an HttpOnly CSRF cookie while omitting browser-managed
// HTTP authentication. On these cookie-bearing UI calls only, keep the denial
// but let the private login form handle it instead of a native Basic dialog.
export function suppressNativeChallenge(method: string | undefined, rawUrl: string | undefined,
  authorization: string | undefined, status: number | undefined): boolean {
  return status === 401 && Boolean(authorization?.startsWith('Basic ')) &&
    (method === 'GET' && rawUrl === '/api/auth/csrf' || method === 'POST' && rawUrl === '/api/cases')
}
