// Vite skips its built-in Host allowlist on HTTPS. Enforce it ourselves too.
export function isAllowedLocalRequest(host: unknown, origin: unknown, port: number, https: boolean, authority: unknown = undefined): boolean {
  const expected = `127.0.0.1:${port}`
  // HTTP/2 can carry both headers. Neither may hide a conflicting value, and
  // exact comparison also rejects arrays, whitespace, userinfo and port variants.
  return (host !== undefined || authority !== undefined) &&
    (host === undefined || host === expected) &&
    (authority === undefined || authority === expected) &&
    (origin === undefined || origin === `${https ? 'https' : 'http'}://127.0.0.1:${port}`)
}
