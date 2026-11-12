// Vite skips its built-in Host allowlist on HTTPS. Enforce it ourselves too.
export function isAllowedLocalRequest(host: string | undefined, origin: string | undefined, port: number, https: boolean): boolean {
  return host === `127.0.0.1:${port}` &&
    (origin === undefined || origin === `${https ? 'https' : 'http'}://127.0.0.1:${port}`)
}
