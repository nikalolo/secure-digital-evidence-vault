export const supportedRoles = ['ADMIN', 'INVESTIGATOR', 'ANALYST', 'AUDITOR'] as const
type Role = typeof supportedRoles[number]
export type Identity = Readonly<{ id: string; username: string; roles: readonly Role[] }>
type Snapshot = Readonly<{ status: 'anonymous' | 'authenticating' | 'authenticated'; identity: Identity | null }>
type RequestContext = { signal?: AbortSignal; isCurrent?: () => boolean; maxResponseBytes?: number; strictJson?: boolean; responseMode?: 'custody-history' }
const custodyUuid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
const custodyHistoryPath = new RegExp(`^/api/cases/${custodyUuid}/evidence/${custodyUuid}/custody(?:\\?after=(?:-1|0|[1-9][0-9]*))?$`)
const isCustodyHistoryPath = (path: string) => custodyHistoryPath.test(path) &&
  (path.indexOf('?') === -1 || Number.isSafeInteger(Number(path.split('?after=')[1])))
type Failure = 'credentials' | 'forbidden' | 'notFound' | 'unavailable' | 'cancelled' | 'transport' | 'badRequest' | 'conflict' | 'uncertain' | 'tooLarge'

const messages: Record<Failure, string> = {
  tooLarge: 'The server rejected the request size.',
  badRequest: 'The server rejected the case fields. Check the title and description.',
  conflict: 'The server reported a conflict. Check your cases before submitting again.',
  uncertain: 'Creation could not be confirmed. The case may already have been created. Check your cases before submitting again.',
  credentials: 'Sign-in failed. Check your credentials and try again.',
  forbidden: 'The request was denied. Check your access before trying again.',
  notFound: 'The requested resource is unavailable or you do not have access.',
  unavailable: 'Unable to complete the request. Check your connection or try again later.',
  cancelled: 'The authentication context changed. Sign in again if needed.',
  transport: 'Sign-in requires HTTPS. Use the trusted local HTTPS development server.',
}

export class AuthenticationError extends Error {
  readonly code: Failure
  constructor(code: Failure) { super(messages[code]); this.code = code; this.name = 'AuthenticationError' }
}

const hasControl = (value: string) => Array.from(value).some(char => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)

function identityFrom(value: unknown): Identity {
  const data = value as { id?: unknown; username?: unknown; roles?: unknown }
  if (!data || typeof data.id !== 'string' || !data.id || typeof data.username !== 'string' ||
      !data.username || !Array.isArray(data.roles) || !data.roles.length) throw new AuthenticationError('unavailable')
  const roles = data.roles.map((entry: unknown) => {
    const authority = (entry as { authority?: unknown } | null)?.authority
    const role = typeof authority === 'string' ? authority.replace(/^ROLE_/, '') : ''
    if (!supportedRoles.includes(role as Role)) throw new AuthenticationError('unavailable')
    return role as Role
  })
  return Object.freeze({ id: data.id, username: data.username, roles: Object.freeze([...new Set(roles)]) })
}

// Credentials are never exposed through the observable snapshot, React state, or storage.
export class AuthenticationClient {
  #authorization: string | null = null
  #generation = 0
  #requests = new Set<AbortController>()
  #listeners = new Set<() => void>()
  #snapshot: Snapshot = Object.freeze({ status: 'anonymous', identity: null })
  #send: typeof fetch
  #isHttps: () => boolean

  constructor(send: typeof fetch = (...args) => fetch(...args), isHttps: () => boolean = () => location.protocol === 'https:') {
    this.#send = send
    this.#isHttps = isHttps
  }

  getSnapshot = (): Snapshot => this.#snapshot
  subscribe = (listener: () => void) => { this.#listeners.add(listener); return () => { this.#listeners.delete(listener) } }

  #publish(status: Snapshot['status'], identity: Identity | null = null) {
    this.#snapshot = Object.freeze({ status, identity })
    this.#listeners.forEach(listener => listener())
  }

  signOut = () => {
    this.#generation++
    this.#authorization = null
    this.#requests.forEach(request => request.abort())
    this.#requests.clear()
    this.#publish('anonymous')
  }

  #current(generation: number) {
    if (generation !== this.#generation || !this.#authorization) throw new AuthenticationError('cancelled')
  }

  async #json(path: string, generation: number, options: RequestInit = {}, expectedStatus?: number, context: RequestContext = {}): Promise<unknown> {
    this.#current(generation)
    const controller = new AbortController()
    const abort = () => controller.abort()
    const check = () => {
      this.#current(generation)
      if (controller.signal.aborted || context.isCurrent?.() === false) throw new AuthenticationError('cancelled')
    }
    context.signal?.addEventListener('abort', abort, { once: true })
    if (context.signal?.aborted) abort()
    this.#requests.add(controller)
    const timeout = setTimeout(abort, 20_000)
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
    controller.signal.addEventListener('abort', () => { if (reader) void reader.cancel().catch(() => {}) }, { once: true })
    try {
      check()
      const headers = new Headers(options.headers)
      headers.set('Authorization', this.#authorization!)
      headers.set('Accept', 'application/json')
      const needsSession = path === '/api/auth/csrf' || (options.method !== undefined && options.method !== 'GET')
      const response = await this.#send(path, { ...options, headers, signal: controller.signal,
        // Reads authenticate through our explicit header. Browser-managed Basic
        // credentials can intercept a 401 with native UI. Only CSRF bootstrap
        // and unsafe commands need the session cookie; keep it on those calls.
        // The trusted UI edge suppresses native challenges on their 401s only.
        mode: 'same-origin', credentials: needsSession ? 'same-origin' : 'omit',
        cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' })
      check()
      if (response.status === 401) { this.signOut(); throw new AuthenticationError('credentials') }
      if (response.status === 403) throw new AuthenticationError('forbidden')
      if (response.status === 404) throw new AuthenticationError('notFound')
      if (response.status === 400) throw new AuthenticationError('badRequest')
      if (response.status === 409) throw new AuthenticationError('conflict')
      if (response.status === 413) throw new AuthenticationError('tooLarge')
      if (expectedStatus !== undefined && response.status !== expectedStatus) throw new AuthenticationError('uncertain')
      if (!response.ok) throw new AuthenticationError('unavailable')
      let data: unknown
      if (context.maxResponseBytes !== undefined) {
        const max = context.maxResponseBytes
        const ceiling = context.responseMode === 'custody-history' && options.method === 'GET' && isCustodyHistoryPath(path) ? 524288 : 4096
        if (!Number.isSafeInteger(max) || max < 1 || max > ceiling || !response.body) throw new AuthenticationError('unavailable')
        if (context.strictJson && (!/^application\/json(?:;\s*charset=utf-8)?$/i.test(response.headers.get('Content-Type') ?? '') ||
          !response.headers.get('Cache-Control')?.split(',').some(value => value.trim().toLowerCase() === 'no-store') ||
          response.headers.has('Content-Encoding') || response.headers.has('Content-Range'))) throw new AuthenticationError('unavailable')
        const declared = response.headers.get('Content-Length')
        if (declared !== null && (!/^[1-9][0-9]*$/.test(declared) || !Number.isSafeInteger(Number(declared)) || Number(declared) > max)) throw new AuthenticationError('unavailable')
        reader = response.body.getReader()
        const bytes = new Uint8Array(max)
        let length = 0
        while (true) {
          check()
          const part = await reader.read()
          check()
          if (part.done) break
          if (part.value.byteLength > max - length) throw new AuthenticationError('unavailable')
          bytes.set(part.value, length); length += part.value.byteLength
        }
        if (declared !== null && length !== Number(declared)) throw new AuthenticationError('unavailable')
        try { data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length))) }
        finally { bytes.fill(0) }
      } else data = await response.json()
      check()
      return data
    } catch (error) {
      if (error instanceof AuthenticationError) throw error
      check()
      throw new AuthenticationError(expectedStatus === undefined ? 'unavailable' : 'uncertain')
    } finally {
      controller.abort()
      if (reader) { void reader.cancel().catch(() => {}); reader.releaseLock() }
      context.signal?.removeEventListener('abort', abort)
      clearTimeout(timeout)
      this.#requests.delete(controller)
    }
  }

  async #token(generation: number, context: RequestContext = {}): Promise<string> {
    const data = await this.#json('/api/auth/csrf', generation, {}, undefined, { ...context, strictJson: false }) as { headerName?: unknown; token?: unknown }
    if (!data || data.headerName !== 'X-CSRF-TOKEN' || typeof data.token !== 'string' ||
        !data.token || data.token.length > 4096 || /\s/.test(data.token) || hasControl(data.token)) throw new AuthenticationError('unavailable')
    return data.token
  }

  // Exact binary read contract. Keep abort/generation guards alive through EOF.
  async requestBinary(path: string, expectedBytes: number, signal: AbortSignal, isCurrent: () => boolean = () => true): Promise<{ blob: Blob; disposition: string }> {
    const uuid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
    if (/\s/.test(path) || !new RegExp(`^/api/cases/${uuid}/evidence/${uuid}/download$`).test(path) ||
        this.#snapshot.status !== 'authenticated') throw new AuthenticationError('forbidden')
    if (!Number.isSafeInteger(expectedBytes) || expectedBytes < 1 || expectedBytes > 16777216) throw new AuthenticationError('unavailable')
    const generation = this.#generation
    const controller = new AbortController()
    const abort = () => controller.abort()
    const check = () => { this.#current(generation); if (controller.signal.aborted || !isCurrent()) throw new AuthenticationError('cancelled') }
    signal.addEventListener('abort', abort, { once: true })
    if (signal.aborted) abort()
    this.#requests.add(controller)
    const timeout = setTimeout(abort, 20_000)
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
    let bytes: Uint8Array<ArrayBuffer> | undefined
    controller.signal.addEventListener('abort', () => { if (reader) void reader.cancel().catch(() => {}) }, { once: true })
    try {
      check()
      const response = await this.#send(path, { method: 'GET', headers: { Authorization: this.#authorization!, Accept: 'application/octet-stream' },
        signal: controller.signal, mode: 'same-origin', credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' })
      check()
      if (response.status === 401) { this.signOut(); throw new AuthenticationError('credentials') }
      if (response.status === 403) throw new AuthenticationError('forbidden')
      if (response.status === 404) throw new AuthenticationError('notFound')
      if (response.status === 409) throw new AuthenticationError('conflict')
      if (response.status !== 200 || response.headers.get('Content-Type') !== 'application/octet-stream' ||
          response.headers.get('Content-Length') !== String(expectedBytes) || response.headers.get('X-Content-Type-Options') !== 'nosniff' ||
          !response.headers.get('Cache-Control')?.split(',').some(value => value.trim().toLowerCase() === 'no-store') ||
          response.headers.has('Content-Range') || response.headers.has('Content-Encoding') ||
          !/^attachment; filename="[A-Za-z0-9._ -]{1,200}"$/.test(response.headers.get('Content-Disposition') ?? '') || !response.body)
        throw new AuthenticationError('unavailable')
      reader = response.body.getReader()
      bytes = new Uint8Array(expectedBytes)
      let length = 0
      while (true) {
        check()
        const part = await reader.read()
        check()
        if (part.done) break
        length += part.value.byteLength
        if (length > expectedBytes || length > 16777216) throw new AuthenticationError('unavailable')
        bytes.set(part.value, length - part.value.byteLength)
      }
      if (length !== expectedBytes) throw new AuthenticationError('unavailable')
      check()
      return { blob: new Blob([bytes], { type: 'application/octet-stream' }), disposition: response.headers.get('Content-Disposition')! }
    } catch (error) {
      if (error instanceof AuthenticationError) throw error
      check()
      throw new AuthenticationError('unavailable')
    } finally {
      controller.abort()
      // Cancellation must not hold completion hostage to an unresponsive source.
      if (reader) { void reader.cancel().catch(() => {}); reader.releaseLock() }
      bytes?.fill(0)
      clearTimeout(timeout); signal.removeEventListener('abort', abort); this.#requests.delete(controller)
    }
  }

  async login(username: string, password: string): Promise<void> {
    this.signOut()
    const generation = this.#generation
    try {
      if (!this.#isHttps()) throw new AuthenticationError('transport')
      if (!username || !password || username.includes(':') || hasControl(username) || hasControl(password)) throw new AuthenticationError('credentials')
      const bytes = new TextEncoder().encode(`${username}:${password}`)
      this.#authorization = `Basic ${btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''))}`
      bytes.fill(0)
      username = ''; password = ''
      this.#publish('authenticating')
      const identity = identityFrom(await this.#json('/api/auth/me', generation))
      await this.#token(generation)
      this.#current(generation)
      this.#publish('authenticated', identity)
    } catch (error) {
      if (generation === this.#generation) this.signOut()
      throw error instanceof AuthenticationError ? error : new AuthenticationError('unavailable')
    }
  }

  // API workflows must await this result before changing their own state.
  // Every unsafe call gets a fresh session-bound token and is sent exactly once.
  async request<T>(path: string, options: { method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'; body?: BodyInit; headers?: HeadersInit; expectedStatus?: number } & RequestContext = {}): Promise<T> {
    if (!/^\/api\/[A-Za-z0-9/_-]+(?:\?[^#\\\s]*)?$/.test(path) || this.#snapshot.status !== 'authenticated') throw new AuthenticationError('forbidden')
    const generation = this.#generation
    const method = options.method ?? 'GET'
    if (options.responseMode !== undefined && (options.responseMode !== 'custody-history' || method !== 'GET' || !isCustodyHistoryPath(path) ||
        options.maxResponseBytes !== 524288 || options.strictJson !== true)) throw new AuthenticationError('forbidden')
    const headers = new Headers(options.headers)
    // Callers cannot supply authentication or stale CSRF state.
    headers.delete('X-CSRF-TOKEN')
    if (method !== 'GET') headers.set('X-CSRF-TOKEN', await this.#token(generation, options))
    this.#current(generation)
    const { expectedStatus, signal, isCurrent, maxResponseBytes, strictJson, responseMode, ...requestOptions } = options
    const data = await this.#json(path, generation, { ...requestOptions, method, headers }, expectedStatus, { signal, isCurrent, maxResponseBytes, strictJson, responseMode }) as T
    this.#current(generation)
    return data
  }
}

export const authentication = new AuthenticationClient()
