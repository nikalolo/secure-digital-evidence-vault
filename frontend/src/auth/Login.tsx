import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Navigate } from 'react-router'
import { authentication, AuthenticationError } from './client'

export function Login() {
  const snapshot = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const heading = useRef<HTMLHeadingElement>(null)
  const form = useRef<HTMLFormElement>(null)
  const errorBox = useRef<HTMLParagraphElement>(null)
  const attempt = useRef({ sequence: 0 })
  const [error, setError] = useState('')
  const busy = snapshot.status === 'authenticating'
  const secure = location.protocol === 'https:'

  useEffect(() => {
    const guard = attempt.current
    document.title = 'Login | Evidence Vault'
    heading.current?.focus()
    return () => { guard.sequence++ }
  }, [])
  useEffect(() => { if (error) errorBox.current?.focus() }, [error])

  if (snapshot.identity) return <Navigate to="/" replace />
  return <section className="login-panel" aria-labelledby="login-title">
    <span className="eyebrow">Identity and access</span>
    <h1 id="login-title" ref={heading} tabIndex={-1}>Login</h1>
    <p>Use your vault identity. Credentials stay in application memory until local sign-out or a page reload.</p>
    <p id="login-limitations" className="muted">Local sign-out does not invalidate your server credentials or clear the browser’s internal Basic authentication cache. Browser password managers are controlled by your browser.</p>
    {!secure && <p role="alert">Sign-in requires HTTPS. Configure the trusted local HTTPS development server.</p>}
    <form ref={form} autoComplete="off" aria-describedby="login-limitations" aria-busy={busy}
      onSubmit={async event => {
        event.preventDefault()
        if (busy || !secure) return
        const current = ++attempt.current.sequence
        setError('')
        const fields = event.currentTarget.elements
        const username = fields.namedItem('username') as HTMLInputElement
        const password = fields.namedItem('password') as HTMLInputElement
        const pending = authentication.login(username.value, password.value)
        password.value = ''
        try {
          await pending
          if (current === attempt.current.sequence) form.current?.reset()
        } catch (failure) {
          if (current === attempt.current.sequence) setError(failure instanceof AuthenticationError ? failure.message : 'Unable to sign in. Try again later.')
        }
      }}>
      <label htmlFor="username">Username</label>
      <input id="username" name="username" type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} required maxLength={200} disabled={busy || !secure} />
      <label htmlFor="password">Password</label>
      <input id="password" name="password" type="password" autoComplete="off" required maxLength={1024} disabled={busy || !secure} />
      {error && <p ref={errorBox} role="alert" tabIndex={-1}>{error}</p>}
      <button className="button button-primary" type="submit" disabled={busy || !secure}>{busy ? 'Signing in…' : 'Sign in'}</button>
      {busy && <button className="button" type="button" onClick={() => { attempt.current.sequence++; authentication.signOut(); setError('') }}>Cancel sign-in</button>}
    </form>
    <p className="muted">Refreshing this page requires credentials again. Route visibility grants no server permissions.</p>
  </section>
}
