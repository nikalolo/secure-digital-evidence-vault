import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Link, useNavigate } from 'react-router'
import { authentication, AuthenticationError } from '../auth/client'
import { caseFieldErrors, createCase, type CreateCaseFields } from './api'

export function CreateCase() {
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const navigate = useNavigate()
  const mounted = useRef(false)
  const submitting = useRef<typeof context | null>(null)
  const titleInput = useRef<HTMLInputElement>(null)
  const descriptionInput = useRef<HTMLTextAreaElement>(null)
  const [state, setState] = useState({ context, fields: { title: '', description: '' }, errors: {} as Partial<CreateCaseFields>, pending: false, failure: '' })
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  if (context.status !== 'authenticated') return null
  if (!context.identity?.roles.includes('INVESTIGATOR')) return <>
    <p role="alert">Case creation requires an active INVESTIGATOR identity. Your account cannot create cases.</p>
    <Link className="button" to="/cases">Return to cases</Link>
  </>
  const current = state.context === context ? state : { context, fields: { title: '', description: '' }, errors: {}, pending: false, failure: '' }
  const update = (field: keyof CreateCaseFields, value: string) => setState({ ...current, fields: { ...current.fields, [field]: value }, errors: {}, failure: '' })
  return <section className="case-form info-card" aria-label="Case creation">
    <p>The server assigns you as responsible investigator and initial case manager. Description may be empty.</p>
    <form noValidate autoComplete="off" aria-busy={current.pending} onSubmit={event => {
      event.preventDefault()
      if (submitting.current === context || authentication.getSnapshot() !== context) return
      const errors = caseFieldErrors(current.fields)
      if (Object.keys(errors).length) {
        setState({ ...current, errors, failure: 'Check the highlighted fields.' })
        if (errors.title) titleInput.current?.focus(); else descriptionInput.current?.focus()
        return
      }
      submitting.current = context
      setState({ ...current, pending: true, errors: {}, failure: '' })
      void createCase(current.fields).then(item => {
        if (mounted.current && authentication.getSnapshot() === context) navigate(`/cases/${item.id}`, { replace: true, state: { createdCaseId: item.id } })
      }).catch(error => {
        if (mounted.current && authentication.getSnapshot() === context) setState({ ...current, pending: false,
          failure: error instanceof AuthenticationError ? error.code === 'forbidden'
            ? 'Creation was denied. Your permission or CSRF session may have changed. Check your access before submitting again.' : error.message
            : 'Creation could not be confirmed. Check your cases before submitting again.' })
      }).finally(() => { if (submitting.current === context) submitting.current = null })
    }}>
      <label htmlFor="case-title-input">Title (required)</label>
      <input id="case-title-input" ref={titleInput} value={current.fields.title} required readOnly={current.pending}
        aria-invalid={Boolean(current.errors.title)} aria-describedby="title-help title-error" onChange={event => update('title', event.target.value)} />
      <span id="title-help" className="muted">At most 200 characters.</span>
      <span id="title-error" className="field-error">{current.errors.title}</span>
      <label htmlFor="case-description-input">Description</label>
      <textarea id="case-description-input" ref={descriptionInput} rows={6} value={current.fields.description} readOnly={current.pending}
        aria-invalid={Boolean(current.errors.description)} aria-describedby="description-help description-error" onChange={event => update('description', event.target.value)} />
      <span id="description-help" className="muted">At most 4,000 characters. An empty description is accepted.</span>
      <span id="description-error" className="field-error">{current.errors.description}</span>
      <div role="alert">{current.failure}</div>
      <div role="status">{current.pending ? 'Creating case. Waiting for server confirmation.' : ''}</div>
      <div className="page-links">
        <button className="button button-primary" type="submit" disabled={current.pending}>{current.pending ? 'Creating case…' : 'Create case'}</button>
        <Link className="button" to="/cases">{current.failure ? 'Check your cases' : 'Return to cases'}</Link>
      </div>
    </form>
  </section>
}
