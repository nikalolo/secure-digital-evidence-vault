import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { authentication } from '../auth/client'
import { grantMembership, membershipErrors, membershipFailure, responsibilities, type MembershipFields } from './membership'

export function GrantMembership({ caseId }: { caseId: string }) {
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const mounted = useRef(false)
  const submitting = useRef<typeof context | null>(null)
  const target = useRef<HTMLInputElement>(null)
  const responsibility = useRef<HTMLSelectElement>(null)
  const [state, setState] = useState({ context, fields: { userId: '', responsibility: '' }, errors: {} as Partial<MembershipFields>, pending: false, failure: '', success: '' })
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  if (context.status !== 'authenticated') return null
  if (!context.identity?.roles.includes('INVESTIGATOR')) return <p>Membership grants require an active INVESTIGATOR with MANAGER membership in this case.</p>
  const current = state.context === context ? state : { context, fields: { userId: '', responsibility: '' }, errors: {}, pending: false, failure: '', success: '' }
  const update = (field: keyof MembershipFields, value: string) => setState({ ...current, fields: { ...current.fields, [field]: value }, errors: {}, failure: '', success: '' })
  return <section className="case-form info-card" aria-labelledby="membership-heading">
    <h2 id="membership-heading">Grant case membership</h2>
    <p>This action grants access to potentially sensitive case evidence. Confirm the target user UUID and responsibility before submitting.</p>
    <p>Only an active INVESTIGATOR with MANAGER membership in this case can grant access. The server checks permission. ADMIN has no special grant authority.</p>
    <p id="membership-help">Use a known user UUID; there is no user directory or membership list here. MANAGER and INVESTIGATOR require an INVESTIGATOR global role; ANALYST and AUDITOR require the matching global role. AUDITOR has no evidence-byte access. Existing records cannot be edited or reactivated here.</p>
    <form noValidate autoComplete="off" aria-busy={current.pending} onSubmit={event => {
      event.preventDefault()
      if (submitting.current === context || authentication.getSnapshot() !== context) return
      const errors = membershipErrors(current.fields)
      if (Object.keys(errors).length) {
        setState({ ...current, errors, failure: 'Check the highlighted fields.', success: '' })
        if (errors.userId) target.current?.focus(); else responsibility.current?.focus()
        return
      }
      submitting.current = context
      setState({ ...current, pending: true, errors: {}, failure: '', success: '' })
      void grantMembership(caseId, current.fields).then(item => {
        if (mounted.current && authentication.getSnapshot() === context) setState({ ...current, pending: false,
          success: `Membership granted: ${item.userId} as ${item.responsibility}.`, failure: '' })
      }).catch(error => {
        if (mounted.current && authentication.getSnapshot() === context) setState({ ...current, pending: false, success: '', failure: membershipFailure(error) })
      }).finally(() => { if (submitting.current === context) submitting.current = null })
    }}>
      <label htmlFor="membership-user">Target user UUID (required)</label>
      <input id="membership-user" ref={target} required value={current.fields.userId} readOnly={current.pending} spellCheck={false}
        aria-invalid={Boolean(current.errors.userId)} aria-describedby="membership-help membership-user-error" onChange={event => update('userId', event.target.value)} />
      <span id="membership-user-error" className="field-error">{current.errors.userId}</span>
      <label htmlFor="membership-responsibility">Responsibility (required)</label>
      <select id="membership-responsibility" ref={responsibility} required value={current.fields.responsibility} disabled={current.pending}
        aria-invalid={Boolean(current.errors.responsibility)} aria-describedby="membership-help membership-role-error" onChange={event => update('responsibility', event.target.value)}>
        <option value="">Choose responsibility</option>
        {responsibilities.map(role => <option key={role} value={role}>{role}</option>)}
      </select>
      <span id="membership-role-error" className="field-error">{current.errors.responsibility}</span>
      {current.failure && <p role="alert">{current.failure}</p>}
      <p role="status">{current.pending ? 'Waiting for server confirmation. Do not submit again.' : current.success}</p>
      <button className="button button-primary" type="submit" disabled={current.pending}>{current.pending ? 'Granting membership…' : 'Grant membership'}</button>
    </form>
  </section>
}
