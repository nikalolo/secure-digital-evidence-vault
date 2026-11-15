import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { authentication } from '../auth/client'
import { verificationDescriptions, verificationFailure, verifyEvidence, type VerificationOutcome } from './verify'

export function VerifyEvidence({ caseId, evidenceId }: { caseId: string; evidenceId: string }) {
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const active = useRef<AbortController | null>(null)
  const [state, setState] = useState<{ context: typeof context; pending: boolean; outcome?: VerificationOutcome; error?: string }>({ context, pending: false })
  useEffect(() => {
    const clear = () => { active.current?.abort(); active.current = null }
    const unsubscribe = authentication.subscribe(clear)
    return () => { unsubscribe(); clear() }
  }, [context, caseId, evidenceId])
  const current: typeof state = state.context === context ? state : { context, pending: false }
  if (!context.identity?.roles.some(role => role === 'INVESTIGATOR' || role === 'ANALYST')) return <p>Integrity verification requires authorized INVESTIGATOR or ANALYST case membership. ADMIN and AUDITOR have no verification bypass.</p>
  return <section className="info-card" aria-label="Evidence integrity verification">
    <h2>Integrity observation</h2>
    <p id="verify-help">Ask the backend to check the stored evidence now. Each attempt is audited. This time-specific observation does not establish provenance, authenticity, legal admissibility, custody, continuing integrity or successful downloading.</p>
    <button className="button button-primary" type="button" aria-describedby="verify-help" disabled={current.pending} onClick={() => {
      if (active.current || authentication.getSnapshot() !== context) return
      const controller = new AbortController(), pathname = window.location.pathname
      active.current = controller
      const isCurrent = () => active.current === controller && window.location.pathname === pathname && authentication.getSnapshot() === context
      setState({ context, pending: true })
      void verifyEvidence(caseId, evidenceId, controller.signal, authentication, isCurrent).then(outcome => {
        if (isCurrent() && !controller.signal.aborted) setState({ context, pending: false, outcome })
      }).catch(error => {
        if (isCurrent() && !controller.signal.aborted) setState({ context, pending: false, error: verificationFailure(error) })
      }).finally(() => { if (active.current === controller) active.current = null })
    }}>{current.pending ? 'Checking integrity…' : 'Verify Integrity'}</button>
    <p role="status" aria-atomic="true">{current.pending ? 'Waiting for an authenticated backend observation. No percentage progress is available.' : current.outcome ? `Completed observation: ${current.outcome}. ${verificationDescriptions[current.outcome]}` : ''}</p>
    {current.error && <p role="alert">{current.error}</p>}
    <p className="muted">Results remain only in this screen’s memory. Cancellation cannot undo an audit operation already started. No automatic retries are performed.</p>
  </section>
}
