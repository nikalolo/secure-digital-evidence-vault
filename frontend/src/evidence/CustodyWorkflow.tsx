import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Link } from 'react-router'
import { authentication, AuthenticationError } from '../auth/client'
import { isCaseId } from '../cases/api'
import { ErrorState, LoadingState, UnavailableState } from '../components/States'
import { availableOperations, CustodyMutation, custodyFailure, getCustody, loadCustody, pendingEvent, prepareAttempt, uncertainMutation, validReason,
  type Attempt, type CustodyEvent, type Observation, type Operation, type Transfer } from './custody'

// Route-owned state is discarded on navigation or authentication changes.
type Context = ReturnType<typeof authentication.getSnapshot>
type View = { context: Context; scope: string; observation: Observation | null; events: readonly CustodyEvent[]; loading: boolean; error: string }
type CommandState = { context: Context; scope: string; pending: boolean; refreshNeeded: boolean; uncertain: boolean; attempt?: Attempt; receipt?: Transfer; error: string; notice: string }
const labels: Record<Operation, string> = { request: 'Request transfer', accept: 'Accept transfer', reject: 'Reject transfer', cancel: 'Cancel transfer', expire: 'Expire transfer' }

export function Custody({ caseId, evidenceId }: { caseId?: string; evidenceId?: string }) {
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const scope = `${caseId}/${evidenceId}`
  const reader = useRef<AbortController | null>(null), writer = useRef<AbortController | null>(null)
  const mutation = useRef(new CustodyMutation())
  const recipientInput = useRef<HTMLInputElement>(null), reasonInput = useRef<HTMLTextAreaElement>(null)
  const [view, setView] = useState<View>({ context, scope, observation: null, events: [], loading: true, error: '' })
  const [command, setCommand] = useState<CommandState>({ context, scope, pending: false, refreshNeeded: false, uncertain: false, error: '', notice: '' })
  const [form, setForm] = useState({ context, scope, recipient: '', reason: '', operation: 'request' as Operation, error: '' })
  const validIds = Boolean(caseId && isCaseId(caseId) && evidenceId && isCaseId(evidenceId))

  const readFresh = useCallback(async () => {
    if (context.status !== 'authenticated' || !caseId || !isCaseId(caseId) || !evidenceId || !isCaseId(evidenceId)) return
    reader.current?.abort()
    const controller = new AbortController(), pathname = window.location.pathname
    reader.current = controller
    const current = () => reader.current === controller && authentication.getSnapshot() === context && window.location.pathname === pathname
    try {
      const observation = await loadCustody(caseId, evidenceId, controller.signal, authentication, current)
      if (current() && !controller.signal.aborted) {
        setView({ context, scope, observation, events: observation.history.events, loading: false, error: '' })
        setCommand(value => value.context === context && value.scope === scope ? { ...value, refreshNeeded: false } : value)
      }
    } catch (error) {
      if (current() && !controller.signal.aborted) setView({ context, scope, observation: null, events: [], loading: false, error: custodyFailure(error) })
    } finally { if (reader.current === controller) reader.current = null }
  }, [context, caseId, evidenceId, scope])

  useEffect(() => {
    const clear = () => { reader.current?.abort(); writer.current?.abort(); reader.current = null; writer.current = null }
    const unsubscribe = authentication.subscribe(clear)
    void readFresh()
    return () => { unsubscribe(); clear() }
  }, [readFresh])

  function refresh() {
    setView({ context, scope, observation: null, events: [], loading: true, error: '' })
    void readFresh()
  }

  const currentView = view.context === context && view.scope === scope ? view : null
  const currentCommand = command.context === context && command.scope === scope ? command : null
  const fields = form.context === context && form.scope === scope ? form : { context, scope, recipient: '', reason: '', operation: 'request' as Operation, error: '' }
  const observation = currentView?.observation, pending = observation ? pendingEvent(observation) : null
  const operations = observation ? availableOperations(observation, context.identity) : []
  const operation = operations.includes(fields.operation) ? fields.operation : operations[0] ?? 'request'
  const blocked = !observation?.consistent || currentView?.loading || currentCommand?.pending || currentCommand?.uncertain || currentCommand?.refreshNeeded

  async function loadMore() {
    if (!currentView || !observation || !caseId || !evidenceId || reader.current || writer.current) return
    const after = currentView.events.at(-1)?.sequence ?? -1
    const controller = new AbortController(), pathname = window.location.pathname
    reader.current = controller
    const current = () => reader.current === controller && authentication.getSnapshot() === context && window.location.pathname === pathname
    setView({ ...currentView, loading: true, error: '' })
    try {
      const page = await getCustody(caseId, evidenceId, after, controller.signal, authentication, current)
      if (page.version < observation.current.version || page.events.some(event => currentView.events.some(old => old.id.toLowerCase() === event.id.toLowerCase()))) throw new AuthenticationError('unavailable')
      if (current() && !controller.signal.aborted) setView({ ...currentView, loading: false, events: [...currentView.events, ...page.events], observation:
        page.version === observation.current.version ? observation : { ...observation, current: page, consistent: false } })
    } catch (error) {
      if (current() && !controller.signal.aborted) setView({ ...currentView, loading: false, error: custodyFailure(error), observation: { ...observation, consistent: false } })
    } finally { if (reader.current === controller) reader.current = null }
  }

  async function send(attempt: Attempt) {
    if (writer.current || reader.current || authentication.getSnapshot() !== context) return
    const controller = new AbortController(), pathname = window.location.pathname
    writer.current = controller
    const current = () => writer.current === controller && authentication.getSnapshot() === context && window.location.pathname === pathname
    setCommand({ context, scope, pending: true, refreshNeeded: true, uncertain: false, attempt, error: '', notice: '' })
    try {
      const receipt = await mutation.current.run(attempt, controller.signal, current)
      if (current() && !controller.signal.aborted) {
        setCommand({ context, scope, pending: false, refreshNeeded: true, uncertain: false, receipt, error: '', notice: `Recorded transfer outcome: ${receipt.state}. Refreshing authoritative custody.` })
        setForm({ context, scope, recipient: '', reason: '', operation: 'request', error: '' })
        void refresh()
      }
    } catch (error) {
      if (current() && !controller.signal.aborted) {
        const uncertain = uncertainMutation(error)
        setCommand({ context, scope, pending: false, refreshNeeded: true, uncertain, attempt: uncertain ? attempt : undefined, error: custodyFailure(error, true), notice: '' })
      }
    } finally { if (writer.current === controller) writer.current = null }
  }

  if (context.status !== 'authenticated') return null
  if (!validIds) return <UnavailableState title="Custody unavailable">Use complete case and evidence UUIDs. No custody request was sent.</UnavailableState>
  const receipt = currentCommand?.receipt
  const deadline = pending && receipt && receipt.id.toLowerCase() === pending.transfer_id?.toLowerCase() && receipt.state === 'PENDING' ? receipt.expires_at : null
  return <>
    <nav className="page-links" aria-label="Custody navigation"><Link className="button" to={`/cases/${caseId}/evidence/${evidenceId}`}>Return to evidence details</Link></nav>
    <p className="notice">Custody records accountable vault responsibility, not physical possession, exclusive copies or legal admissibility. The backend checks case access and every command. Custody does not grant evidence-byte access.</p>
    <button className="button" type="button" disabled={currentView?.loading || currentCommand?.pending} onClick={() => { void refresh() }}>Refresh custody</button>
    {(!currentView || currentView.loading) && <LoadingState title="Loading custody">Waiting for a current, authorized observation. No automatic polling is performed.</LoadingState>}
    {currentView?.error && <ErrorState title="Custody unavailable">{currentView.error}</ErrorState>}
    <section className="info-card" aria-label="Custody command status">
      <h2>Command confirmation</h2>
      <p role="status" aria-atomic="true">{currentCommand?.pending ? 'Waiting for backend confirmation. Do not submit another command.' : currentCommand?.notice}</p>
      {currentCommand?.error && <p role="alert">{currentCommand.error}</p>}
      {currentCommand?.uncertain && currentCommand.attempt && <>
        <p>Other commands remain disabled while this outcome is uncertain. The exact command is retained only in this screen’s memory; leaving or refreshing the browser loses it.</p>
        <button className="button" type="button" disabled={currentView?.loading || currentCommand.pending} onClick={() => { if (currentCommand.attempt) void send(currentCommand.attempt) }}>Retry exact attempt</button>
      </>}
      <p className="muted">Cancellation cannot undo a dispatched command. No automatic retries or browser-timed expiration occur.</p>
    </section>
    {observation && <>
      <section className="info-card case-details" aria-label="Current custody">
        <h2>Observed responsibility</h2><dl>
          <dt>Current custodian UUID</dt><dd data-testid="custodian" className="case-description">{observation.current.custodianId}</dd>
          <dt>Observed custody version</dt><dd data-testid="custody-version">{observation.current.version}</dd>
        </dl>
        {!observation.consistent && <p role="alert">Custody changed during reads or the latest observation is incomplete. Mutations are disabled. Refresh custody.</p>}
        {observation.consistent && (pending ? <>
          <h3>Pending transfer</h3><p className="case-description">Request UUID: {pending.transfer_id}</p>
          <p className="case-description">Requester UUID: {pending.actor_id}</p><p className="case-description">Recipient UUID: {pending.proposed_custodian}</p>
          <p className="case-description">Request reason: {pending.reason}</p>
          {deadline ? <p>Backend receipt deadline: <time dateTime={deadline}>{deadline}</time></p> : <p>Exact deadline unavailable from history. Requests have a 24-hour server deadline; expiration requires an explicit command.</p>}
          <p>Passing a deadline does not transfer responsibility or automatically resolve this request. The server checks expiration timing.</p>
        </> : <p>No pending transfer in the latest validated observation.</p>)}
      </section>
      <section className="info-card case-form" aria-labelledby="custody-actions-heading">
        <h2 id="custody-actions-heading">Custody actions</h2>
        <p id="custody-help">Controls reflect the observed UUIDs and your global role, not an authorization grant. Use a known recipient UUID; no participant directory is available. Backend custody decisions require an audit record; earlier authentication or validation rejections may occur before that decision.</p>
        {operations.length > 0 ? <form noValidate autoComplete="off" aria-busy={Boolean(currentCommand?.pending)} onSubmit={event => {
          event.preventDefault()
          if (blocked || !observation || reader.current || writer.current || !caseId || !evidenceId) return
          const badRecipient = operation === 'request' && (!isCaseId(fields.recipient) || fields.recipient.toLowerCase() === context.identity?.id.toLowerCase())
          if (badRecipient || !validReason(fields.reason)) {
            setForm({ ...fields, error: badRecipient ? 'Enter a different participant’s complete UUID.' : 'Enter a nonblank reason of at most 1,000 UTF-16 characters without control characters.' })
            if (badRecipient) recipientInput.current?.focus(); else reasonInput.current?.focus()
            return
          }
          try { void send(prepareAttempt(caseId, evidenceId, observation, operation, fields.reason, fields.recipient)) }
          catch (error) { setForm({ ...fields, error: custodyFailure(error) }) }
        }}>
          <fieldset disabled={Boolean(blocked)}>
            <legend>Submit one explicit custody command</legend>
            <label htmlFor="custody-operation">Action</label><select id="custody-operation" value={operation} onChange={event => setForm({ ...fields, operation: event.target.value as Operation, error: '' })}>
              {operations.map(value => <option key={value} value={value}>{labels[value]}</option>)}
            </select>
            {operation === 'request' && <><label htmlFor="custody-recipient">Recipient UUID (required)</label><input id="custody-recipient" ref={recipientInput} value={fields.recipient} spellCheck={false} aria-describedby="custody-help custody-form-error" onChange={event => setForm({ ...fields, recipient: event.target.value, error: '' })} /></>}
            <label htmlFor="custody-reason">Reason (required)</label><textarea id="custody-reason" ref={reasonInput} value={fields.reason} aria-describedby="custody-help custody-form-error" onChange={event => setForm({ ...fields, reason: event.target.value, error: '' })} />
            <p>{operation === 'accept' ? 'Acceptance changes accountable responsibility only after the backend commits it.' : operation === 'request' ? 'A request leaves current responsibility unchanged until the recipient accepts.' : 'This action preserves the current custodian. Expiration can be rejected if it is not due.'}</p>
            <button className="button button-primary" type="submit">{currentCommand?.pending ? 'Waiting for confirmation…' : labels[operation]}</button>
          </fieldset>
          {fields.error && <p id="custody-form-error" role="alert">{fields.error}</p>}
          {!fields.error && <span id="custody-form-error" />}
        </form> : <p>No mutation controls are available for this observation and identity. AUDITOR has history access only; ADMIN has no custody bypass.</p>}
      </section>
      <section aria-label="Custody history"><h2>Custody history</h2>
        <p>Ascending immutable sequences, up to 100 events per backend page. Pages are separate observations; recorded timestamps are not collection times.</p>
        <ol className="case-list" aria-label="Custody events">{currentView?.events.map(event => <li className="info-card case-details" key={event.id}>
          <h3>Sequence {event.sequence}: {event.action}</h3><dl>
            <dt>Actor UUID</dt><dd className="case-description">{event.actor_id}</dd><dt>Previous custodian UUID</dt><dd className="case-description">{event.previous_custodian ?? 'None'}</dd>
            <dt>Proposed custodian UUID</dt><dd className="case-description">{event.proposed_custodian ?? 'None'}</dd><dt>Resulting custodian UUID</dt><dd className="case-description">{event.custodian_id}</dd>
            <dt>Transfer UUID</dt><dd className="case-description">{event.transfer_id ?? 'None'}</dd><dt>Reason</dt><dd className="case-description">{event.reason}</dd>
            <dt>Recorded timestamp</dt><dd><time dateTime={event.recorded_at}>{event.recorded_at}</time></dd>
          </dl>
        </li>)}</ol>
        <button className="button" type="button" disabled={currentView?.loading || currentCommand?.pending || (currentView?.events.at(-1)?.sequence ?? -1) >= observation.current.version} onClick={() => { void loadMore() }}>Load more custody events</button>
      </section>
    </>}
  </>
}
