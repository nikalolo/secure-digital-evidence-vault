import { useEffect, useState, useSyncExternalStore } from 'react'
import { Link, useLocation } from 'react-router'
import { authentication, AuthenticationError } from '../auth/client'
import { EmptyState, ErrorState, LoadingState } from '../components/States'
import { CASE_LIMIT, getCase, listCases, type InvestigationCase } from './api'
import { GrantMembership } from './GrantMembership'

type Context = ReturnType<typeof authentication.getSnapshot>
type Result = { context: Context; caseId: string | undefined } & (
  { status: 'ready'; cases: readonly InvestigationCase[] } | { status: 'error'; message: string }
)

export function Cases({ caseId }: { caseId?: string }) {
  const location = useLocation()
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const [result, setResult] = useState<Result | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let active = true
    if (context.status !== 'authenticated') return
    const load = async () => {
      try {
        const cases = caseId === undefined ? await listCases() : [await getCase(caseId)]
        if (active && authentication.getSnapshot() === context) setResult({ context, caseId, status: 'ready', cases })
      } catch (error) {
        if (active && authentication.getSnapshot() === context) setResult({ context, caseId, status: 'error',
          message: error instanceof AuthenticationError ? error.code === 'notFound'
            ? 'This case is unavailable or you do not have access.' : error.message : 'Unable to load cases. Try again later.' })
      }
    }
    void load()
    return () => { active = false }
  }, [context, caseId, attempt])

  // Snapshot identity (not user ID) also distinguishes a fresh login to the same
  // account. Never render old state while effects catch up to a context/route change.
  if (context.status !== 'authenticated') return null
  const current = result?.context === context && result.caseId === caseId ? result : null
  return <>
    {caseId === undefined && context.identity?.roles.includes('INVESTIGATOR') && <Link className="button button-primary" to="/cases/new">Create case</Link>}
    {caseId !== undefined && location.state?.createdCaseId === caseId && <p role="status">Case created successfully.</p>}
    {caseId !== undefined && <Link className="button" to="/cases">Return to cases</Link>}
    {current === null ? <LoadingState title={caseId === undefined ? 'Loading cases' : 'Loading case'}>Checking current case access.</LoadingState>
      : current.status === 'error' ? <>
        <ErrorState title="Unable to load case data">{current.message}</ErrorState>
        <button className="button" type="button" onClick={() => { setResult(null); setAttempt(value => value + 1) }}>Try again</button>
      </> : caseId !== undefined ? <><CaseDetails item={current.cases[0]} /><GrantMembership key={`${caseId}`} caseId={caseId} /></> : <>
        <p className="muted">Only cases available to your current account are shown. Ordered by creation time, then case ID.</p>
        <p className="muted">The server returns at most {CASE_LIMIT} cases. Pagination and a total count are not available.</p>
        {current.cases.length === CASE_LIMIT && <p role="status" className="notice">The 100-case limit has been reached. Additional authorized cases may exist; you can open a known case address directly.</p>}
        {current.cases.length === 0 ? <EmptyState title="No accessible cases">No cases are currently available to your account. An authorized case manager can check your membership.</EmptyState>
          : <ul className="case-list" aria-label="Accessible cases">{current.cases.map(item => <li className="info-card" key={item.id}>
            <h2><Link to={`/cases/${item.id}`}>{item.title}</Link></h2>
            <p className="case-id">Case ID: {item.id}</p>
            <p>Created <CreatedAt value={item.createdAt} /></p>
          </li>)}</ul>}
      </>}
  </>
}

function CreatedAt({ value }: { value: string }) {
  return <time dateTime={value}>{new Date(value).toISOString().replace('T', ' ').replace('Z', ' UTC')}</time>
}

function CaseDetails({ item }: { item: InvestigationCase }) {
  return <section className="info-card case-details" aria-labelledby="case-title">
    <h2 id="case-title">{item.title}</h2>
    <Link className="button" to={`/cases/${item.id}/evidence`}>Browse evidence metadata</Link>
    <Link className="button" to={`/cases/${item.id}/evidence/upload`}>Upload evidence</Link>
    <dl>
      <dt>Case ID</dt><dd>{item.id}</dd>
      <dt>Description</dt><dd className="case-description">{item.description || 'No description provided.'}</dd>
      <dt>Responsible investigator ID</dt><dd>{item.responsibleInvestigator}</dd>
      <dt>Created by ID</dt><dd>{item.createdBy}</dd>
      <dt>Created at</dt><dd><CreatedAt value={item.createdAt} /></dd>
    </dl>
  </section>
}
