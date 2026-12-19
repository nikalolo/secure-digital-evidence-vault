import { useEffect, useState, useSyncExternalStore } from 'react'
import { DownloadEvidence } from './DownloadEvidence'
import { VerifyEvidence } from './VerifyEvidence'
import { Link } from 'react-router'
import { authentication } from '../auth/client'
import { isCaseId } from '../cases/api'
import { EmptyState, ErrorState, LoadingState, UnavailableState } from '../components/States'
import { EVIDENCE_PAGE_SIZE, evidenceFailure, getEvidence, listEvidence, type EvidenceCursor, type EvidenceMetadata, type EvidencePage } from './api'

type Context = ReturnType<typeof authentication.getSnapshot>
type Position = { context: Context; caseId: string | undefined; cursor: EvidenceCursor | null; previous: readonly (EvidenceCursor | null)[] }
type Result = { context: Context; caseId: string; evidenceId: string | undefined; cursor: EvidenceCursor | null } & (
  { status: 'ready'; data: EvidencePage | EvidenceMetadata } | { status: 'error'; message: string }
)

export function EvidenceDiscovery({ caseId, evidenceId }: { caseId?: string; evidenceId?: string }) {
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const [position, setPosition] = useState<Position>({ context, caseId, cursor: null, previous: [] })
  const [result, setResult] = useState<Result | null>(null)
  const [attempt, setAttempt] = useState(0)
  const currentPosition: Position = position.context === context && position.caseId === caseId ? position : { context, caseId, cursor: null, previous: [] }
  const cursor = currentPosition.cursor
  useEffect(() => {
    let active = true
    if (context.status !== 'authenticated' || !caseId || !isCaseId(caseId) || evidenceId !== undefined && !isCaseId(evidenceId)) return
    const scope = { context, caseId, evidenceId, cursor }
    void (evidenceId === undefined ? listEvidence(caseId, cursor) : getEvidence(caseId, evidenceId)).then(data => {
      if (active && authentication.getSnapshot() === context) setResult({ ...scope, status: 'ready', data })
    }).catch(error => {
      if (active && authentication.getSnapshot() === context) setResult({ ...scope, status: 'error', message: evidenceFailure(error) })
    })
    return () => { active = false }
  }, [context, caseId, evidenceId, cursor, attempt])

  if (context.status !== 'authenticated') return null
  if (!caseId || !isCaseId(caseId) || evidenceId !== undefined && !isCaseId(evidenceId)) return <UnavailableState title="Evidence metadata unavailable">Use complete case and evidence UUIDs. No metadata request was sent.</UnavailableState>
  const current = result?.context === context && result.caseId === caseId && result.evidenceId === evidenceId && result.cursor === cursor ? result : null
  const page = current?.status === 'ready' && evidenceId === undefined ? current.data as EvidencePage : null
  const detail = current?.status === 'ready' && evidenceId !== undefined ? current.data as EvidenceMetadata : null
  return <>
    <nav className="page-links" aria-label="Evidence navigation">
      <Link className="button" to={`/cases/${caseId}`}>Return to case</Link>
      <Link className="button" to={`/cases/${caseId}/evidence/upload`}>Upload evidence</Link>
      {evidenceId !== undefined && <Link className="button" to={`/cases/${caseId}/evidence`}>Return to evidence list</Link>}
      {evidenceId !== undefined && <Link className="button" to={`/cases/${caseId}/evidence/${evidenceId}/custody`}>Chain of custody</Link>}
    </nav>
    <p className="notice">Acquisition metadata. READY means published, not verified integrity. The SHA-256 is the recorded acquisition digest. Authorized investigators and analysts can explicitly download from details. Previews are unavailable.</p>
    {current === null ? <LoadingState title="Loading evidence metadata">Checking current case access.</LoadingState> : current.status === 'error' ? <>
      <ErrorState title="Unable to load evidence metadata">{current.message}</ErrorState>
      <button className="button" onClick={() => { setResult(null); setAttempt(value => value + 1) }}>Try again</button>
    </> : detail ? <><MetadataDetails item={detail} /><DownloadEvidence key={`${caseId}/${detail.id}`} caseId={caseId} item={detail} /><VerifyEvidence key={`verify/${caseId}/${detail.id}`} caseId={caseId} evidenceId={detail.id} /></> : page ? <>
      <p role="status">Page {currentPosition.previous.length + 1} loaded. {page.items.length} evidence records on this page.</p>
      <p className="muted">Up to {EVIDENCE_PAGE_SIZE} records per page, ordered by acquisition time then evidence ID. Pages are live views; no total count or complete-export guarantee is available.</p>
      {page.items.length === 0 ? <EmptyState title="No published evidence">No READY evidence was returned for this case and page position.</EmptyState> :
        <ul className="case-list evidence-list" aria-label="Evidence metadata">{page.items.map(item => <li className="info-card" key={item.id}>
          <h2><Link to={`/cases/${caseId}/evidence/${item.id}`}>{item.originalFilename}</Link></h2>
          <p>Evidence ID: {item.id}</p><p>Received <time dateTime={item.receivedAt}>{item.receivedAt}</time></p>
          <p>{item.byteCount.toLocaleString('en-US')} bytes · READY (publication only)</p>
        </li>)}</ul>}
    </> : null}
    {evidenceId === undefined && <nav className="page-links" aria-label="Evidence pages">
      <button className="button" disabled={!page || currentPosition.previous.length === 0} onClick={() => setPosition({ ...currentPosition,
        cursor: currentPosition.previous[currentPosition.previous.length - 1], previous: currentPosition.previous.slice(0, -1) })}>Previous page</button>
      <button className="button" disabled={!page?.nextCursor} onClick={() => {
        if (page?.nextCursor) setPosition({ ...currentPosition, cursor: page.nextCursor, previous: [...currentPosition.previous, cursor] })
      }}>Next page</button>
      <button className="button" disabled={current === null} onClick={() => {
        setPosition({ context, caseId, cursor: null, previous: [] }); setResult(null); setAttempt(value => value + 1)
      }}>Start over</button>
    </nav>}
  </>
}

function MetadataDetails({ item }: { item: EvidenceMetadata }) {
  return <section className="info-card case-details evidence-details" aria-label="Evidence acquisition metadata">
    <h2>{item.originalFilename}</h2><dl>
      <dt>Evidence ID</dt><dd>{item.id}</dd>
      <dt>Original filename</dt><dd className="case-description">{item.originalFilename}</dd>
      <dt>Received at (UTC)</dt><dd><time dateTime={item.receivedAt}>{item.receivedAt}</time></dd>
      <dt>Submitted by ID</dt><dd>{item.submittedBy}</dd>
      <dt>Acquired size</dt><dd>{item.byteCount.toLocaleString('en-US')} bytes</dd>
      <dt>Acquisition SHA-256</dt><dd><code>{item.sha256}</code></dd>
      <dt>Publication status</dt><dd>READY (publication only). A separate integrity observation does not change acquisition metadata.</dd>
    </dl>
  </section>
}
