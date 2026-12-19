import { useEffect, useRef } from 'react'
import { Link, useParams } from 'react-router'
import type { PageDefinition } from '../app/routes'
import { UnavailableState } from '../components/States'
import { Cases } from '../cases/Cases'
import { CreateCase } from '../cases/CreateCase'
import { EvidenceDiscovery } from '../evidence/EvidenceDiscovery'
import { UploadEvidence } from '../evidence/UploadEvidence'
import { Custody } from '../evidence/CustodyWorkflow'

function Breadcrumbs({ title }: { title: string }) {
  const { caseId, evidenceId } = useParams()
  const casePath = caseId ? `/cases/${encodeURIComponent(caseId)}` : undefined
  return <nav className="breadcrumbs" aria-label="Breadcrumb"><ol>
    <li><Link to="/">Workspace</Link></li>
    {caseId && <li><Link to="/cases">Cases</Link></li>}
    {casePath && title !== 'Case details' && <li><Link to={casePath}>Case</Link></li>}
    {evidenceId && casePath && <li><Link to={`${casePath}/evidence`}>Evidence</Link></li>}
    {evidenceId && casePath && title === 'Chain of custody' && <li><Link to={`${casePath}/evidence/${encodeURIComponent(evidenceId)}`}>Evidence details</Link></li>}
    <li aria-current="page">{title}</li>
  </ol></nav>
}

export function Page({ page }: { page: PageDefinition }) {
  const heading = useRef<HTMLHeadingElement>(null)
  const { caseId, evidenceId } = useParams()
  const casePath = caseId ? `/cases/${encodeURIComponent(caseId)}` : undefined
  useEffect(() => {
    document.title = `${page.title} | Evidence Vault`
    heading.current?.focus()
  }, [page.title])

  return <>
    <Breadcrumbs title={page.title} />
    <div className="page-heading"><div><span className="eyebrow">{page.section}</span>
      <h1 ref={heading} tabIndex={-1}>{page.title}</h1><p className="lead">{page.description}</p></div>
      <span className="phase-tag">{page.kind === 'custody' ? 'Custody connected' : page.kind === 'upload' ? 'Upload connected' : ['evidenceList', 'evidence'].includes(page.kind) ? 'Metadata connected' : ['cases', 'case', 'create', 'membership'].includes(page.kind) ? 'Cases connected' : 'Foundation preview'}</span>
    </div>
    {page.kind === 'custody' ? <Custody key={`${caseId}/${evidenceId}`} caseId={caseId} evidenceId={evidenceId} /> : page.kind === 'upload' ? <UploadEvidence key={caseId} caseId={caseId} /> : page.kind === 'evidenceList' || page.kind === 'evidence' ? <EvidenceDiscovery key={`${caseId}/${evidenceId ?? ''}`} caseId={caseId} evidenceId={evidenceId} /> : page.kind === 'create' ? <CreateCase /> : page.kind === 'cases' ? <Cases /> : (page.kind === 'case' || page.kind === 'membership') ? <Cases caseId={caseId} /> : page.kind === 'dashboard' ? <Dashboard /> : page.kind === 'security' ? <Security /> : <>
      <div className="notice"><span aria-hidden="true">◇</span><p><strong>Placeholder page.</strong> Backend integration will be added in a later milestone.</p></div>
      <UnavailableState title={page.kind === 'notFound' ? 'This page is unavailable' : `${page.title} is not connected`}>{page.note}</UnavailableState>
      <nav className="page-links" aria-label="Related pages">
        {casePath && <><Link className="button" to={casePath}>Case overview</Link><Link className="button" to={`${casePath}/membership`}>Membership grant</Link><Link className="button" to={`${casePath}/evidence`}>Evidence list</Link><Link className="button" to={`${casePath}/evidence/upload`}>Upload evidence</Link></>}
        {casePath && evidenceId && <Link className="button" to={`${casePath}/evidence/${encodeURIComponent(evidenceId)}/custody`}>Chain of custody</Link>}
        {(page.kind === 'login' || page.kind === 'notFound') && <Link className="button" to="/">Return to dashboard</Link>}
      </nav>
    </>}
  </>
}

function Dashboard() {
  return <>
    <div className="notice"><span aria-hidden="true">◇</span><p><strong>Cases, evidence metadata and upload are connected.</strong> Open investigation cases for authorized records, membership grants, metadata and evidence ingestion. Evidence download, integrity observations, custody history and custody commands are connected.</p></div>
    <section className="overview-panel" aria-labelledby="overview-title">
      <div className="overview-copy"><span className="eyebrow">Investigation workspace</span><h2 id="overview-title">Evidence in context.<br />Responsibility made clear.</h2><p>Cases provide the context. Acquisition facts preserve the record. Custody history tracks accountable responsibility.</p><Link className="button button-primary" to="/cases">Explore cases <span aria-hidden="true">→</span></Link></div>
      <div className="workflow" aria-label="Planned evidence workflow"><span className="small-label">WORKFLOW STRUCTURE</span>
        <ol><li><span className="step-number">01</span><div><strong>Case context</strong><span>Investigation and explicit membership</span></div></li><li><span className="step-number">02</span><div><strong>Evidence acquisition</strong><span>Original bytes and acquisition facts</span></div></li><li><span className="step-number">03</span><div><strong>Accountable custody</strong><span>Attributed requests and acceptance</span></div></li></ol>
        <p>Workflow overview · Not live activity</p>
      </div>
    </section>
    <div className="section-heading"><h2>Workspace areas</h2><span>Frontend foundation</span></div>
    <div className="area-grid">
      <Link className="area-card" to="/cases"><span className="card-icon" aria-hidden="true">▤</span><h3>Investigation cases <span aria-hidden="true">↗</span></h3><p>Discover accessible cases and read their details.</p><span className="card-status">Cases connected</span></Link>
      <Link className="area-card" to="/security"><span className="card-icon" aria-hidden="true">◇</span><h3>Security information <span aria-hidden="true">↗</span></h3><p>Access boundaries, integrity semantics, and supported scope.</p><span className="card-status">Read the boundaries</span></Link>
      <Link className="area-card" to="/login"><span className="card-icon" aria-hidden="true">↗</span><h3>Identity and access <span aria-hidden="true">↗</span></h3><p>Your authenticated identity and roles appear in the header. Local sign-out clears this application’s memory.</p><span className="card-status">Authentication connected</span></Link>
    </div>
  </>
}

function Security() {
  return <>
    <div className="notice"><span aria-hidden="true">◇</span><p><strong>Information, not a security assessment.</strong> This page does not query system health or audit records.</p></div>
    <div className="security-grid">
      <section className="info-card"><span className="eyebrow">Access boundaries</span><h2>Permission belongs to the server</h2><p>Case membership and role compatibility govern backend access. ADMIN does not bypass case authorization. Navigation in this preview grants no access.</p></section>
      <section className="info-card"><span className="eyebrow">Evidence integrity</span><h2>Publication is not verification</h2><p>READY describes published acquisition metadata. Verification is a time-specific check. Neither establishes the truth of submitted material.</p></section>
      <section className="info-card"><span className="eyebrow">Custody</span><h2>Responsibility is explicit</h2><p>A pending transfer does not change the custodian. Downloading evidence does not transfer custody or prove physical receipt.</p></section>
      <section className="info-card"><span className="eyebrow">Audit scope</span><h2>History has a defined scope</h2><p>The backend exposes custody events, not a general audit-query API. Append-only runtime controls are not independent tamper evidence against privileged operators.</p></section>
    </div>
    <UnavailableState title="Security monitoring is not connected">Identity inspection is connected. Aggregate health and a general audit browser are not connected. Local sign-out does not invalidate server credentials or clear the browser’s internal Basic authentication cache.</UnavailableState>
  </>
}
