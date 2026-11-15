import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Link } from 'react-router'
import { authentication } from '../auth/client'
import { isCaseId } from '../cases/api'
import { UnavailableState } from '../components/States'
import { prepareUpload, uploadEvidence, uploadFailure, uploadFileError, type UploadAttempt, type UploadReceipt } from './upload'

export function UploadEvidence({ caseId }: { caseId?: string }) {
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const mounted = useRef(false)
  const submitting = useRef<typeof context | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const [state, setState] = useState({ context, file: null as File | null, attempt: null as UploadAttempt | null,
    pending: false, error: '', receipt: null as UploadReceipt | null })
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  if (context.status !== 'authenticated') return null
  if (!caseId || !isCaseId(caseId)) return <UnavailableState title="Upload unavailable">Use a complete case UUID. No upload was sent.</UnavailableState>
  const current = state.context === context ? state : { context, file: null, attempt: null, pending: false, error: '', receipt: null }
  return <>
    <nav className="page-links" aria-label="Upload navigation"><Link className="button" to={`/cases/${caseId}`}>Return to case</Link><Link className="button" to={`/cases/${caseId}/evidence`}>Browse evidence metadata</Link></nav>
    <p className="notice">Upload acknowledgement confirms ingestion only, not independent integrity verification. Files are never previewed, executed, hashed or encrypted by this interface.</p>
    {!context.identity?.roles.includes('INVESTIGATOR') ? <p>Upload requires an active INVESTIGATOR with MANAGER or INVESTIGATOR membership in this case. ADMIN has no bypass. The backend checks all permissions.</p> :
      <section className="case-form info-card" aria-labelledby="upload-heading"><h2 id="upload-heading">Upload evidence file</h2>
        <p id="upload-help">Any file format; 1–10,485,760 bytes (10 MiB UI limit). The backend may enforce a lower limit. The original filename must fit the literal ASCII header contract described by validation.</p>
        <p id="upload-risk">An interrupted request may still ingest evidence. Explicit retry preserves this selected file and user-scoped key. Do not select a new file/key to recover an uncertain upload. Leaving, changing accounts or reloading loses retry state; local sign-out cannot undo ingestion.</p>
        <form noValidate autoComplete="off" aria-busy={current.pending} onSubmit={event => {
          event.preventDefault()
          if (submitting.current === context || current.receipt || authentication.getSnapshot() !== context) return
          const error = uploadFileError(current.file)
          if (error) { setState({ ...current, error }); input.current?.focus(); return }
          let attempt: UploadAttempt
          try { attempt = current.attempt ?? prepareUpload(caseId, current.file!) }
          catch (error) { setState({ ...current, error: uploadFailure(error) }); return }
          submitting.current = context
          setState({ ...current, attempt, pending: true, error: '' })
          void uploadEvidence(attempt).then(receipt => {
            if (mounted.current && authentication.getSnapshot() === context) {
              if (input.current) input.current.value = ''
              setState({ context, file: null, attempt: null, pending: false, error: '', receipt })
            }
          }).catch(error => {
            if (mounted.current && authentication.getSnapshot() === context) setState({ ...current, attempt, pending: false, receipt: null, error: uploadFailure(error) })
          }).finally(() => { if (submitting.current === context) submitting.current = null })
        }}>
          <label htmlFor="upload-file">Evidence file (required)</label>
          <input key={context.identity?.id} id="upload-file" ref={input} type="file" required disabled={current.pending || Boolean(current.attempt) || Boolean(current.receipt)}
            aria-invalid={Boolean(current.error && !current.attempt)} aria-describedby="upload-help upload-risk upload-error" onChange={event => {
              setState({ context, file: event.target.files?.[0] ?? null, attempt: null, pending: false, error: '', receipt: null })
            }} />
          {current.attempt && <p className="case-description">Retry key: <code>{current.attempt.key}</code>. This is not a permission token.</p>}
          {current.error && <p id="upload-error" role="alert">{current.error}</p>}
          <p role="status">{current.pending ? 'Uploading; waiting for backend confirmation. No percentage progress is available. Do not submit again.' : current.receipt ? 'Evidence ingestion acknowledged by the server.' : ''}</p>
          <button className="button button-primary" type="submit" disabled={current.pending || Boolean(current.receipt)}>{current.pending ? 'Uploading…' : current.attempt ? 'Retry same upload' : 'Upload evidence'}</button>
        </form>
        {current.receipt && <section aria-label="Upload receipt"><h3>Ingestion acknowledged</h3><p className="case-description">{current.receipt.originalFilename}</p><p>{current.receipt.byteCount} bytes received. Acquisition SHA-256: <code>{current.receipt.sha256}</code></p><p>This is the server-recorded acquisition digest, not a new integrity verification result.</p><Link to={`/cases/${caseId}/evidence/${current.receipt.id}`}>View evidence metadata</Link><p><button className="button" onClick={() => setState({ context, file: null, attempt: null, pending: false, error: '', receipt: null })}>Upload another file</button></p></section>}
      </section>}
  </>
}
