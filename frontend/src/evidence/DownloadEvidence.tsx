import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { authentication } from '../auth/client'
import { downloadEvidence, downloadFailure } from './download'
import type { EvidenceMetadata } from './api'

export function DownloadEvidence({ caseId, item }: { caseId: string; item: EvidenceMetadata }) {
  const context = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const active = useRef<AbortController | null>(null)
  const release = useRef<(() => void) | null>(null)
  const [state, setState] = useState({ context, status: 'idle', error: '' })
  useEffect(() => {
    const clear = () => { active.current?.abort(); active.current = null; release.current?.(); release.current = null }
    const unsubscribe = authentication.subscribe(clear)
    return () => { unsubscribe(); clear() }
  }, [context, caseId, item.id])
  const current = state.context === context ? state : { context, status: 'idle', error: '' }
  if (!context.identity?.roles.some(role => role === 'INVESTIGATOR' || role === 'ANALYST')) return <p>Download requires authorized INVESTIGATOR or ANALYST case membership. ADMIN and AUDITOR have no byte access.</p>
  return <section aria-label="Evidence download">
    <p id="download-help">Download original bytes (up to 16 MiB). The backend checks access and integrity before release. Treat evidence as untrusted; this interface never previews or opens it. Saving creates a copy outside vault access controls.</p>
    <button className="button button-primary" type="button" aria-describedby="download-help" disabled={current.status === 'pending'} onClick={() => {
      if (active.current || authentication.getSnapshot() !== context) return
      release.current?.(); release.current = null
      const pathname = window.location.pathname
      const isCurrent = () => window.location.pathname === pathname && active.current === controller
      const controller = new AbortController(); active.current = controller
      setState({ context, status: 'pending', error: '' })
      void downloadEvidence(caseId, item.id, item.byteCount, item.originalFilename, controller.signal, authentication, isCurrent).then(({ blob, filename }) => {
        if (!isCurrent() || active.current !== controller || controller.signal.aborted || authentication.getSnapshot() !== context) return
        const link = document.createElement('a')
        const url = URL.createObjectURL(blob)
        let timer: ReturnType<typeof setTimeout> | undefined
        const cleanup = () => { clearTimeout(timer); URL.revokeObjectURL(url); link.remove() }
        release.current = cleanup
        try {
          link.href = url; link.download = filename
          document.body.append(link); link.click(); link.remove()
          // Give the browser a task to consume the URL. Also revoke immediately on scope disposal.
          timer = setTimeout(() => { cleanup(); if (release.current === cleanup) release.current = null }, 1000)
          setState({ context, status: 'handed', error: '' })
        } catch { cleanup(); release.current = null; setState({ context, status: 'failed', error: downloadFailure(null) }) }
      }).catch(error => {
        if (active.current === controller && !controller.signal.aborted && authentication.getSnapshot() === context) setState({ context, status: 'failed', error: downloadFailure(error) })
      }).finally(() => { if (active.current === controller) active.current = null })
    }}>{current.status === 'pending' ? 'Preparing download…' : 'Download evidence'}</button>
    <p role="status">{current.status === 'pending' ? 'Waiting for the complete response. No percentage progress is available.' : current.status === 'handed' ? 'Download handed to browser. Check your browser downloads; saving is not confirmed. This is not a separate client integrity verification.' : ''}</p>
    {current.error && <p role="alert">{current.error}</p>}
  </section>
}
