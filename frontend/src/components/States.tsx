import type { ReactNode } from 'react'

type StateProps = { title: string; children: ReactNode }

export function LoadingState({ title, children }: StateProps) {
  return <section className="state" role="status" aria-live="polite" aria-busy="true">
    <span className="state-symbol" aria-hidden="true">…</span><h2>{title}</h2><p>{children}</p>
  </section>
}

export function EmptyState({ title, children }: StateProps) {
  return <section className="state"><span className="state-symbol" aria-hidden="true">—</span>
    <h2>{title}</h2><p>{children}</p></section>
}

export function ErrorState({ title, children }: StateProps) {
  return <section className="state state-error" role="alert">
    <span className="state-symbol" aria-hidden="true">!</span><h2>{title}</h2><p>{children}</p>
  </section>
}

export function UnavailableState({ title, children }: StateProps) {
  return <section className="state"><span className="state-symbol" aria-hidden="true">◇</span>
    <span className="eyebrow">Not connected</span><h2>{title}</h2><p>{children}</p></section>
}
