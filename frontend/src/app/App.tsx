import { useEffect, useRef, useSyncExternalStore } from 'react'
import { Link, Navigate, NavLink, Route, Routes, useLocation } from 'react-router'
import { pages } from './routes'
import { Page } from '../features/Page'
import { authentication } from '../auth/client'
import { Login } from '../auth/Login'

function Navigation({ onNavigate }: { onNavigate?: () => void }) {
  return <nav aria-label="Primary navigation">
    <span className="nav-label">Workspace</span>
    <NavLink to="/" end onClick={onNavigate}><span aria-hidden="true">▦</span>Dashboard</NavLink>
    <NavLink to="/cases" onClick={onNavigate}><span aria-hidden="true">▤</span>Investigation cases</NavLink>
    <NavLink to="/security" onClick={onNavigate}><span aria-hidden="true">◇</span>Security information</NavLink>
    <span className="nav-label nav-label-access">Access</span>
    <NavLink to="/login" onClick={onNavigate}><span aria-hidden="true">↗</span>Login</NavLink>
  </nav>
}

function Brand() {
  return <Link to="/" className="brand" aria-label="Evidence Vault dashboard">
    <span className="brand-mark" aria-hidden="true">V</span><span>Evidence Vault<small>SECURE DIGITAL EVIDENCE</small></span>
  </Link>
}

export function App() {
  const { identity } = useSyncExternalStore(authentication.subscribe, authentication.getSnapshot)
  const dialog = useRef<HTMLDialogElement>(null)
  const menuButton = useRef<HTMLButtonElement>(null)
  const restoreMenuFocus = useRef(true)
  const desktopNavigation = useRef<HTMLElement>(null)
  const breakpointClosure = useRef(false)
  const location = useLocation()
  const closeMenu = () => dialog.current?.close()

  useEffect(() => {
    // Also clear memory when the document enters the back/forward cache.
    window.addEventListener('pagehide', authentication.signOut)
    return () => window.removeEventListener('pagehide', authentication.signOut)
  }, [])

  useEffect(() => {
    const desktop = window.matchMedia('(min-width: 900px)')
    const closeOnDesktop = () => {
      if (desktop.matches && dialog.current?.open) {
        breakpointClosure.current = true
        dialog.current.close()
      }
    }
    desktop.addEventListener('change', closeOnDesktop)
    return () => desktop.removeEventListener('change', closeOnDesktop)
  }, [])

  return <>
    <a className="skip-link" href="#main-content">Skip to main content</a>
    <aside className="sidebar" ref={desktopNavigation}><Brand /><Navigation />
      <div className="sidebar-note"><span className="small-label">AUTHENTICATION</span><p>Private browser context</p><span>Case creation and discovery connected.</span></div>
    </aside>
    <div className="workspace">
      <header className="topbar">
        <div className="header-context"><button className="button menu-button" type="button" ref={menuButton} aria-haspopup="dialog" onClick={() => { restoreMenuFocus.current = true; dialog.current?.showModal() }}>Menu</button>
          <span className="header-title">Secure Digital Evidence Vault</span></div>
        <div className="identity-controls">
          <span className="connection-badge"><span aria-hidden="true" />{identity ? 'Authenticated' : 'Signed out'}</span>
          {identity && <><span className="identity-summary">{identity.username} · {identity.roles.join(', ')}</span>
            <button className="button" type="button" onClick={authentication.signOut}>Local sign-out</button></>}
        </div>
      </header>
      <main id="main-content" tabIndex={-1} key={location.pathname}>
        <Routes>
          <Route path="/login" element={<Login />} />
          {pages.filter(page => page.path !== '/login').map(page => <Route key={page.path} path={page.path}
            element={identity ? <Page page={page} /> : <Navigate to="/login" replace />} />)}
        </Routes>
      </main>
      <footer className="footer"><span>Evidence integrity · Explicit access · Accountable custody</span><span>Case creation / 03B-1</span></footer>
    </div>
    <dialog ref={dialog} className="mobile-menu" aria-labelledby="menu-title"
      onKeyDown={event => {
        if (event.key !== 'Tab') return
        const controls = event.currentTarget.querySelectorAll<HTMLElement>('button, a[href]')
        const first = controls[0]
        const last = controls[controls.length - 1]
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus() }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus() }
      }}
      onClose={() => {
        if (breakpointClosure.current) {
          breakpointClosure.current = false
          desktopNavigation.current?.querySelector<HTMLElement>('nav a[aria-current="page"], nav a')?.focus()
        } else if (restoreMenuFocus.current) menuButton.current?.focus()
      }}>
      <div className="mobile-menu-heading"><h2 id="menu-title">Navigation</h2><button className="button" type="button" onClick={closeMenu} autoFocus>Close menu</button></div>
      <Navigation onNavigate={() => { restoreMenuFocus.current = false; closeMenu() }} />
      <p className="muted">Cases, evidence metadata and upload connected. Download and explicit integrity observations connected. Custody remains unavailable here.</p>
    </dialog>
  </>
}
