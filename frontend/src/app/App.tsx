import { useEffect, useRef } from 'react'
import { Link, NavLink, Route, Routes, useLocation } from 'react-router'
import { pages } from './routes'
import { Page } from '../features/Page'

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
  const dialog = useRef<HTMLDialogElement>(null)
  const menuButton = useRef<HTMLButtonElement>(null)
  const restoreMenuFocus = useRef(true)
  const desktopNavigation = useRef<HTMLElement>(null)
  const breakpointClosure = useRef(false)
  const location = useLocation()
  const closeMenu = () => dialog.current?.close()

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
      <div className="sidebar-note"><span className="small-label">FRONTEND FOUNDATION</span><p>Interface preview</p><span>Backend integration is not connected.</span></div>
    </aside>
    <div className="workspace">
      <header className="topbar">
        <div className="header-context"><button className="button menu-button" type="button" ref={menuButton} aria-haspopup="dialog" onClick={() => { restoreMenuFocus.current = true; dialog.current?.showModal() }}>Menu</button>
          <span className="header-title">Secure Digital Evidence Vault</span></div>
        <span className="connection-badge"><span aria-hidden="true" />Not connected</span>
      </header>
      <main id="main-content" tabIndex={-1} key={location.pathname}>
        <Routes>{pages.map(page => <Route key={page.path} path={page.path} element={<Page page={page} />} />)}</Routes>
      </main>
      <footer className="footer"><span>Evidence integrity · Explicit access · Accountable custody</span><span>Foundation / 01</span></footer>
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
      <p className="muted">Frontend foundation. Backend not connected.</p>
    </dialog>
  </>
}
