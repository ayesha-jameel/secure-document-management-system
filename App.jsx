import React, { useEffect, useState } from 'react'
import { api, setUnauthorizedHandler } from './api.js'
import Login from './components/Login.jsx'
import Dashboard from './components/Dashboard.jsx'
import AdminPanel from './components/AdminPanel.jsx'
import Account from './components/Account.jsx'
import { Badge } from './components/ui.jsx'

export default function App() {
  const [user, setUser] = useState(undefined) // undefined = loading, null = logged out
  const [view, setView] = useState('docs')

  useEffect(() => {
    setUnauthorizedHandler(() => setUser(null))
    api('/auth/me').then((d) => setUser(d.user)).catch(() => setUser(null))
  }, [])

  const logout = async () => {
    try { await api('/auth/logout', { method: 'POST' }) } catch { /* session already gone */ }
    setUser(null); setView('docs')
  }

  if (user === undefined) return <div className="p-10 text-slate-500">Loading…</div>
  if (!user) return <Login onLogin={(u) => { setUser(u); setView(u.role === 'admin' ? 'admin' : 'docs') }} />

  // NOTE: hiding the Admin tab is cosmetic only - every admin endpoint is enforced server-side.
  const tabs = [['docs', 'My documents'], ...(user.role === 'admin' ? [['admin', 'Admin & audit']] : []), ['account', 'Account & keys']]
  return (
    <div className="min-h-screen bg-slate-50">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600 text-sm font-bold text-white">S</div>
            <div>
              <div className="text-sm font-semibold text-slate-900">Secure Document Management System</div>
              <div className="text-xs text-slate-500">AES-256-GCM envelope encryption · per-user RSA-OAEP key wrapping</div>
            </div>
          </div>
          <nav className="flex items-center gap-1">
            {tabs.map(([k, label]) => (
              <button key={k} onClick={() => setView(k)}
                className={`rounded-md px-3 py-1.5 text-sm font-medium ${view === k ? 'bg-indigo-50 text-indigo-700' : 'text-slate-600 hover:bg-slate-100'}`}>{label}</button>
            ))}
            <span className="ml-4 flex items-center gap-2 text-sm text-slate-700">{user.username}<Badge tone={user.role}>{user.role}</Badge></span>
            <button onClick={logout} className="ml-2 rounded-md px-3 py-1.5 text-sm text-slate-600 hover:bg-slate-100">Log out</button>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-6">
        {view === 'docs' && <Dashboard user={user} />}
        {view === 'admin' && user.role === 'admin' && <AdminPanel />}
        {view === 'account' && <Account user={user} onLoggedOut={() => setUser(null)} />}
      </main>
    </div>
  )
}
