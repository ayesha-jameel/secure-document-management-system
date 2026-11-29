import React, { useState } from 'react'
import { api } from '../api.js'
import { Alert, Button, Field, inputCls } from './ui.jsx'

export default function Login({ onLogin }) {
  const [mode, setMode] = useState('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setMsg(null)
    try {
      if (mode === 'register') {
        await api('/auth/register', { method: 'POST', json: { username, password } })
        setMsg({ tone: 'ok', text: 'Account created. Your RSA key pair was generated and sealed with your password. Please sign in.' })
        setMode('login'); setPassword('')
      } else {
        const d = await api('/auth/login', { method: 'POST', json: { username, password } })
        setPassword('')
        onLogin(d.user)
      }
    } catch (err) { setMsg({ tone: 'error', text: err.message }) } finally { setBusy(false) }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-slate-100 to-indigo-50 p-6">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 shadow-lg">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-600 font-bold text-white">S</div>
          <div>
            <h1 className="text-lg font-semibold text-slate-900">SDMS</h1>
            <p className="text-xs text-slate-500">Secure Document Management System · CS3002</p>
          </div>
        </div>
        <div className="mb-5 flex rounded-lg bg-slate-100 p-1 text-sm">
          {['login', 'register'].map((m) => (
            <button key={m} onClick={() => { setMode(m); setMsg(null) }}
              className={`flex-1 rounded-md py-1.5 font-medium ${mode === m ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500'}`}>
              {m === 'login' ? 'Sign in' : 'Create account'}
            </button>
          ))}
        </div>
        <form onSubmit={submit} className="space-y-4">
          <Field label="Username"><input className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required /></Field>
          <Field label="Password">
            <input type="password" className={inputCls} value={password} onChange={(e) => setPassword(e.target.value)}
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={mode === 'register' ? 12 : undefined} required />
          </Field>
          {mode === 'register' && <p className="text-xs text-slate-500">At least 12 characters and must not contain your username. Your password also protects your private key — if you lose it, documents shared only with you cannot be recovered.</p>}
          {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}
          <Button type="submit" disabled={busy} className="w-full justify-center">{busy ? 'Working…' : mode === 'login' ? 'Sign in' : 'Create account'}</Button>
        </form>
        <p className="mt-6 text-center text-xs text-slate-400">Sessions use HttpOnly, SameSite=Strict cookies · passwords hashed with Argon2id</p>
      </div>
    </div>
  )
}
