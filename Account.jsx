import React, { useState } from 'react'
import { api } from '../api.js'
import { Alert, Button, Card, Field, inputCls } from './ui.jsx'

export default function Account({ user, onLoggedOut }) {
  const [pw, setPw] = useState({ old_password: '', new_password: '' })
  const [rotPw, setRotPw] = useState('')
  const [msg, setMsg] = useState(null)

  const change = async (e) => {
    e.preventDefault(); setMsg(null)
    try {
      await api('/auth/change-password', { method: 'POST', json: pw })
      setPw({ old_password: '', new_password: '' })
      setMsg({ tone: 'ok', text: 'Password changed. Your private key was re-sealed and all other sessions were signed out.' })
    } catch (err) { setMsg({ tone: 'error', text: err.message }) }
  }
  const rotate = async (e) => {
    e.preventDefault(); setMsg(null)
    if (!window.confirm('Generate a new key pair and re-wrap all your document keys? You will be signed out.')) return
    try {
      const d = await api('/auth/rotate-keys', { method: 'POST', json: { password: rotPw } })
      window.alert(`Key pair rotated; ${d.rewrapped_documents} document key(s) re-wrapped. Please sign in again.`)
      onLoggedOut()
    } catch (err) { setMsg({ tone: 'error', text: err.message }) }
  }

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      {msg && <div className="lg:col-span-2"><Alert tone={msg.tone}>{msg.text}</Alert></div>}
      <Card title="Change password">
        <form onSubmit={change} className="space-y-3">
          <Field label="Current password"><input type="password" className={inputCls} value={pw.old_password} onChange={(e) => setPw({ ...pw, old_password: e.target.value })} autoComplete="current-password" required /></Field>
          <Field label="New password (min 12)"><input type="password" className={inputCls} minLength={12} value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} autoComplete="new-password" required /></Field>
          <Button type="submit">Change password</Button>
        </form>
      </Card>
      <Card title="Suspected key compromise">
        <p className="mb-3 text-sm text-slate-600">Generates a fresh RSA-3072 key pair (key version {user.key_version} → {user.key_version + 1}), re-wraps every document key you hold and signs out all sessions.</p>
        <form onSubmit={rotate} className="space-y-3">
          <Field label="Confirm password"><input type="password" className={inputCls} value={rotPw} onChange={(e) => setRotPw(e.target.value)} autoComplete="current-password" required /></Field>
          <Button type="submit" variant="danger">Rotate my key pair</Button>
        </form>
      </Card>
    </div>
  )
}
