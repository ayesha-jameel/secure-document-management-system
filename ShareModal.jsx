import React, { useCallback, useEffect, useState } from 'react'
import { api, fmtTime } from '../api.js'
import { Alert, Badge, Button, Field, Modal, inputCls } from './ui.jsx'

export default function ShareModal({ doc, onClose }) {
  const [shares, setShares] = useState([])
  const [username, setUsername] = useState('')
  const [role, setRole] = useState('viewer')
  const [expires, setExpires] = useState('')
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => api(`/documents/${doc.id}/shares`).then((d) => setShares(d.shares))
    .catch((e) => setMsg({ tone: 'error', text: e.message })), [doc.id])
  useEffect(() => { load() }, [load])

  const grant = async (e) => {
    e.preventDefault(); setBusy(true); setMsg(null)
    try {
      const expires_at = expires ? new Date(expires).getTime() / 1000 : null
      await api(`/documents/${doc.id}/shares`, { method: 'POST', json: { username, role, expires_at } })
      setMsg({ tone: 'ok', text: `Shared with ${username} as ${role}. The document key was re-wrapped with ${username}'s public key.` })
      setUsername(''); setExpires(''); load()
    } catch (err) { setMsg({ tone: 'error', text: err.message }) } finally { setBusy(false) }
  }

  const revoke = async (s) => {
    if (!window.confirm(`Revoke ${s.username}'s access? The document will be re-encrypted under a new key.`)) return
    setBusy(true); setMsg(null)
    try {
      const d = await api(`/documents/${doc.id}/shares/${s.user_id}`, { method: 'DELETE' })
      setMsg({ tone: 'ok', text: `Access revoked for ${d.revoked}. DEK rotated to version ${d.new_dek_version}; their old key can no longer decrypt this document.` })
      load()
    } catch (err) { setMsg({ tone: 'error', text: err.message }) } finally { setBusy(false) }
  }

  return (
    <Modal title={`Share “${doc.filename}”`} onClose={onClose} wide>
      <form onSubmit={grant} className="grid gap-3 sm:grid-cols-[1fr_130px_200px_auto] sm:items-end">
        <Field label="Username"><input className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} required /></Field>
        <Field label="Role">
          <select className={inputCls} value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="viewer">Viewer</option><option value="editor">Editor</option>
          </select>
        </Field>
        <Field label="Expires (optional)"><input type="datetime-local" className={inputCls} value={expires} onChange={(e) => setExpires(e.target.value)} /></Field>
        <Button type="submit" disabled={busy}>Grant</Button>
      </form>
      <p className="mt-2 text-xs text-slate-500">Viewer: read/download/verify. Editor: + upload new versions and rename. Only the owner can share, revoke or delete.</p>
      {msg && <div className="mt-3"><Alert tone={msg.tone}>{msg.text}</Alert></div>}
      <table className="mt-4 w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-500"><tr><th className="py-2">User</th><th>Role</th><th>Granted</th><th>Expires</th><th></th></tr></thead>
        <tbody>
          {shares.map((s) => (
            <tr key={s.user_id} className="border-t border-slate-100">
              <td className="py-2 font-medium">{s.username}</td>
              <td><Badge tone={s.role}>{s.role}</Badge></td>
              <td className="text-xs text-slate-500">{fmtTime(s.granted_at)}</td>
              <td className="text-xs text-slate-500">{s.expires_at ? fmtTime(s.expires_at) : 'never'}</td>
              <td className="text-right">{s.role !== 'owner' && <Button size="sm" variant="danger" disabled={busy} onClick={() => revoke(s)}>Revoke</Button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Modal>
  )
}
