import React, { useCallback, useEffect, useState } from 'react'
import { api, fmtBytes, fmtTime, shortHash } from '../api.js'
import { Alert, Badge, Button, Card, Mono, inputCls } from './ui.jsx'

function ChainVerifier() {
  const [res, setRes] = useState(null)
  const [busy, setBusy] = useState(false)
  const run = async () => {
    setBusy(true)
    try { setRes(await api('/admin/audit/verify')) } catch (e) { setRes({ error: e.message }) } finally { setBusy(false) }
  }
  return (
    <Card title="Audit log integrity" actions={<Button size="sm" onClick={run} disabled={busy}>{busy ? 'Verifying…' : 'Verify audit log integrity'}</Button>}>
      {!res && <p className="text-sm text-slate-500">Walks every row, recomputes <Mono>SHA-256(previous_hash ‖ fields)</Mono>, checks sequence continuity and the HMAC-sealed external anchor.</p>}
      {res?.error && <Alert tone="error">{res.error}</Alert>}
      {res && !res.error && (
        <div className="space-y-2">
          <Alert tone={res.valid ? 'ok' : 'error'}>
            <b>{res.valid ? '✓ Chain intact' : `✗ TAMPERING DETECTED — ${res.issues.length} issue(s)`}</b>
            <span className="ml-2 text-xs">{res.total_entries} entries · anchor: {res.anchor} · head <Mono>{shortHash(res.head_hash)}</Mono></span>
          </Alert>
          {res.issues.map((i, n) => (
            <div key={n} className="rounded border border-rose-200 bg-white px-3 py-1.5 text-xs">
              <Badge tone="failure">{i.type}</Badge> <span className="ml-1 font-mono">seq {i.seq ?? '-'}</span> — {i.detail}
            </div>
          ))}
        </div>
      )}
    </Card>
  )
}

function AuditTable() {
  const [entries, setEntries] = useState([])
  const [filter, setFilter] = useState({ action: '', outcome: '', actor_username: '' })
  const load = useCallback(() => {
    const q = new URLSearchParams(Object.entries(filter).filter(([, v]) => v)).toString()
    api(`/admin/audit?limit=300${q ? '&' + q : ''}`).then((d) => setEntries(d.entries))
  }, [filter])
  useEffect(() => { load() }, [load])

  return (
    <Card title="Audit trail" actions={<Button size="sm" variant="ghost" onClick={load}>↻</Button>}>
      <div className="mb-3 grid gap-2 sm:grid-cols-3">
        <input className={inputCls} placeholder="actor username" value={filter.actor_username} onChange={(e) => setFilter({ ...filter, actor_username: e.target.value })} />
        <select className={inputCls} value={filter.action} onChange={(e) => setFilter({ ...filter, action: e.target.value })}>
          <option value="">all actions</option>
          {['login', 'logout', 'register', 'upload', 'download', 'metadata_read', 'content_update', 'metadata_update', 'share_grant', 'share_revoke', 'share_expired', 'delete', 'access_denied', 'integrity_violation', 'integrity_check', 'key_rotation', 'token_invalid', 'csrf_rejected', 'audit_view', 'audit_verify', 'storage_verify', 'user_disable', 'user_enable', 'password_change'].map((a) => <option key={a}>{a}</option>)}
        </select>
        <select className={inputCls} value={filter.outcome} onChange={(e) => setFilter({ ...filter, outcome: e.target.value })}>
          <option value="">all outcomes</option><option>success</option><option>failure</option><option>denied</option>
        </select>
      </div>
      <div className="max-h-[480px] overflow-auto">
        <table className="w-full text-left text-xs">
          <thead className="sticky top-0 bg-white uppercase text-slate-500">
            <tr><th className="py-2 pr-2">#</th><th className="pr-2">Time (UTC)</th><th className="pr-2">Actor</th><th className="pr-2">Action</th><th className="pr-2">Target</th><th className="pr-2">Outcome</th><th className="pr-2">Details</th><th>Hash</th></tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.seq} className={`border-t border-slate-100 ${e.outcome !== 'success' ? 'bg-orange-50/50' : ''}`}>
                <td className="py-1.5 pr-2 font-mono">{e.seq}</td>
                <td className="pr-2 whitespace-nowrap">{e.timestamp.replace('T', ' ').slice(0, 19)}</td>
                <td className="pr-2">{e.actor_username || '—'}</td>
                <td className="pr-2 font-medium">{e.action}</td>
                <td className="pr-2"><Mono title={e.target_id}>{e.target_id ? e.target_id.slice(0, 8) : '—'}</Mono></td>
                <td className="pr-2"><Badge tone={e.outcome}>{e.outcome}</Badge></td>
                <td className="max-w-[260px] truncate pr-2 font-mono text-slate-500" title={e.details}>{e.details}</td>
                <td><Mono title={e.current_hash}>{e.current_hash.slice(0, 8)}</Mono></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

function Users() {
  const [users, setUsers] = useState([])
  const [err, setErr] = useState(null)
  const load = () => api('/admin/users').then((d) => setUsers(d.users))
  useEffect(() => { load() }, [])
  const toggle = async (u) => {
    try { await api(`/admin/users/${u.id}/${u.is_active ? 'disable' : 'enable'}`, { method: 'POST' }); load() } catch (e) { setErr(e.message) }
  }
  return (
    <Card title="Users">
      {err && <Alert tone="error">{err}</Alert>}
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-500"><tr><th className="py-2">User</th><th>Role</th><th>Docs</th><th>Sessions</th><th>Failed logins</th><th>Status</th><th></th></tr></thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id} className="border-t border-slate-100">
              <td className="py-2 font-medium">{u.username}</td><td><Badge tone={u.role}>{u.role}</Badge></td>
              <td>{u.owned_docs}</td><td>{u.active_sessions}</td>
              <td>{u.failed_logins}{u.locked_until * 1000 > Date.now() && <Badge tone="denied">locked</Badge>}</td>
              <td>{u.is_active ? <Badge tone="success">active</Badge> : <Badge tone="failure">disabled</Badge>}</td>
              <td className="text-right">{u.role !== 'admin' && <Button size="sm" variant={u.is_active ? 'danger' : 'secondary'} onClick={() => toggle(u)}>{u.is_active ? 'Disable' : 'Enable'}</Button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-3 text-xs text-slate-500">Disabling a user immediately revokes all their sessions. Admins cannot read user documents: there is no admin route to content and no key that unwraps another user's DEK.</p>
    </Card>
  )
}

function Storage() {
  const [scan, setScan] = useState(null)
  const [inv, setInv] = useState([])
  const [sus, setSus] = useState(null)
  useEffect(() => { api('/admin/documents').then((d) => setInv(d.documents)); api('/admin/audit/suspicious').then(setSus) }, [])
  const run = async () => setScan(await api('/admin/storage/verify', { method: 'POST' }))
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card title="Storage integrity scan (keyless)" actions={<Button size="sm" onClick={run}>Scan blobs</Button>}>
        <p className="mb-2 text-xs text-slate-500">Compares SHA-256 of every ciphertext blob with the database — detects tampering without the ability to decrypt.</p>
        {scan && <Alert tone={scan.problems.length ? 'error' : 'ok'}>{scan.checked} blobs checked · {scan.problems.length} problem(s) · {scan.orphan_blobs} orphan(s)
          {scan.problems.map((p) => <div key={p.document_id} className="font-mono text-xs">{p.status} {p.document_id}</div>)}</Alert>}
        <h3 className="mt-4 mb-1 text-xs font-semibold uppercase text-slate-500">Inventory (metadata only — filenames are encrypted)</h3>
        <table className="w-full text-left text-xs">
          <tbody>{inv.map((d) => <tr key={d.id} className="border-t border-slate-100"><td className="py-1"><Mono>{d.id.slice(0, 8)}</Mono></td><td>{d.owner}</td><td>{fmtBytes(d.ciphertext_size)}</td><td>v{d.version}</td><td>{d.principals} principal(s)</td></tr>)}</tbody>
        </table>
      </Card>
      <Card title="Suspicious activity (last 24 h)">
        {!sus ? <p className="text-sm text-slate-500">Loading…</p> : (
          <div className="space-y-3 text-sm">
            <div><h3 className="text-xs font-semibold uppercase text-slate-500">Repeated access denials (≥3)</h3>
              {sus.repeated_access_denials.length ? sus.repeated_access_denials.map((r) => <div key={r.actor_username}><b>{r.actor_username}</b>: {r.n} denials across {r.distinct_targets} target(s)</div>) : <div className="text-slate-400">none</div>}</div>
            <div><h3 className="text-xs font-semibold uppercase text-slate-500">Repeated login failures (≥3)</h3>
              {sus.repeated_login_failures.length ? sus.repeated_login_failures.map((r) => <div key={r.username}><b>{r.username}</b>: {r.n} failures</div>) : <div className="text-slate-400">none</div>}</div>
            <div><h3 className="text-xs font-semibold uppercase text-slate-500">Integrity violations</h3>
              {sus.integrity_violations.length ? sus.integrity_violations.map((r) => <div key={r.target_id}><Mono>{r.target_id.slice(0, 8)}</Mono>: {r.n} event(s)</div>) : <div className="text-slate-400">none</div>}</div>
          </div>
        )}
      </Card>
    </div>
  )
}

export default function AdminPanel() {
  const [tab, setTab] = useState('audit')
  return (
    <div className="space-y-6">
      <div className="flex gap-1">
        {[['audit', 'Audit log'], ['users', 'Users'], ['storage', 'Storage & alerts']].map(([k, l]) => (
          <button key={k} onClick={() => setTab(k)} className={`rounded-md px-3 py-1.5 text-sm font-medium ${tab === k ? 'bg-white shadow-sm ring-1 ring-slate-200' : 'text-slate-500 hover:bg-slate-100'}`}>{l}</button>
        ))}
      </div>
      {tab === 'audit' && <><ChainVerifier /><AuditTable /></>}
      {tab === 'users' && <Users />}
      {tab === 'storage' && <Storage />}
    </div>
  )
}
