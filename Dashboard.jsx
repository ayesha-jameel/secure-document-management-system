import React, { useCallback, useEffect, useRef, useState } from 'react'
import { api, fmtBytes, fmtTime, shortHash } from '../api.js'
import { Alert, Badge, Button, Card, Mono } from './ui.jsx'
import ShareModal from './ShareModal.jsx'
import ViewerModal from './ViewerModal.jsx'

function UploadPanel({ onUploaded }) {
  const input = useRef()
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)

  const upload = async (file) => {
    if (!file) return
    setBusy(true); setError(null); setResult(null)
    const form = new FormData(); form.append('file', file)
    try {
      const d = await api('/documents', { method: 'POST', form })
      setResult(d); onUploaded()
    } catch (e) { setError(e.message) } finally { setBusy(false); input.current.value = '' }
  }

  return (
    <Card title="Upload document">
      <div onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); upload(e.dataTransfer.files[0]) }}
        className="flex flex-col items-center justify-center rounded-lg border-2 border-dashed border-slate-300 bg-slate-50 px-4 py-6 text-center">
        <p className="text-sm text-slate-600">Drag a file here or</p>
        <Button className="mt-2" onClick={() => input.current.click()} disabled={busy}>{busy ? 'Encrypting…' : 'Choose file'}</Button>
        <input id="upload-input" ref={input} type="file" className="hidden" onChange={(e) => upload(e.target.files[0])} />
        <p className="mt-2 text-xs text-slate-500">Max 20 MB · encrypted server-side before it touches disk</p>
      </div>
      {error && <div className="mt-3"><Alert tone="error">{error}</Alert></div>}
      {result && (
        <div className="mt-3 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900">
          <div className="mb-1 font-semibold">🔒 “{result.document.filename}” stored encrypted</div>
          <ul className="space-y-0.5 text-xs">
            <li>Cipher: <b>{result.encryption.cipher}</b> with a fresh {result.encryption.dek}</li>
            <li>DEK wrapped with <b>{result.encryption.key_wrap}</b> for {result.encryption.wrapped_for_users} user(s)</li>
            <li>On disk as: {result.encryption.storage_name}</li>
            <li>Ciphertext SHA-256: <Mono>{shortHash(result.encryption.ciphertext_sha256)}</Mono></li>
            <li>Plaintext SHA-256: <Mono>{shortHash(result.document.plaintext_sha256)}</Mono></li>
          </ul>
        </div>
      )}
    </Card>
  )
}

function DocRow({ doc, onChanged, onShare, onView }) {
  const [note, setNote] = useState(null)
  const replace = useRef()
  const can = (a) => ({ owner: ['update', 'share', 'delete'], editor: ['update'], viewer: [] }[doc.role] || []).includes(a)

  const run = async (fn) => { setNote(null); try { await fn() } catch (e) { setNote({ tone: 'error', text: e.message }) } }
  const verify = () => run(async () => {
    const d = await api(`/documents/${doc.id}/verify`, { method: 'POST' })
    setNote(d.intact ? { tone: 'ok', text: 'Integrity verified: ciphertext SHA-256 ✓ · AES-GCM tag ✓ · plaintext SHA-256 ✓' }
      : { tone: 'error', text: `TAMPERING DETECTED: ${JSON.stringify(d.checks)}` })
  })
  const del = () => run(async () => {
    if (!window.confirm(`Permanently delete “${doc.filename}”? All wrapped keys are destroyed (crypto-shredding).`)) return
    await api(`/documents/${doc.id}`, { method: 'DELETE' }); onChanged()
  })
  const upload = (file) => run(async () => {
    if (!file) return
    const form = new FormData(); form.append('file', file)
    const d = await api(`/documents/${doc.id}/content`, { method: 'PUT', form })
    setNote({ tone: 'ok', text: `Saved version ${d.version}; re-encrypted under a new DEK for ${d.recipients} user(s).` }); onChanged()
  })

  return (
    <>
      <tr className="border-t border-slate-100 align-top hover:bg-slate-50/60">
        <td className="px-3 py-2.5">
          <div className="font-medium text-slate-900">{doc.filename ?? <span className="text-rose-600">[key unavailable]</span>}</div>
          <div className="mt-0.5"><Mono title={doc.id}>{doc.id.slice(0, 8)}…</Mono></div>
        </td>
        <td className="px-3 py-2.5"><Badge tone={doc.role}>{doc.role}</Badge>
          {doc.owner && doc.role !== 'owner' && <div className="mt-1 text-xs text-slate-500">from {doc.owner}</div>}
          {doc.expires_at && <div className="mt-1 text-xs text-amber-700">expires {fmtTime(doc.expires_at)}</div>}
        </td>
        <td className="px-3 py-2.5 text-sm text-slate-600">{fmtBytes(doc.size)}<div className="whitespace-nowrap text-xs text-slate-400">v{doc.version} · key v{doc.dek_version}</div></td>
        <td className="px-3 py-2.5 text-xs text-slate-500">{fmtTime(doc.updated_at)}</td>
        <td className="px-3 py-2.5">
          <div className="flex flex-wrap gap-1.5">
            <Button size="sm" variant="secondary" onClick={() => onView(doc)}>Open</Button>
            <Button size="sm" variant="secondary" onClick={verify}>Verify</Button>
            {can('update') && <><Button size="sm" variant="secondary" onClick={() => replace.current.click()}>Replace</Button>
              <input ref={replace} type="file" className="hidden" onChange={(e) => upload(e.target.files[0])} /></>}
            {can('share') && <Button size="sm" variant="secondary" onClick={() => onShare(doc)}>Share</Button>}
            {can('delete') && <Button size="sm" variant="danger" onClick={del}>Delete</Button>}
          </div>
        </td>
      </tr>
      {note && <tr><td colSpan={5} className="px-3 pb-2"><Alert tone={note.tone}>{note.text}</Alert></td></tr>}
    </>
  )
}

export default function Dashboard() {
  const [data, setData] = useState({ owned: [], shared: [] })
  const [tab, setTab] = useState('owned')
  const [error, setError] = useState(null)
  const [sharing, setSharing] = useState(null)
  const [viewing, setViewing] = useState(null)

  const load = useCallback(() => api('/documents').then(setData).catch((e) => setError(e.message)), [])
  useEffect(() => { load() }, [load])
  const rows = tab === 'owned' ? data.owned : data.shared

  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
      <Card title="Documents" actions={<Button size="sm" variant="ghost" onClick={load}>↻ Refresh</Button>}>
        <div className="mb-4 flex gap-1 rounded-lg bg-slate-100 p-1 text-sm">
          {[['owned', `Owned by me (${data.owned.length})`], ['shared', `Shared with me (${data.shared.length})`]].map(([k, l]) => (
            <button key={k} onClick={() => setTab(k)} className={`flex-1 rounded-md py-1.5 font-medium ${tab === k ? 'bg-white shadow-sm' : 'text-slate-500'}`}>{l}</button>
          ))}
        </div>
        {error && <Alert tone="error">{error}</Alert>}
        {rows.length === 0 ? <p className="py-8 text-center text-sm text-slate-500">No documents here yet.</p> : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="text-xs uppercase tracking-wide text-slate-500">
                <tr><th className="px-3 py-2">Name</th><th className="px-3 py-2">Access</th><th className="px-3 py-2">Size</th><th className="px-3 py-2">Updated</th><th className="px-3 py-2">Actions</th></tr>
              </thead>
              <tbody>{rows.map((d) => <DocRow key={d.id} doc={d} onChanged={load} onShare={setSharing} onView={setViewing} />)}</tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="space-y-6">
        <UploadPanel onUploaded={() => { setTab('owned'); load() }} />
        <Card title="How your files are protected">
          <ul className="space-y-2 text-xs text-slate-600">
            <li>• Each document gets its own random 256-bit key (DEK) and is sealed with AES-256-GCM.</li>
            <li>• The DEK is wrapped with the RSA public key of every authorised user — admins included only if you share with them.</li>
            <li>• Filenames are encrypted; storage holds only random-UUID ciphertext blobs.</li>
            <li>• Revoking a share deletes the ACL entry <i>and</i> rotates the DEK.</li>
          </ul>
        </Card>
      </div>
      {sharing && <ShareModal doc={sharing} onClose={() => { setSharing(null); load() }} />}
      {viewing && <ViewerModal doc={viewing} onClose={() => setViewing(null)} />}
    </div>
  )
}
