import React, { useEffect, useState } from 'react'
import { api, fmtBytes, sha256Hex, shortHash } from '../api.js'
import { Alert, Button, Modal, Mono } from './ui.jsx'

// Content is fetched through the authenticated API (no public URL exists). The browser
// independently re-computes SHA-256 of the bytes it received and compares it with the
// hash sealed inside the encrypted metadata (end-to-end integrity check).
export default function ViewerModal({ doc, onClose }) {
  const [state, setState] = useState({ loading: true })

  useEffect(() => {
    let url
    ;(async () => {
      try {
        const res = await api(`/documents/${doc.id}/download`, { raw: true })
        const buf = await res.arrayBuffer()
        const expected = res.headers.get('X-Document-SHA256')
        const actual = await sha256Hex(buf)
        const type = res.headers.get('X-Document-Content-Type') || 'application/octet-stream'
        const blob = new Blob([buf], { type: type.startsWith('image/') ? type : 'application/octet-stream' })
        url = URL.createObjectURL(blob)
        const isText = type.startsWith('text/') || /\.(txt|md|csv|json|log)$/i.test(doc.filename || '')
        setState({ loading: false, url, type, size: buf.byteLength, expected, actual, ok: expected === actual,
          text: isText ? new TextDecoder().decode(buf).slice(0, 100000) : null })
      } catch (e) { setState({ loading: false, error: e.message, integrity: e.data?.integrity }) }
    })()
    return () => { if (url) URL.revokeObjectURL(url) } // drop the in-memory copy when closed
  }, [doc.id, doc.filename])

  const save = () => { const a = document.createElement('a'); a.href = state.url; a.download = doc.filename || 'document'; a.click() }

  return (
    <Modal title={doc.filename || 'Document'} onClose={onClose} wide>
      {state.loading && <p className="text-sm text-slate-500">Decrypting…</p>}
      {state.error && <Alert tone="error"><b>{state.error}</b>{state.integrity && <pre className="mt-2 text-xs">{JSON.stringify(state.integrity, null, 2)}</pre>}</Alert>}
      {!state.loading && !state.error && (
        <div className="space-y-4">
          <Alert tone={state.ok ? 'ok' : 'error'}>
            {state.ok ? '✓ Browser-side SHA-256 matches the hash sealed at upload.' : '✗ SHA-256 mismatch — do not trust this content.'}
            <div className="mt-1"><Mono>{shortHash(state.actual)}</Mono> · {fmtBytes(state.size)}</div>
          </Alert>
          {state.text != null && <pre className="max-h-96 overflow-auto rounded-lg bg-slate-900 p-4 font-mono text-xs text-slate-100 whitespace-pre-wrap">{state.text}</pre>}
          {state.type?.startsWith('image/') && <img src={state.url} alt="preview" className="max-h-96 rounded border" />}
          {state.text == null && !state.type?.startsWith('image/') && <p className="text-sm text-slate-500">No inline preview for this file type.</p>}
          <div className="flex items-center justify-between gap-4">
            <p className="text-xs text-slate-500">Once saved to your device, this copy is outside SDMS control: revocation cannot recall it.</p>
            <Button onClick={save}>Download</Button>
          </div>
        </div>
      )}
    </Modal>
  )
}
