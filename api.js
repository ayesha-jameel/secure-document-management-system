// Thin fetch wrapper. Auth lives in HttpOnly cookies the JS cannot read (XSS cannot
// steal the session). For state-changing requests we echo the CSRF token
// (double-submit pattern): a cross-site page cannot read our cookie to forge it.
function readCookie(name) {
  const hit = document.cookie.split('; ').find((c) => c.startsWith(name + '='))
  return hit ? decodeURIComponent(hit.slice(name.length + 1)) : ''
}

export class ApiError extends Error {
  constructor(message, status, data) { super(message); this.status = status; this.data = data }
}

let onUnauthorized = () => {}
export const setUnauthorizedHandler = (fn) => { onUnauthorized = fn }

export async function api(path, { method = 'GET', json, form, raw = false } = {}) {
  const headers = {}
  if (!['GET', 'HEAD'].includes(method)) headers['X-CSRF-Token'] = readCookie('sdms_csrf')
  let body
  if (json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(json) }
  else if (form) body = form

  const res = await fetch('/api' + path, { method, headers, body, credentials: 'same-origin', cache: 'no-store' })
  if (res.status === 401 && !path.startsWith('/auth/login')) onUnauthorized()
  if (raw && res.ok) return res
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(data.error || res.statusText, res.status, data)
  return data
}

export async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest('SHA-256', buffer)
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

export const fmtBytes = (n) => (n == null ? '-' : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`)
export const fmtTime = (t) => (t ? new Date(typeof t === 'number' ? t * 1000 : t).toLocaleString() : '-')
export const shortHash = (h) => (h ? `${h.slice(0, 10)}…${h.slice(-6)}` : '-')
