import React from 'react'

const variants = {
  primary: 'bg-indigo-600 text-white hover:bg-indigo-700 disabled:bg-indigo-300',
  secondary: 'bg-white text-slate-700 border border-slate-300 hover:bg-slate-50 disabled:text-slate-400',
  danger: 'bg-rose-600 text-white hover:bg-rose-700 disabled:bg-rose-300',
  ghost: 'text-slate-600 hover:bg-slate-100',
}

export function Button({ variant = 'primary', size = 'md', className = '', ...props }) {
  const sz = size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-4 py-2 text-sm'
  return <button className={`inline-flex items-center gap-1.5 rounded-md font-medium transition-colors disabled:cursor-not-allowed ${sz} ${variants[variant]} ${className}`} {...props} />
}

const badgeTones = {
  owner: 'bg-indigo-100 text-indigo-800', editor: 'bg-amber-100 text-amber-800',
  viewer: 'bg-sky-100 text-sky-800', admin: 'bg-fuchsia-100 text-fuchsia-800', user: 'bg-slate-100 text-slate-700',
  success: 'bg-emerald-100 text-emerald-800', failure: 'bg-rose-100 text-rose-800', denied: 'bg-orange-100 text-orange-800',
  neutral: 'bg-slate-100 text-slate-700',
}
export const Badge = ({ tone = 'neutral', children }) => (
  <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${badgeTones[tone] || badgeTones.neutral}`}>{children}</span>
)

export function Modal({ title, onClose, children, wide = false }) {
  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-slate-900/50 p-4" onMouseDown={onClose}>
      <div className={`max-h-[90vh] w-full overflow-auto rounded-xl bg-white shadow-xl ${wide ? 'max-w-3xl' : 'max-w-lg'}`} onMouseDown={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3">
          <h2 className="text-base font-semibold text-slate-900">{title}</h2>
          <button onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-100" aria-label="Close">✕</button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  )
}

export function Alert({ tone = 'info', children }) {
  const t = { info: 'border-sky-200 bg-sky-50 text-sky-900', ok: 'border-emerald-200 bg-emerald-50 text-emerald-900',
    error: 'border-rose-200 bg-rose-50 text-rose-900', warn: 'border-amber-200 bg-amber-50 text-amber-900' }[tone]
  return <div className={`rounded-md border px-3 py-2 text-sm ${t}`}>{children}</div>
}

export const Card = ({ title, actions, children, className = '' }) => (
  <section className={`rounded-xl border border-slate-200 bg-white shadow-sm ${className}`}>
    {(title || actions) && (
      <div className="flex items-center justify-between border-b border-slate-100 px-5 py-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-600">{title}</h2>
        <div className="flex gap-2">{actions}</div>
      </div>
    )}
    <div className="p-5">{children}</div>
  </section>
)

export const Field = ({ label, children }) => (
  <label className="block text-sm"><span className="mb-1 block font-medium text-slate-700">{label}</span>{children}</label>
)
export const inputCls = 'w-full rounded-md border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-200'
export const Mono = ({ children, title }) => <code title={title} className="font-mono text-xs text-slate-600">{children}</code>
