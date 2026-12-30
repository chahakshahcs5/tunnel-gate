import { useState, type FormEvent } from 'react'
import { Check, Copy, Download, X } from 'lucide-react'
import { api, sanitizeNamePreview } from '../api'
import type { TunnelApp } from '../types'

interface Props {
  defaultDomain: string
  username?: string
  isAdmin: boolean
  onClose: () => void
  onCreated: () => void
}

interface CreatedResult {
  app: TunnelApp
  secret: string
  clientConfig: Record<string, unknown>
  warnings?: string[]
}

export function CreateTunnelModal({ defaultDomain, username, isAdmin, onClose, onCreated }: Props) {
  const [name, setName] = useState('')
  const [targetPort, setTargetPort] = useState('8080')
  const [customDomains, setCustomDomains] = useState('')
  const [allocTCP, setAllocTCP] = useState(0)
  const [allocUDP, setAllocUDP] = useState(0)
  const [explicitTCP, setExplicitTCP] = useState('')
  const [explicitUDP, setExplicitUDP] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<CreatedResult | null>(null)
  const [copied, setCopied] = useState('')

  const ownerSlug = username ? sanitizeNamePreview(username).slice(0, 24).replace(/-+$/, '') : ''
  const rawSlug = sanitizeNamePreview(name)
  const svcSlug = ownerSlug && rawSlug.startsWith(`${ownerSlug}-`) ? rawSlug.slice(ownerSlug.length + 1) : rawSlug
  const fullSlug = ownerSlug && (!isAdmin || !customDomains.trim()) && svcSlug
    ? `${ownerSlug}-${svcSlug}`.slice(0, 63).replace(/-+$/, '')
    : rawSlug
  const autoHost = fullSlug && defaultDomain ? `${fullSlug}.${defaultDomain}` : ''

  function copy(label: string, text: string) {
    void navigator.clipboard.writeText(text)
    setCopied(label)
    setTimeout(() => setCopied(''), 1500)
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const extraDomains = customDomains
        .split(/[\s,]+/)
        .map(s => s.trim())
        .filter(Boolean)
      const domains = extraDomains.length > 0
        ? (autoHost ? [autoHost, ...extraDomains] : extraDomains)
        : undefined
      const payload: Record<string, unknown> = {
        name: name.trim(),
        allocateTcp: allocTCP,
        allocateUdp: allocUDP,
      }
      if (domains) payload.domains = domains
      if (isAdmin && explicitTCP.trim()) {
        payload.tcpPorts = explicitTCP.split(/[\s,]+/).filter(Boolean)
      }
      if (isAdmin && explicitUDP.trim()) {
        payload.udpPorts = explicitUDP.split(/[\s,]+/).filter(Boolean)
      }
      const res = await api<CreatedResult>('/api/apps', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      const portNum = Number(targetPort)
      if (portNum > 0 && portNum <= 65535 && Array.isArray(res.clientConfig.http)) {
        res.clientConfig.http = (res.clientConfig.http as Record<string, unknown>[]).map(h => ({
          ...h,
          target: `127.0.0.1:${portNum}`,
        }))
      }
      setResult(res)
      onCreated()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create tunnel')
    } finally {
      setBusy(false)
    }
  }

  function downloadConfig() {
    if (!result) return
    const blob = new Blob([JSON.stringify(result.clientConfig, null, 2) + '\n'], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${result.app.name}-tunnel-client.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-xs">
      <div className="w-full max-w-xl rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200">
          <h3 className="font-semibold text-slate-900">{result ? 'Tunnel created' : 'New tunnel'}</h3>
          <button type="button" onClick={onClose} className="text-slate-400 hover:text-slate-700 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        {!result ? (
          <form onSubmit={submit} className="p-5 space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Service name</label>
              <input
                required
                value={name}
                onChange={e => setName(e.target.value)}
                placeholder="my-api"
                className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600 focus:ring-2 focus:ring-emerald-600/15"
              />
              {autoHost ? (
                <div className="text-xs text-emerald-700 mt-1.5 font-mono">
                  URL: https://{autoHost}
                </div>
              ) : ownerSlug && defaultDomain ? (
                <div className="text-[11px] text-slate-500 mt-1">
                  Auto URL pattern: <code className="text-slate-700">{ownerSlug}-&lt;service&gt;.{defaultDomain}</code> (unique per user, wildcard-TLS safe)
                </div>
              ) : null}
            </div>

            <div className="grid sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Local HTTP target port</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={targetPort}
                  onChange={e => setTargetPort(e.target.value)}
                  className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Extra custom domain (optional)</label>
                <input
                  value={customDomains}
                  onChange={e => setCustomDomains(e.target.value)}
                  placeholder="app.yourdomain.com"
                  className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600"
                />
              </div>
            </div>

            <div className="grid sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Auto-assign TCP ports</label>
                <input
                  type="number"
                  min={0}
                  max={isAdmin ? 50 : 3}
                  value={allocTCP}
                  onChange={e => setAllocTCP(Number(e.target.value) || 0)}
                  className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Auto-assign UDP ports</label>
                <input
                  type="number"
                  min={0}
                  max={isAdmin ? 50 : 3}
                  value={allocUDP}
                  onChange={e => setAllocUDP(Number(e.target.value) || 0)}
                  className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
                />
              </div>
            </div>

            {isAdmin && (
              <div className="grid sm:grid-cols-2 gap-3 pt-2 border-t border-slate-200">
                <div>
                  <label className="block text-xs font-medium text-amber-700 mb-1.5">Explicit TCP (admin only)</label>
                  <input
                    value={explicitTCP}
                    onChange={e => setExplicitTCP(e.target.value)}
                    placeholder="e.g. 22, 15400-15401"
                    className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 placeholder-slate-400 focus:outline-none focus:border-amber-600"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-amber-700 mb-1.5">Explicit UDP (admin only)</label>
                  <input
                    value={explicitUDP}
                    onChange={e => setExplicitUDP(e.target.value)}
                    placeholder="e.g. 53"
                    className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 placeholder-slate-400 focus:outline-none focus:border-amber-600"
                  />
                </div>
              </div>
            )}

            <p className="text-xs text-slate-500">
              Prefer HTTPS or zero-port TLS routes on <code className="text-slate-700">:443</code> before allocating raw TCP/UDP ports. For custom domains, add DNS-only <code className="text-slate-700">A</code> and <code className="text-slate-700">AAAA</code> records (dual-stack).
            </p>

            {error && (
              <div className="rounded-lg bg-red-50 border border-red-200 px-3 py-2 text-xs text-red-700">
                {error}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={onClose} className="px-4 py-2 text-sm rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 cursor-pointer">
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-2 text-sm font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white cursor-pointer"
              >
                {busy ? 'Creating...' : 'Create tunnel'}
              </button>
            </div>
          </form>
        ) : (
          <div className="p-5 space-y-4">
            <div className="rounded-xl bg-amber-50 border border-amber-200 p-3 text-xs text-amber-800">
              Save this secret now — it is hashed on the server and will not be shown again.
            </div>
            {result.warnings && result.warnings.length > 0 && (
              <div className="rounded-xl bg-orange-50 border border-orange-200 p-3 text-xs text-orange-800 space-y-1">
                {result.warnings.map(w => <div key={w}>{w}</div>)}
              </div>
            )}
            <div>
              <div className="flex items-center justify-between text-xs text-slate-600 mb-1">
                <span>tunnel-client.json</span>
                <div className="flex gap-3">
                  <button
                    type="button"
                    onClick={() => copy('json', JSON.stringify(result.clientConfig, null, 2))}
                    className="inline-flex items-center gap-1 text-slate-700 hover:text-slate-900 cursor-pointer"
                  >
                    {copied === 'json' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                    Copy
                  </button>
                  <button
                    type="button"
                    onClick={downloadConfig}
                    className="inline-flex items-center gap-1 text-emerald-700 hover:text-emerald-800 font-medium cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download
                  </button>
                </div>
              </div>
              <pre className="rounded-xl bg-slate-900 border border-slate-800 p-3 text-xs font-mono text-slate-100 overflow-x-auto max-h-60">
                {JSON.stringify(result.clientConfig, null, 2)}
              </pre>
            </div>
            <div>
              <div className="flex items-center justify-between text-xs text-slate-600 mb-1">
                <span>Run command</span>
                <button
                  type="button"
                  onClick={() => copy('cmd', `tunnel-client -config ${result.app.name}-tunnel-client.json`)}
                  className="inline-flex items-center gap-1 text-slate-700 hover:text-slate-900 cursor-pointer"
                >
                  {copied === 'cmd' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  Copy
                </button>
              </div>
              <div className="rounded-lg bg-slate-100 border border-slate-200 px-3 py-2 text-xs font-mono text-slate-900">
                tunnel-client -config {result.app.name}-tunnel-client.json
              </div>
            </div>
            <div className="flex justify-end pt-1">
              <button type="button" onClick={onClose} className="px-4 py-2 text-sm font-semibold rounded-lg bg-slate-900 hover:bg-slate-800 text-white cursor-pointer">
                Done
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
