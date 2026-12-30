import { useEffect, useState } from 'react'
import { ArrowLeft, Check, Copy, ExternalLink, Plus, RefreshCw, RotateCcw, Trash2, Unplug, AlertTriangle } from 'lucide-react'
import { api, expandPorts, formatBytes, formatTime, formatUptime } from '../api'
import type { AuditEvent, SessionInfo, TunnelApp } from '../types'

interface Props {
  app: TunnelApp
  session?: SessionInfo
  isAdmin: boolean
  onBack: () => void
  onChanged: () => void
}

export function TunnelDetail({ app, session, isAdmin, onBack, onChanged }: Props) {
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [domainsText, setDomainsText] = useState((app.domains || []).join('\n'))
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [rotatedConfig, setRotatedConfig] = useState<Record<string, unknown> | null>(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    setDomainsText((app.domains || []).join('\n'))
  }, [app.id, app.domains])

  async function loadEvents() {
    try {
      const r = await api<{ events: AuditEvent[] }>(`/api/apps/${app.id}/events?limit=40`)
      setEvents(r.events || [])
    } catch {
      /* ignore */
    }
  }

  useEffect(() => {
    void loadEvents()
  }, [app.id])

  async function runAction(key: string, fn: () => Promise<void>) {
    setError('')
    setNotice('')
    setBusy(key)
    try {
      await fn()
      onChanged()
      void loadEvents()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed')
    } finally {
      setBusy('')
    }
  }

  const tcpEntries = expandPorts(app.tcpPorts)
  const udpEntries = expandPorts(app.udpPorts)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="p-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-300 hover:text-white hover:border-slate-700 cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-xl font-semibold text-white">{app.name}</h2>
              <span
                className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${
                  app.disabled
                    ? 'bg-red-500/10 text-red-300 border-red-500/30'
                    : app.online
                      ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400 border-slate-700'
                }`}
              >
                {app.disabled ? 'DISABLED' : app.online ? 'ONLINE' : 'OFFLINE'}
              </span>
            </div>
            <div className="text-xs font-mono text-slate-400 mt-0.5">id: {app.id}</div>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={!!busy}
            onClick={() => runAction('rotate', async () => {
              if (!confirm('Rotate secret? Existing tunnel-client sessions will disconnect until updated.')) return
              const res = await api<{ clientConfig: Record<string, unknown> }>(`/api/apps/${app.id}/rotate-secret`, { method: 'POST' })
              setRotatedConfig(res.clientConfig)
              setNotice('Secret rotated. Save the new tunnel-client.json below.')
            })}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Rotate secret
          </button>
          {app.online && (
            <button
              type="button"
              disabled={!!busy}
              onClick={() => runAction('disconnect', async () => {
                await api(`/api/apps/${app.id}/disconnect`, { method: 'POST' })
                setNotice('Live session disconnected.')
              })}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              <Unplug className="w-3.5 h-3.5" />
              Disconnect
            </button>
          )}
          <button
            type="button"
            disabled={!!busy}
            onClick={() => runAction('delete', async () => {
              if (!confirm(`Delete tunnel "${app.name}" and release all domains/ports?`)) return
              await api(`/api/apps/${app.id}`, { method: 'DELETE' })
              onBack()
            })}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 hover:bg-red-500/20 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Delete
          </button>
        </div>
      </div>

      {error && <div className="rounded-xl bg-red-500/10 border border-red-500/30 px-4 py-3 text-xs text-red-300">{error}</div>}
      {notice && <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 px-4 py-3 text-xs text-emerald-300">{notice}</div>}

      {session?.lastError && (
        <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-4 flex gap-3 items-start text-xs text-amber-200">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
          <div>
            <div className="font-semibold">Latest upstream error ({formatTime(session.lastErrorAt || 0)})</div>
            <div className="font-mono mt-1 break-all">{session.lastError}</div>
            {session.lastError.includes('malformed HTTP status') && (
              <div className="mt-1 text-amber-100/80">Hint: your local target sent non-HTTP bytes to an HTTPS route. Use a raw TCP port instead.</div>
            )}
            {session.lastError.includes('EOF') && (
              <div className="mt-1 text-amber-100/80">Hint: make sure your local service is running on the target port in tunnel-client.json.</div>
            )}
          </div>
        </div>
      )}

      {rotatedConfig && (
        <div className="rounded-2xl bg-slate-900 border border-amber-500/40 p-4 space-y-2">
          <div className="flex items-center justify-between text-xs text-amber-200">
            <span>New tunnel-client.json (shown once)</span>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(JSON.stringify(rotatedConfig, null, 2))
                setCopied(true)
                setTimeout(() => setCopied(false), 1500)
              }}
              className="inline-flex items-center gap-1 text-white cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              Copy
            </button>
          </div>
          <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs font-mono text-slate-200 overflow-x-auto">
            {JSON.stringify(rotatedConfig, null, 2)}
          </pre>
        </div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          ['Uptime', session ? formatUptime(session.uptimeSec) : 'Offline'],
          ['HTTP Requests', session ? String(session.httpRequests) : '0'],
          ['TCP / UDP', session ? `${session.tcpConns} / ${session.udpPackets}` : '0 / 0'],
          ['Traffic In / Out', session ? `${formatBytes(session.bytesIn)} / ${formatBytes(session.bytesOut)}` : '0 B / 0 B'],
        ].map(([k, v]) => (
          <div key={k} className="rounded-xl bg-slate-900 border border-slate-800 p-3.5">
            <div className="text-[11px] text-slate-400">{k}</div>
            <div className="text-base font-semibold text-white mt-1 font-mono">{v}</div>
          </div>
        ))}
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="rounded-2xl bg-slate-900 border border-slate-800 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Domains</h3>
          <div className="flex flex-wrap gap-2">
            {(app.domains || []).map(d => (
              <a
                key={d}
                href={`https://${d.replace(/^\*\./, '')}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 text-emerald-300 hover:border-emerald-500/50"
              >
                {d}
                <ExternalLink className="w-3 h-3" />
              </a>
            ))}
          </div>
          <textarea
            rows={3}
            value={domainsText}
            onChange={e => setDomainsText(e.target.value)}
            className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
          />
          <button
            type="button"
            disabled={!!busy}
            onClick={() => runAction('domains', async () => {
              const domains = domainsText.split(/[\s,]+/).map(s => s.trim()).filter(Boolean)
              await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ domains }) })
              setNotice('Domains updated.')
            })}
            className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-white cursor-pointer"
          >
            Save domains
          </button>
        </div>

        <div className="rounded-2xl bg-slate-900 border border-slate-800 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Raw TCP / UDP Ports</h3>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={!!busy}
                onClick={() => runAction('alloc-tcp', async () => {
                  const res = await api<{ port: number }>(`/api/apps/${app.id}/ports`, {
                    method: 'POST',
                    body: JSON.stringify({ protocol: 'tcp' }),
                  })
                  setNotice(`Allocated TCP port ${res.port}.`)
                })}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded-lg bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/25 cursor-pointer"
              >
                <Plus className="w-3 h-3" /> TCP
              </button>
              <button
                type="button"
                disabled={!!busy}
                onClick={() => runAction('alloc-udp', async () => {
                  const res = await api<{ port: number }>(`/api/apps/${app.id}/ports`, {
                    method: 'POST',
                    body: JSON.stringify({ protocol: 'udp' }),
                  })
                  setNotice(`Allocated UDP port ${res.port}.`)
                })}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded-lg bg-sky-500/15 text-sky-300 border border-sky-500/30 hover:bg-sky-500/25 cursor-pointer"
              >
                <Plus className="w-3 h-3" /> UDP
              </button>
            </div>
          </div>

          <div className="space-y-2 text-xs">
            <div className="text-slate-400">TCP</div>
            <div className="flex flex-wrap gap-2">
              {tcpEntries.length === 0 ? (
                <span className="text-slate-500">None assigned</span>
              ) : tcpEntries.map(p => (
                <span key={`t-${p.label}`} className="inline-flex items-center gap-1.5 font-mono px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 text-slate-200">
                  {p.label}
                  {p.single && (
                    <button
                      type="button"
                      onClick={() => runAction(`rel-t-${p.port}`, async () => {
                        await api(`/api/apps/${app.id}/ports/tcp/${p.port}`, { method: 'DELETE' })
                        setNotice(`Released TCP ${p.port}.`)
                      })}
                      className="text-slate-500 hover:text-red-400 cursor-pointer"
                      title="Release port"
                    >
                      ×
                    </button>
                  )}
                </span>
              ))}
            </div>
          </div>

          <div className="space-y-2 text-xs">
            <div className="text-slate-400">UDP</div>
            <div className="flex flex-wrap gap-2">
              {udpEntries.length === 0 ? (
                <span className="text-slate-500">None assigned</span>
              ) : udpEntries.map(p => (
                <span key={`u-${p.label}`} className="inline-flex items-center gap-1.5 font-mono px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 text-sky-200">
                  {p.label}
                  {p.single && (
                    <button
                      type="button"
                      onClick={() => runAction(`rel-u-${p.port}`, async () => {
                        await api(`/api/apps/${app.id}/ports/udp/${p.port}`, { method: 'DELETE' })
                        setNotice(`Released UDP ${p.port}.`)
                      })}
                      className="text-slate-500 hover:text-red-400 cursor-pointer"
                      title="Release port"
                    >
                      ×
                    </button>
                  )}
                </span>
              ))}
            </div>
          </div>

          {isAdmin && (
            <div className="pt-3 border-t border-slate-800 flex flex-wrap gap-3 text-xs text-slate-300">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!app.allowSelfDomains}
                  onChange={e => runAction('sd', async () => {
                    await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ allowSelfDomains: e.target.checked }) })
                  })}
                />
                Self domains
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!app.allowSelfPorts}
                  onChange={e => runAction('sp', async () => {
                    await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ allowSelfPorts: e.target.checked }) })
                  })}
                />
                Self ports
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!app.allowSpecificPorts}
                  onChange={e => runAction('spec', async () => {
                    await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ allowSpecificPorts: e.target.checked }) })
                  })}
                />
                Specific ports
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={!!app.disabled}
                  onChange={e => runAction('dis', async () => {
                    await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ disabled: e.target.checked }) })
                  })}
                />
                Disabled
              </label>
            </div>
          )}
        </div>
      </div>

      <div className="rounded-2xl bg-slate-900 border border-slate-800 p-5">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-white">Recent events</h3>
          <button type="button" onClick={() => void loadEvents()} className="text-xs text-slate-400 hover:text-white inline-flex items-center gap-1 cursor-pointer">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
        {events.length === 0 ? (
          <div className="text-xs text-slate-500">No events recorded yet.</div>
        ) : (
          <div className="divide-y divide-slate-800/80 text-xs">
            {events.map((ev, i) => (
              <div key={`${ev.ts}-${i}`} className="py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-200">{ev.action}</span>
                  <span className="text-slate-400 truncate">{ev.detail || ev.actor}</span>
                </div>
                <span className="text-slate-500 font-mono">{formatTime(ev.ts)}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
