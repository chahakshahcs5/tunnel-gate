import { useEffect, useState } from 'react'
import { ArrowLeft, Check, Copy, ExternalLink, Plus, RefreshCw, RotateCcw, Trash2, Unplug, AlertTriangle } from 'lucide-react'
import { api, expandPorts, formatBytes, formatTime, formatUptime } from '../api'
import { ConfirmModal } from './ConfirmModal'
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
  const [tlsDomain, setTlsDomain] = useState((app.domains || [])[0] || '')
  const [tlsALPN, setTlsALPN] = useState('')
  const [tlsMode, setTlsMode] = useState<'terminate' | 'passthrough'>('terminate')
  const [ipAllowlist, setIpAllowlist] = useState(app.access?.ipAllowlist || '')
  const [basicUser, setBasicUser] = useState(app.access?.basicUser || '')
  const [basicPass, setBasicPass] = useState('')
  const [accessToken, setAccessToken] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [rotatedConfig, setRotatedConfig] = useState<Record<string, unknown> | null>(null)
  const [copied, setCopied] = useState(false)
  const [confirmKind, setConfirmKind] = useState<null | 'rotate' | 'delete'>(null)

  useEffect(() => {
    setDomainsText((app.domains || []).join('\n'))
    setTlsDomain(prev => prev || (app.domains || [])[0] || '')
    setIpAllowlist(app.access?.ipAllowlist || '')
    setBasicUser(app.access?.basicUser || '')
  }, [app.id, app.domains, app.access])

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
            className="p-2 rounded-lg border border-slate-200 bg-white text-slate-600 hover:text-slate-900 hover:border-slate-300 cursor-pointer shadow-xs"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-xl font-semibold text-slate-900">{app.name}</h2>
              <span
                className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${
                  app.disabled
                    ? 'bg-red-50 text-red-700 border-red-200'
                    : app.online
                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      : 'bg-slate-100 text-slate-600 border-slate-200'
                }`}
              >
                {app.disabled ? 'DISABLED' : app.online ? 'ONLINE' : 'OFFLINE'}
              </span>
            </div>
            <div className="text-xs font-mono text-slate-500 mt-0.5">id: {app.id}</div>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={!!busy}
            onClick={() => setConfirmKind('rotate')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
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
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              <Unplug className="w-3.5 h-3.5" />
              Disconnect
            </button>
          )}
          <button
            type="button"
            disabled={!!busy}
            onClick={() => setConfirmKind('delete')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-red-200 bg-red-50 text-red-700 hover:bg-red-100 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Delete
          </button>
        </div>
      </div>

      {error && <div className="rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-xs text-red-700">{error}</div>}
      {notice && <div className="rounded-xl bg-emerald-50 border border-emerald-200 px-4 py-3 text-xs text-emerald-800">{notice}</div>}

      {session?.lastError && (
        <div className="rounded-xl bg-amber-50 border border-amber-200 p-4 flex gap-3 items-start text-xs text-amber-900">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600" />
          <div>
            <div className="font-semibold">Latest upstream error ({formatTime(session.lastErrorAt || 0)})</div>
            <div className="font-mono mt-1 break-all">{session.lastError}</div>
            {session.lastError.includes('malformed HTTP status') && (
              <div className="mt-1 text-amber-800">Hint: your local target sent non-HTTP bytes to an HTTPS route. Use a TLS route on :443 or a raw TCP port instead.</div>
            )}
            {session.lastError.includes('EOF') && (
              <div className="mt-1 text-amber-800">Hint: make sure your local service is running on the target port in tunnel-client.json.</div>
            )}
          </div>
        </div>
      )}

      {rotatedConfig && (
        <div className="rounded-2xl bg-white border border-amber-300 p-4 space-y-2 shadow-xs">
          <div className="flex items-center justify-between text-xs text-amber-800 font-medium">
            <span>New tunnel-client.json (shown once)</span>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(JSON.stringify(rotatedConfig, null, 2))
                setCopied(true)
                setTimeout(() => setCopied(false), 1500)
              }}
              className="inline-flex items-center gap-1 text-slate-800 cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              Copy
            </button>
          </div>
          <pre className="rounded-lg bg-slate-900 border border-slate-800 p-3 text-xs font-mono text-slate-100 overflow-x-auto">
            {JSON.stringify(rotatedConfig, null, 2)}
          </pre>
        </div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          ['Uptime', session ? formatUptime(session.uptimeSec) : 'Offline'],
          ['HTTP Requests', session ? String(session.httpRequests) : '0'],
          ['TCP / TLS / UDP', session ? `${session.tcpConns} / ${session.tlsConns ?? 0} / ${session.udpPackets}` : '0 / 0 / 0'],
          ['Traffic In / Out', session ? `${formatBytes(session.bytesIn)} / ${formatBytes(session.bytesOut)}` : '0 B / 0 B'],
        ].map(([k, v]) => (
          <div key={k} className="rounded-xl bg-white border border-slate-200 p-3.5 shadow-xs">
            <div className="text-[11px] text-slate-500">{k}</div>
            <div className="text-base font-semibold text-slate-900 mt-1 font-mono">{v}</div>
          </div>
        ))}
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-3 shadow-xs">
          <h3 className="text-sm font-semibold text-slate-900">Domains</h3>
          <div className="flex flex-wrap gap-2">
            {(app.domains || []).map(d => (
              <a
                key={d}
                href={`https://${d.replace(/^\*\./, '')}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded-md bg-emerald-50 border border-emerald-200 text-emerald-800 hover:bg-emerald-100"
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
            className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
          />
          <button
            type="button"
            disabled={!!busy}
            onClick={() => runAction('domains', async () => {
              const domains = domainsText.split(/[\s,]+/).map(s => s.trim()).filter(Boolean)
              await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ domains }) })
              setNotice('Domains updated.')
            })}
            className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 hover:bg-slate-800 text-white cursor-pointer"
          >
            Save domains
          </button>
        </div>

        <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-4 shadow-xs">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Raw TCP / UDP Ports</h3>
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
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded-lg bg-emerald-50 text-emerald-700 border border-emerald-200 hover:bg-emerald-100 cursor-pointer"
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
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded-lg bg-sky-50 text-sky-700 border border-sky-200 hover:bg-sky-100 cursor-pointer"
              >
                <Plus className="w-3 h-3" /> UDP
              </button>
            </div>
          </div>

          <div className="space-y-2 text-xs">
            <div className="text-slate-500 font-medium">TCP</div>
            <div className="flex flex-wrap gap-2">
              {tcpEntries.length === 0 ? (
                <span className="text-slate-400">None assigned</span>
              ) : tcpEntries.map(p => (
                <span key={`t-${p.label}`} className="inline-flex items-center gap-1.5 font-mono px-2.5 py-1 rounded-md bg-slate-100 border border-slate-200 text-slate-800">
                  {p.label}
                  {p.single && (
                    <button
                      type="button"
                      onClick={() => runAction(`rel-t-${p.port}`, async () => {
                        await api(`/api/apps/${app.id}/ports/tcp/${p.port}`, { method: 'DELETE' })
                        setNotice(`Released TCP ${p.port}.`)
                      })}
                      className="text-slate-400 hover:text-red-600 cursor-pointer"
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
            <div className="text-slate-500 font-medium">UDP</div>
            <div className="flex flex-wrap gap-2">
              {udpEntries.length === 0 ? (
                <span className="text-slate-400">None assigned</span>
              ) : udpEntries.map(p => (
                <span key={`u-${p.label}`} className="inline-flex items-center gap-1.5 font-mono px-2.5 py-1 rounded-md bg-sky-50 border border-sky-200 text-sky-800">
                  {p.label}
                  {p.single && (
                    <button
                      type="button"
                      onClick={() => runAction(`rel-u-${p.port}`, async () => {
                        await api(`/api/apps/${app.id}/ports/udp/${p.port}`, { method: 'DELETE' })
                        setNotice(`Released UDP ${p.port}.`)
                      })}
                      className="text-sky-400 hover:text-red-600 cursor-pointer"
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
            <div className="pt-3 border-t border-slate-200 flex flex-wrap gap-3 text-xs text-slate-700">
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

      <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-4 shadow-xs">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">TLS Hostname Routes on Port 443 (Zero Random Ports)</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Share port 443 across any TLS-capable service by SNI + ALPN — nothing is hardcoded except reserved HTTP/ACME ALPNs (<code className="text-slate-800 bg-slate-100 px-1 rounded">h2</code>, <code className="text-slate-800 bg-slate-100 px-1 rounded">h3</code>, <code className="text-slate-800 bg-slate-100 px-1 rounded">http/1.1</code>). Examples: <code className="text-slate-800 bg-slate-100 px-1 rounded">tg-tcp</code> (with <code className="text-slate-800 bg-slate-100 px-1 rounded">tunnel-client connect</code>), <code className="text-slate-800 bg-slate-100 px-1 rounded">postgresql</code>, <code className="text-slate-800 bg-slate-100 px-1 rounded">redis</code>, or any custom name.
          </p>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <input
            value={tlsDomain}
            onChange={e => setTlsDomain(e.target.value)}
            placeholder="db-alice.example.com"
            className="flex-1 min-w-[180px] rounded-lg bg-white border border-slate-300 px-3 py-1.5 font-mono text-slate-900"
          />
          <input
            list="alpn-suggestions"
            value={tlsALPN}
            onChange={e => setTlsALPN(e.target.value)}
            placeholder="ALPN (e.g. tg-tcp, custom)"
            className="w-52 rounded-lg bg-white border border-slate-300 px-3 py-1.5 font-mono text-slate-900"
          />
          <datalist id="alpn-suggestions">
            <option value="tg-tcp" />
            <option value="postgresql" />
            <option value="redis" />
            <option value="mqtt" />
          </datalist>
          <select
            value={tlsMode}
            onChange={e => setTlsMode(e.target.value === 'passthrough' ? 'passthrough' : 'terminate')}
            className="rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-slate-900"
          >
            <option value="terminate">terminate</option>
            <option value="passthrough">passthrough</option>
          </select>
          <button
            type="button"
            disabled={!!busy || !tlsDomain.trim() || !tlsALPN.trim()}
            onClick={() => runAction('tls-add', async () => {
              const next = [...(app.tlsRoutes || []), { domain: tlsDomain.trim(), alpn: tlsALPN.trim(), mode: tlsMode }]
              await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ tlsRoutes: next }) })
              setNotice(`Added TLS route ${tlsDomain.trim()} (${tlsALPN.trim()}).`)
            })}
            className="inline-flex items-center gap-1 px-3 py-1.5 font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> Add
          </button>
        </div>

        {(app.tlsRoutes || []).length === 0 ? (
          <div className="text-xs text-slate-400">No TLS ALPN routes configured yet.</div>
        ) : (
          <div className="divide-y divide-slate-200 text-xs">
            {(app.tlsRoutes || []).map((rt, idx) => (
              <div key={`${rt.domain}-${rt.alpn}-${idx}`} className="py-2.5 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <span className="text-emerald-700 font-medium">{rt.domain}:443</span>
                    <span className="px-1.5 py-0.5 rounded bg-sky-50 border border-sky-200 text-sky-700">{rt.alpn}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-600">{rt.mode || 'terminate'}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => runAction(`tls-del-${idx}`, async () => {
                      const next = (app.tlsRoutes || []).filter((_, i) => i !== idx)
                      await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ tlsRoutes: next }) })
                      setNotice('Removed TLS route.')
                    })}
                    className="text-slate-500 hover:text-red-600 cursor-pointer"
                  >
                    Remove
                  </button>
                </div>
                <div className="font-mono text-[11px] text-slate-500 break-all">
                  {rt.alpn === 'postgresql'
                    ? `psql "postgresql://USER:PASS@${rt.domain}:443/DB?sslmode=require&sslnegotiation=direct"`
                    : `tunnel-client connect --host ${rt.domain} --alpn ${rt.alpn} --listen 127.0.0.1:5432`}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Access Gate (Edge Protection)</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Optional mini Cloudflare Access for HTTP routes: block unwanted traffic before it ever reaches your machine.
            </p>
          </div>
          {(app.access?.ipAllowlist || app.access?.hasBasicAuth || app.access?.hasToken) && (
            <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700">
              PROTECTED
            </span>
          )}
        </div>

        <div className="grid sm:grid-cols-2 gap-3 text-xs">
          <div className="sm:col-span-2">
            <label className="block font-medium text-slate-700 mb-1">IP / CIDR allowlist (comma-separated, blank = allow all)</label>
            <input
              value={ipAllowlist}
              onChange={e => setIpAllowlist(e.target.value)}
              placeholder="203.0.113.10/32, 10.0.0.0/8"
              className="w-full rounded-lg bg-white border border-slate-300 px-3 py-1.5 font-mono text-slate-900"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">
              Basic Auth username {app.access?.hasBasicAuth && <span className="text-emerald-700">(active)</span>}
            </label>
            <input
              value={basicUser}
              onChange={e => setBasicUser(e.target.value)}
              placeholder="demo"
              className="w-full rounded-lg bg-white border border-slate-300 px-3 py-1.5 text-slate-900"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">Basic Auth password (leave blank to keep)</label>
            <input
              type="password"
              value={basicPass}
              onChange={e => setBasicPass(e.target.value)}
              placeholder="••••••••"
              className="w-full rounded-lg bg-white border border-slate-300 px-3 py-1.5 text-slate-900"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="block font-medium text-slate-700 mb-1">
              Access header token (<code className="text-slate-600">X-TunnelGate-Token</code> / <code className="text-slate-600">Bearer</code> / <code className="text-slate-600">?tg_token=</code>){' '}
              {app.access?.hasToken && <span className="text-emerald-700">(active)</span>}
            </label>
            <input
              type="password"
              value={accessToken}
              onChange={e => setAccessToken(e.target.value)}
              placeholder="Min 8 chars — leave blank to keep current"
              className="w-full rounded-lg bg-white border border-slate-300 px-3 py-1.5 font-mono text-slate-900"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <button
            type="button"
            disabled={!!busy}
            onClick={() => runAction('access-save', async () => {
              const access: Record<string, unknown> = { ipAllowlist: ipAllowlist.trim(), basicUser: basicUser.trim() }
              if (basicPass) access.basicPass = basicPass
              if (accessToken) access.token = accessToken
              await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ access }) })
              setBasicPass('')
              setAccessToken('')
              setNotice('Access gate saved.')
            })}
            className="px-3 py-1.5 font-semibold rounded-lg bg-slate-900 hover:bg-slate-800 text-white cursor-pointer"
          >
            Save access gate
          </button>
          {app.access?.hasBasicAuth && (
            <button
              type="button"
              disabled={!!busy}
              onClick={() => runAction('access-clear-basic', async () => {
                await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ access: { clearBasicAuth: true } }) })
                setBasicUser('')
                setBasicPass('')
                setNotice('Basic Auth cleared.')
              })}
              className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              Clear Basic Auth
            </button>
          )}
          {app.access?.hasToken && (
            <button
              type="button"
              disabled={!!busy}
              onClick={() => runAction('access-clear-tok', async () => {
                await api(`/api/apps/${app.id}`, { method: 'PATCH', body: JSON.stringify({ access: { clearToken: true } }) })
                setAccessToken('')
                setNotice('Access token cleared.')
              })}
              className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              Clear token
            </button>
          )}
        </div>
      </div>

      <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-slate-900">Recent events</h3>
          <button type="button" onClick={() => void loadEvents()} className="text-xs text-slate-500 hover:text-slate-900 inline-flex items-center gap-1 cursor-pointer">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
        {events.length === 0 ? (
          <div className="text-xs text-slate-400">No events recorded yet.</div>
        ) : (
          <div className="divide-y divide-slate-200 text-xs">
            {events.map((ev, i) => (
              <div key={`${ev.ts}-${i}`} className="py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-800">{ev.action}</span>
                  <span className="text-slate-600 truncate">{ev.detail || ev.actor}</span>
                </div>
                <span className="text-slate-400 font-mono">{formatTime(ev.ts)}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {confirmKind === 'rotate' && (
        <ConfirmModal
          title={`Rotate secret for "${app.name}"?`}
          description="Existing tunnel-client sessions will disconnect immediately until updated with the new tunnel-client.json."
          confirmLabel="Rotate secret"
          tone="warning"
          busy={busy === 'rotate'}
          onCancel={() => setConfirmKind(null)}
          onConfirm={() => {
            void runAction('rotate', async () => {
              const res = await api<{ clientConfig: Record<string, unknown> }>(`/api/apps/${app.id}/rotate-secret`, { method: 'POST' })
              setRotatedConfig(res.clientConfig)
              setNotice('Secret rotated. Save the new tunnel-client.json below.')
              setConfirmKind(null)
            })
          }}
        />
      )}

      {confirmKind === 'delete' && (
        <ConfirmModal
          title={`Delete tunnel "${app.name}"?`}
          description="This drops any active session and permanently releases all assigned domains, TLS routes, and TCP/UDP ports."
          confirmLabel="Delete tunnel"
          tone="danger"
          busy={busy === 'delete'}
          onCancel={() => setConfirmKind(null)}
          onConfirm={() => {
            void runAction('delete', async () => {
              await api(`/api/apps/${app.id}`, { method: 'DELETE' })
              setConfirmKind(null)
              onBack()
            })
          }}
        />
      )}
    </div>
  )
}
