import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ArrowDown, ArrowUp, Check, Copy, Download, Plus, RefreshCw, Search, Shield, Trash2, X } from 'lucide-react'
import { api, formatTime } from '../api'
import { ConfirmModal } from './ConfirmModal'
import type { AuditEvent, GatewayInfo, GatewaySettings, InviteRecord, TunnelApp, User } from '../types'

interface AuditResponse {
  events: AuditEvent[]
  total?: number
  actions?: string[]
}

export function AdminView({ currentUserId }: { currentUserId?: string }) {
  const [info, setInfo] = useState<GatewayInfo | null>(null)
  const [users, setUsers] = useState<User[]>([])
  const [apps, setApps] = useState<TunnelApp[]>([])
  const [invites, setInvites] = useState<InviteRecord[]>([])
  const [settings, setSettings] = useState<GatewaySettings | null>(null)

  const [events, setEvents] = useState<AuditEvent[]>([])
  const [auditTotal, setAuditTotal] = useState(0)
  const [auditActions, setAuditActions] = useState<string[]>([])
  const [auditQuery, setAuditQuery] = useState('')
  const [auditAction, setAuditAction] = useState('')
  const [auditApp, setAuditApp] = useState('')
  const [auditActor, setAuditActor] = useState('')
  const [auditSort, setAuditSort] = useState('newest')
  const [auditLimit, setAuditLimit] = useState(25)
  const [auditPage, setAuditPage] = useState(0)

  const [inviteLabel, setInviteLabel] = useState('')
  const [inviteUses, setInviteUses] = useState(1)
  const [newInviteCode, setNewInviteCode] = useState('')
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  const [pendingConfirm, setPendingConfirm] = useState<
    | null
    | { kind: 'suspendAdmin'; user: User }
    | { kind: 'deleteInvite'; invite: InviteRecord }
  >(null)
  const [confirmBusy, setConfirmBusy] = useState(false)

  const loadAudit = useCallback(async () => {
    const params = new URLSearchParams()
    params.set('limit', String(auditLimit))
    params.set('offset', String(auditPage * auditLimit))
    params.set('sort', auditSort)
    if (auditQuery.trim()) params.set('q', auditQuery.trim())
    if (auditAction) params.set('action', auditAction)
    if (auditApp) params.set('app', auditApp)
    if (auditActor.trim()) params.set('actor', auditActor.trim())
    const ev = await api<AuditResponse>(`/api/audit?${params.toString()}`)
    setEvents(ev.events || [])
    setAuditTotal(ev.total ?? (ev.events || []).length)
    if (ev.actions && ev.actions.length > 0) setAuditActions(ev.actions)
  }, [auditAction, auditActor, auditApp, auditLimit, auditPage, auditQuery, auditSort])

  async function loadAll() {
    setError('')
    try {
      const [i, u, ap, inv, st] = await Promise.all([
        api<GatewayInfo>('/api/info'),
        api<{ users: User[] }>('/api/admin/users'),
        api<{ apps: TunnelApp[] }>('/api/apps'),
        api<{ invites: InviteRecord[] }>('/api/admin/invites'),
        api<{ settings: GatewaySettings }>('/api/admin/settings'),
      ])
      setInfo(i)
      setUsers(u.users || [])
      setApps((ap.apps || []).sort((a, b) => a.name.localeCompare(b.name)))
      setInvites(inv.invites || [])
      setSettings(st.settings)
      await loadAudit()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load admin data')
    }
  }

  useEffect(() => {
    void loadAll()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    const t = setTimeout(() => {
      void loadAudit().catch(err => setError(err instanceof Error ? err.message : 'Audit query failed'))
    }, 180)
    return () => clearTimeout(t)
  }, [loadAudit])

  function toggleSort(col: 'time' | 'action' | 'actor' | 'app') {
    if (col === 'time') {
      setAuditSort(s => (s === 'newest' ? 'oldest' : 'newest'))
    } else if (col === 'action') {
      setAuditSort(s => (s === 'action' ? 'action_desc' : 'action'))
    } else if (col === 'actor') {
      setAuditSort(s => (s === 'actor' ? 'actor_desc' : 'actor'))
    } else {
      setAuditSort(s => (s === 'app' ? 'app_desc' : 'app'))
    }
  }

  function sortIcon(col: 'time' | 'action' | 'actor' | 'app') {
    if (col === 'time') {
      if (auditSort === 'newest') return <ArrowDown className="w-3 h-3" />
      if (auditSort === 'oldest') return <ArrowUp className="w-3 h-3" />
    }
    if (auditSort === col) return <ArrowUp className="w-3 h-3" />
    if (auditSort === `${col}_desc`) return <ArrowDown className="w-3 h-3" />
    return null
  }

  function clearAuditFilters() {
    setAuditQuery('')
    setAuditAction('')
    setAuditApp('')
    setAuditActor('')
    setAuditSort('newest')
    setAuditLimit(25)
    setAuditPage(0)
  }

  function exportAuditJSON() {
    const blob = new Blob([JSON.stringify(events, null, 2) + '\n'], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `tunnelgate-audit-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  async function createInvite(e: FormEvent) {
    e.preventDefault()
    try {
      const r = await api<{ code: string }>('/api/admin/invites', {
        method: 'POST',
        body: JSON.stringify({ label: inviteLabel.trim(), maxUses: inviteUses }),
      })
      setNewInviteCode(r.code)
      setInviteLabel('')
      await loadAll()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invite creation failed')
    }
  }

  async function saveSettings(patch: Partial<GatewaySettings>) {
    try {
      const r = await api<{ settings: GatewaySettings }>('/api/admin/settings', {
        method: 'PATCH',
        body: JSON.stringify(patch),
      })
      setSettings(r.settings)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Settings update failed')
    }
  }

  const hasFilters = !!(auditQuery || auditAction || auditApp || auditActor || auditSort !== 'newest')

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-emerald-600" />
          <h2 className="text-lg font-semibold text-slate-900">Admin Panel</h2>
        </div>
        <button type="button" onClick={() => void loadAll()} className="inline-flex items-center gap-1.5 text-xs text-slate-700 hover:text-slate-900 px-3 py-1.5 rounded-lg border border-slate-300 bg-white cursor-pointer">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      {error && <div className="rounded-xl bg-red-50 border border-red-200 px-4 py-2.5 text-xs text-red-700">{error}</div>}

      {info && (
        <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-3 shadow-xs">
          <h3 className="text-sm font-semibold text-slate-900">Firewall Pool &amp; Capacity</h3>
          <div className="grid sm:grid-cols-2 gap-3 text-xs">
            <div className="rounded-xl bg-slate-50 border border-slate-200 p-3 space-y-1">
              <div className="text-slate-600">TCP Pool: <span className="font-mono text-slate-900">{info.firewallTcpPorts.join(', ') || 'none'}</span></div>
              <div className="text-slate-600">Free TCP: <span className="font-mono text-emerald-700 font-medium">{info.freeTcpPorts.join(', ') || 'none'}</span></div>
            </div>
            <div className="rounded-xl bg-slate-50 border border-slate-200 p-3 space-y-1">
              <div className="text-slate-600">UDP Pool: <span className="font-mono text-slate-900">{info.firewallUdpPorts.join(', ') || 'none'}</span></div>
              <div className="text-slate-600">Free UDP: <span className="font-mono text-sky-700 font-medium">{info.freeUdpPorts.join(', ') || 'none'}</span></div>
            </div>
          </div>
          {info.warnings && info.warnings.length > 0 && (
            <div className="rounded-lg bg-amber-50 border border-amber-200 px-3 py-2 text-xs text-amber-800 space-y-1">
              {info.warnings.map(w => <div key={w}>{w}</div>)}
            </div>
          )}
        </div>
      )}

      {settings && (
        <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-3 shadow-xs">
          <h3 className="text-sm font-semibold text-slate-900">Signup &amp; Default Quotas</h3>
          <div className="flex flex-wrap items-center gap-5 text-xs text-slate-700">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.allowSignup}
                onChange={e => void saveSettings({ allowSignup: e.target.checked })}
              />
              Allow open signup (no invite required)
            </label>
            <div>Default max apps: <span className="font-mono text-slate-900 font-semibold">{settings.defaultMaxApps}</span></div>
            <div>Default max ports: <span className="font-mono text-slate-900 font-semibold">{settings.defaultMaxPorts}</span></div>
            <div>Default max custom domains: <span className="font-mono text-slate-900 font-semibold">{settings.defaultMaxCustomDomains}</span></div>
          </div>
        </div>
      )}

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-3 shadow-xs">
          <h3 className="text-sm font-semibold text-slate-900">Users ({users.length})</h3>
          <div className="divide-y divide-slate-200 text-xs">
            {users.map(u => (
              <div key={u.id} className="py-2.5 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-900">{u.username}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${u.role === 'admin' ? 'bg-amber-50 text-amber-700 border border-amber-200' : 'bg-slate-100 text-slate-600'}`}>
                      {u.role}
                    </span>
                    {u.disabled && <span className="px-1.5 py-0.5 rounded text-[10px] bg-red-50 text-red-700 border border-red-200">disabled</span>}
                  </div>
                  <div className="text-slate-500 font-mono">
                    apps {u.appsUsed ?? 0}/{u.maxApps} · ports {u.portsUsed ?? 0}/{u.maxPorts} · custom {u.maxCustomDomains}
                  </div>
                </div>
                {currentUserId && u.id === currentUserId ? (
                  <span className="px-2.5 py-1 rounded bg-slate-100 border border-slate-200 text-slate-500 font-medium">You</span>
                ) : (
                  <button
                    type="button"
                    onClick={() => {
                      if (!u.disabled && u.role === 'admin') {
                        setPendingConfirm({ kind: 'suspendAdmin', user: u })
                        return
                      }
                      void api(`/api/admin/users/${u.id}`, {
                        method: 'PATCH',
                        body: JSON.stringify({ disabled: !u.disabled }),
                      }).then(loadAll).catch(err => setError(err instanceof Error ? err.message : 'Update failed'))
                    }}
                    className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
                  >
                    {u.disabled ? 'Enable' : 'Suspend'}
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-3 shadow-xs">
          <h3 className="text-sm font-semibold text-slate-900">Invite Codes</h3>
          <form onSubmit={createInvite} className="flex flex-wrap gap-2">
            <input
              value={inviteLabel}
              onChange={e => setInviteLabel(e.target.value)}
              placeholder="Label (e.g. friend)"
              className="flex-1 min-w-[140px] rounded-lg bg-white border border-slate-300 px-3 py-1.5 text-xs text-slate-900 placeholder-slate-400"
            />
            <input
              type="number"
              min={1}
              max={100}
              value={inviteUses}
              onChange={e => setInviteUses(Number(e.target.value) || 1)}
              className="w-16 rounded-lg bg-white border border-slate-300 px-2 py-1.5 text-xs font-mono text-slate-900"
            />
            <button type="submit" className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer">
              <Plus className="w-3.5 h-3.5" /> Generate
            </button>
          </form>

          {newInviteCode && (
            <div className="flex items-center gap-2 rounded-lg bg-emerald-50 border border-emerald-200 px-3 py-2 text-xs">
              <code className="flex-1 text-emerald-800 font-medium">{newInviteCode}</code>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(newInviteCode)
                  setCopied(true)
                  setTimeout(() => setCopied(false), 1500)
                }}
                className="text-emerald-800 hover:text-emerald-950 inline-flex items-center gap-1 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />} Copy
              </button>
            </div>
          )}

          <div className="divide-y divide-slate-200 text-xs">
            {invites.length === 0 ? (
              <div className="py-2 text-slate-400">No active invites.</div>
            ) : invites.map(inv => (
              <div key={inv.id} className="py-2 flex items-center justify-between gap-2">
                <div>
                  <span className="text-slate-900">{inv.label || inv.id}</span>
                  <span className="text-slate-500 font-mono ml-2">uses {inv.uses}/{inv.maxUses}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setPendingConfirm({ kind: 'deleteInvite', invite: inv })}
                  className="text-slate-400 hover:text-red-600 cursor-pointer"
                  aria-label="Delete invite"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Global Audit Log</h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              Showing <span className="font-mono font-medium text-slate-700">{events.length}</span> of <span className="font-mono font-medium text-slate-700">{auditTotal}</span> matching events
            </p>
          </div>
          <div className="flex items-center gap-2">
            {hasFilters && (
              <button
                type="button"
                onClick={clearAuditFilters}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 bg-white text-slate-600 hover:bg-slate-50 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" /> Clear
              </button>
            )}
            <button
              type="button"
              onClick={exportAuditJSON}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" /> Export JSON
            </button>
          </div>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-2 text-xs">
          <div className="relative lg:col-span-2">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              value={auditQuery}
              onChange={e => { setAuditQuery(e.target.value); setAuditPage(0) }}
              placeholder="Search detail, IP, actor, domain, error..."
              className="w-full rounded-lg bg-white border border-slate-300 pl-8 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600"
            />
          </div>
          <select
            value={auditAction}
            onChange={e => { setAuditAction(e.target.value); setAuditPage(0) }}
            className="rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900"
          >
            <option value="">All actions</option>
            {auditActions.map(act => (
              <option key={act} value={act}>{act}</option>
            ))}
          </select>
          <select
            value={auditApp}
            onChange={e => { setAuditApp(e.target.value); setAuditPage(0) }}
            className="rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900"
          >
            <option value="">All tunnels</option>
            {apps.map(a => (
              <option key={a.id} value={a.id}>{a.name}</option>
            ))}
          </select>
          <div className="flex gap-2">
            <select
              value={auditSort}
              onChange={e => { setAuditSort(e.target.value); setAuditPage(0) }}
              className="flex-1 rounded-lg bg-white border border-slate-300 px-2 py-1.5 text-xs text-slate-900"
            >
              <option value="newest">Newest first</option>
              <option value="oldest">Oldest first</option>
              <option value="action">Action A→Z</option>
              <option value="actor">Actor A→Z</option>
              <option value="app">Tunnel A→Z</option>
            </select>
            <select
              value={auditLimit}
              onChange={e => { setAuditLimit(Number(e.target.value)); setAuditPage(0) }}
              className="w-20 rounded-lg bg-white border border-slate-300 px-2 py-1.5 text-xs font-mono text-slate-900"
            >
              <option value={25}>25</option>
              <option value={50}>50</option>
              <option value={100}>100</option>
              <option value={250}>250</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto max-h-[28rem] overflow-y-auto rounded-xl border border-slate-200">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-slate-100 text-slate-600 border-b border-slate-200">
              <tr>
                <th className="px-3 py-2 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => toggleSort('time')} className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer">
                    Time {sortIcon('time')}
                  </button>
                </th>
                <th className="px-3 py-2 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => toggleSort('action')} className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer">
                    Action {sortIcon('action')}
                  </button>
                </th>
                <th className="px-3 py-2 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => toggleSort('actor')} className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer">
                    Actor {sortIcon('actor')}
                  </button>
                </th>
                <th className="px-3 py-2 font-medium whitespace-nowrap">
                  <button type="button" onClick={() => toggleSort('app')} className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer">
                    Tunnel {sortIcon('app')}
                  </button>
                </th>
                <th className="px-3 py-2 font-medium whitespace-nowrap">Remote IP</th>
                <th className="px-3 py-2 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-slate-400">
                    No matching audit events.
                  </td>
                </tr>
              ) : events.map((ev, i) => (
                <tr key={`${ev.ts}-${i}`} className="hover:bg-slate-50">
                  <td className="px-3 py-2 font-mono text-slate-500 whitespace-nowrap">{formatTime(ev.ts)}</td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    <span className="font-mono px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-800">{ev.action}</span>
                  </td>
                  <td className="px-3 py-2 font-mono text-emerald-700 whitespace-nowrap">{ev.actor}</td>
                  <td className="px-3 py-2 text-slate-800 whitespace-nowrap">{ev.appName || '—'}</td>
                  <td className="px-3 py-2 font-mono text-slate-500 whitespace-nowrap">{ev.remote || '—'}</td>
                  <td className="px-3 py-2 text-slate-600 max-w-md truncate" title={ev.detail || ''}>{ev.detail || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
          <div>
            Page <span className="font-mono font-medium text-slate-900">{auditTotal === 0 ? 0 : auditPage + 1}</span> of{' '}
            <span className="font-mono font-medium text-slate-900">{Math.max(1, Math.ceil(auditTotal / auditLimit))}</span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={auditPage <= 0}
              onClick={() => setAuditPage(p => Math.max(0, p - 1))}
              className="px-3 py-1 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
            >
              ← Prev
            </button>
            <button
              type="button"
              disabled={(auditPage + 1) * auditLimit >= auditTotal}
              onClick={() => setAuditPage(p => p + 1)}
              className="px-3 py-1 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
            >
              Next →
            </button>
          </div>
        </div>
      </div>

      {pendingConfirm?.kind === 'suspendAdmin' && (
        <ConfirmModal
          title={`Suspend admin "${pendingConfirm.user.username}"?`}
          description="Their active sessions and personal API tokens will immediately stop working until re-enabled."
          confirmLabel="Suspend admin"
          tone="warning"
          busy={confirmBusy}
          onCancel={() => setPendingConfirm(null)}
          onConfirm={() => {
            setConfirmBusy(true)
            void api(`/api/admin/users/${pendingConfirm.user.id}`, {
              method: 'PATCH',
              body: JSON.stringify({ disabled: true }),
            })
              .then(() => { setPendingConfirm(null); return loadAll() })
              .catch(err => { setError(err instanceof Error ? err.message : 'Update failed'); setPendingConfirm(null) })
              .finally(() => setConfirmBusy(false))
          }}
        />
      )}

      {pendingConfirm?.kind === 'deleteInvite' && (
        <ConfirmModal
          title={`Revoke invite "${pendingConfirm.invite.label || pendingConfirm.invite.id}"?`}
          description="Anyone using this invite code will no longer be able to create an account."
          confirmLabel="Revoke invite"
          tone="danger"
          busy={confirmBusy}
          onCancel={() => setPendingConfirm(null)}
          onConfirm={() => {
            setConfirmBusy(true)
            void api(`/api/admin/invites/${pendingConfirm.invite.id}`, { method: 'DELETE' })
              .then(() => { setPendingConfirm(null); return loadAll() })
              .catch(err => { setError(err instanceof Error ? err.message : 'Delete failed'); setPendingConfirm(null) })
              .finally(() => setConfirmBusy(false))
          }}
        />
      )}
    </div>
  )
}
