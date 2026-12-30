import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ArrowDown, ArrowUp, Check, Copy, Download, Plus, RefreshCw, Search, Shield, Ticket, Trash2, X } from 'lucide-react'
import { api, formatTime } from '../api'
import { ConfirmModal } from './ConfirmModal'
import type { AuditEvent, GatewayInfo, GatewaySettings, IPv6PoolInfo, InviteRecord, TunnelApp, User } from '../types'

interface AuditResponse {
  events: AuditEvent[]
  total?: number
  actions?: string[]
}

interface InvitesResponse {
  invites: InviteRecord[]
  total?: number
  counts?: { all: number; active: number; used: number; expired: number }
}

export function AdminView({ currentUserId }: { currentUserId?: string }) {
  const [info, setInfo] = useState<GatewayInfo | null>(null)
  const [ipv6Pool, setIpv6Pool] = useState<IPv6PoolInfo | null>(null)
  const [ipv6Busy, setIpv6Busy] = useState(false)
  const [users, setUsers] = useState<User[]>([])
  const [apps, setApps] = useState<TunnelApp[]>([])
  const [invites, setInvites] = useState<InviteRecord[]>([])
  const [inviteTotal, setInviteTotal] = useState(0)
  const [inviteCounts, setInviteCounts] = useState({ all: 0, active: 0, used: 0, expired: 0 })
  const [inviteQuery, setInviteQuery] = useState('')
  const [inviteStatus, setInviteStatus] = useState<'' | 'active' | 'used' | 'expired'>('')
  const [inviteLimit, setInviteLimit] = useState(10)
  const [invitePage, setInvitePage] = useState(0)
  const [settings, setSettings] = useState<GatewaySettings | null>(null)
  const [settingsDraft, setSettingsDraft] = useState({
    defaultMaxApps: '3',
    defaultUnlimitedApps: false,
    defaultMaxPorts: '3',
    defaultMaxCustomDomains: '1',
    anonMaxGlobal: '20',
    anonMaxTtlMinutes: '120',
  })
  const [settingsBusy, setSettingsBusy] = useState(false)
  const [settingsNotice, setSettingsNotice] = useState('')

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
  const [inviteMaxApps, setInviteMaxApps] = useState('')
  const [inviteUnlimitedApps, setInviteUnlimitedApps] = useState(false)
  const [inviteMaxPorts, setInviteMaxPorts] = useState('')
  const [inviteExpiresDays, setInviteExpiresDays] = useState(0)
  const [newInviteCode, setNewInviteCode] = useState('')
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  const [pendingConfirm, setPendingConfirm] = useState<
    | null
    | { kind: 'suspendAdmin'; user: User }
    | { kind: 'deleteInvite'; invite: InviteRecord }
    | { kind: 'purgeInvites'; count: number }
    | { kind: 'releaseIPv6'; ip: string }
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

  const loadInvites = useCallback(async () => {
    const params = new URLSearchParams()
    params.set('limit', String(inviteLimit))
    params.set('offset', String(invitePage * inviteLimit))
    if (inviteQuery.trim()) params.set('q', inviteQuery.trim())
    if (inviteStatus) params.set('status', inviteStatus)
    const r = await api<InvitesResponse>(`/api/admin/invites?${params.toString()}`)
    setInvites(r.invites || [])
    setInviteTotal(r.total ?? (r.invites || []).length)
    if (r.counts) setInviteCounts(r.counts)
  }, [inviteLimit, invitePage, inviteQuery, inviteStatus])

  async function loadAll() {
    setError('')
    try {
      const [i, u, ap, st, v6] = await Promise.all([
        api<GatewayInfo>('/api/info'),
        api<{ users: User[] }>('/api/admin/users'),
        api<{ apps: TunnelApp[] }>('/api/apps'),
        api<{ settings: GatewaySettings }>('/api/admin/settings'),
        api<IPv6PoolInfo>('/api/admin/ipv6'),
      ])
      setInfo(i)
      setUsers(u.users || [])
      setApps((ap.apps || []).sort((a, b) => a.name.localeCompare(b.name)))
      setSettings(st.settings)
      setIpv6Pool(v6)
      setSettingsDraft({
        defaultMaxApps: st.settings.defaultMaxApps < 0 ? '' : String(st.settings.defaultMaxApps),
        defaultUnlimitedApps: st.settings.defaultMaxApps < 0,
        defaultMaxPorts: String(st.settings.defaultMaxPorts),
        defaultMaxCustomDomains: String(st.settings.defaultMaxCustomDomains),
        anonMaxGlobal: String(st.settings.anonMaxGlobal ?? 20),
        anonMaxTtlMinutes: String(st.settings.anonMaxTtlMinutes ?? 120),
      })
      await Promise.all([loadInvites(), loadAudit()])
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

  useEffect(() => {
    const t = setTimeout(() => {
      void loadInvites().catch(err => setError(err instanceof Error ? err.message : 'Invite query failed'))
    }, 180)
    return () => clearTimeout(t)
  }, [loadInvites])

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
      const payload: Record<string, unknown> = {
        label: inviteLabel.trim(),
        maxUses: Math.max(1, Math.min(1000, inviteUses)),
        expiresDays: inviteExpiresDays,
      }
      if (inviteUnlimitedApps) {
        payload.maxApps = -1
      } else if (inviteMaxApps.trim() !== '') {
        const parsedApps = Number(inviteMaxApps)
        if (!Number.isFinite(parsedApps) || parsedApps < 0 || parsedApps > 1000) {
          setError('Max tunnels must be between 0 and 1000')
          return
        }
        payload.maxApps = Math.floor(parsedApps)
      }
      if (inviteMaxPorts.trim() !== '') {
        const parsed = Number(inviteMaxPorts)
        if (!Number.isFinite(parsed) || parsed < 0 || parsed > 10000) {
          setError('Max TCP/UDP ports must be between 0 and 10000')
          return
        }
        payload.maxPorts = Math.floor(parsed)
      }
      const r = await api<{ code: string }>('/api/admin/invites', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      setNewInviteCode(r.code)
      setInviteLabel('')
      setInviteUses(1)
      setInviteMaxApps('')
      setInviteUnlimitedApps(false)
      setInviteMaxPorts('')
      setInviteExpiresDays(0)
      setInvitePage(0)
      await Promise.all([loadInvites(), loadAudit()])
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invite creation failed')
    }
  }

  async function saveSettings(patch: Partial<GatewaySettings>, notice?: string) {
    setError('')
    setSettingsNotice('')
    setSettingsBusy(true)
    try {
      const r = await api<{ settings: GatewaySettings }>('/api/admin/settings', {
        method: 'PATCH',
        body: JSON.stringify(patch),
      })
      setSettings(r.settings)
      setSettingsDraft({
        defaultMaxApps: r.settings.defaultMaxApps < 0 ? '' : String(r.settings.defaultMaxApps),
        defaultUnlimitedApps: r.settings.defaultMaxApps < 0,
        defaultMaxPorts: String(r.settings.defaultMaxPorts),
        defaultMaxCustomDomains: String(r.settings.defaultMaxCustomDomains),
        anonMaxGlobal: String(r.settings.anonMaxGlobal ?? 20),
        anonMaxTtlMinutes: String(r.settings.anonMaxTtlMinutes ?? 120),
      })
      if (notice) {
        setSettingsNotice(notice)
        setTimeout(() => setSettingsNotice(''), 2500)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Settings update failed')
    } finally {
      setSettingsBusy(false)
    }
  }

  async function submitSettingsForm(e: FormEvent) {
    e.preventDefault()
    const maxApps = settingsDraft.defaultUnlimitedApps ? -1 : Number(settingsDraft.defaultMaxApps)
    const maxPorts = Number(settingsDraft.defaultMaxPorts)
    const maxCust = Number(settingsDraft.defaultMaxCustomDomains)
    const anonGlobal = Number(settingsDraft.anonMaxGlobal)
    const anonTTL = Number(settingsDraft.anonMaxTtlMinutes)
    if (!settingsDraft.defaultUnlimitedApps && (!Number.isFinite(maxApps) || maxApps < 0 || maxApps > 1000)) {
      setError('Default tunnels must be between 0 and 1000 (or check Unlimited)')
      return
    }
    if (!Number.isFinite(maxPorts) || maxPorts < 0 || maxPorts > 10000) {
      setError('Default TCP/UDP ports must be between 0 and 10000')
      return
    }
    if (!Number.isFinite(maxCust) || maxCust < 0 || maxCust > 1000) {
      setError('Default custom domains must be between 0 and 1000')
      return
    }
    if (!Number.isFinite(anonGlobal) || anonGlobal < 1 || anonGlobal > 200) {
      setError('Anonymous max concurrent tunnels must be between 1 and 200')
      return
    }
    if (!Number.isFinite(anonTTL) || anonTTL < 5 || anonTTL > 1440) {
      setError('Anonymous max TTL must be between 5 and 1440 minutes')
      return
    }
    await saveSettings(
      {
        defaultMaxApps: Math.floor(maxApps),
        defaultMaxPorts: Math.floor(maxPorts),
        defaultMaxCustomDomains: Math.floor(maxCust),
        anonMaxGlobal: Math.floor(anonGlobal),
        anonMaxTtlMinutes: Math.floor(anonTTL),
      },
      'Settings saved.',
    )
  }

  const hasFilters = !!(auditQuery || auditAction || auditApp || auditActor || auditSort !== 'newest')
  const nowSec = Math.floor(Date.now() / 1000)
  const getInviteStatus = (inv: InviteRecord): { label: string; cls: string; bar: string } => {
    if (inv.expiresAt > 0 && inv.expiresAt < nowSec) {
      return { label: 'Expired', cls: 'bg-red-50 text-red-700 border border-red-200', bar: 'bg-red-500' }
    }
    if (inv.maxUses > 0 && inv.uses >= inv.maxUses) {
      return { label: 'Used up', cls: 'bg-amber-50 text-amber-700 border border-amber-200', bar: 'bg-amber-500' }
    }
    return { label: 'Active', cls: 'bg-emerald-50 text-emerald-700 border border-emerald-200', bar: 'bg-emerald-600' }
  }
  const staleInviteCount = inviteCounts.used + inviteCounts.expired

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
          {ipv6Pool && (
            <div className="pt-3 border-t border-slate-200 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-slate-700 font-medium">
                  Host IPv6 Pool <span className="font-mono text-slate-500">({ipv6Pool.addresses.length})</span>
                  <span className="ml-2 text-[11px] font-normal text-slate-500">
                    Used automatically when multiple services share the same port
                  </span>
                </div>
                {ipv6Pool.provisionerEnabled && (
                  <button
                    type="button"
                    disabled={ipv6Busy}
                    onClick={() => {
                      setIpv6Busy(true)
                      setError('')
                      void api<{ ip: string; addresses: string[] }>('/api/admin/ipv6', { method: 'POST' })
                        .then(() => loadAll())
                        .catch(err => setError(err instanceof Error ? err.message : 'IPv6 allocation failed'))
                        .finally(() => setIpv6Busy(false))
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white cursor-pointer"
                  >
                    <Plus className="w-3 h-3" /> {ipv6Busy ? 'Allocating...' : 'Allocate IPv6'}
                  </button>
                )}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ipv6Pool.addresses.length === 0 ? (
                  <span className="text-slate-400">No global IPv6 addresses detected on host.</span>
                ) : [...ipv6Pool.addresses].sort((a, b) => {
                  const pa = (ipv6Pool.primaryAddresses || []).includes(a) ? 0 : 1
                  const pb = (ipv6Pool.primaryAddresses || []).includes(b) ? 0 : 1
                  return pa !== pb ? pa - pb : a.localeCompare(b)
                }).map(ip => {
                  const isPrimary = (ipv6Pool.primaryAddresses || []).includes(ip)
                  const bound = (ipv6Pool.bindings || []).filter(b => b.bindIP === ip)
                  const boundLabel = bound.length > 0
                    ? Array.from(new Set(bound.map(b => `${b.appName}:${b.port}`))).join(', ')
                    : ''
                  return (
                    <span
                      key={ip}
                      className="inline-flex items-center gap-1.5 font-mono text-[11px] px-2 py-0.5 rounded-md bg-slate-50 border border-slate-200 text-slate-800"
                    >
                      <span>{ip}</span>
                      {isPrimary && (
                        <span
                          title="Primary DHCPv6 host address (protected from removal)"
                          className="font-sans text-[10px] px-1.5 py-0 rounded bg-sky-50 text-sky-700 border border-sky-200"
                        >
                          primary
                        </span>
                      )}
                      {boundLabel ? (
                        <span className="font-sans text-[10px] px-1.5 py-0 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                          {boundLabel}
                        </span>
                      ) : !isPrimary && ipv6Pool.releaseEnabled && ipv6Pool.addresses.length > 1 ? (
                        <button
                          type="button"
                          disabled={ipv6Busy || confirmBusy}
                          title={`Release ${ip}`}
                          aria-label={`Release ${ip}`}
                          onClick={() => setPendingConfirm({ kind: 'releaseIPv6', ip })}
                          className="text-slate-400 hover:text-red-600 disabled:opacity-40 cursor-pointer"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      ) : null}
                    </span>
                  )
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {settings && (
        <form onSubmit={submitSettingsForm} className="rounded-2xl bg-white border border-slate-200 p-5 space-y-4 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Signup &amp; Default Quotas</h3>
              <p className="text-[11px] text-slate-500 mt-0.5">
                Applied to new accounts (unless overridden by an invite code) and anonymous quick tunnels
              </p>
            </div>
            <div className="flex items-center gap-2">
              {settingsNotice && (
                <span className="text-xs text-emerald-700 font-medium inline-flex items-center gap-1">
                  <Check className="w-3.5 h-3.5" /> {settingsNotice}
                </span>
              )}
              <button
                type="submit"
                disabled={settingsBusy}
                className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white cursor-pointer"
              >
                {settingsBusy ? 'Saving...' : 'Save settings'}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-700">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.allowSignup}
                disabled={settingsBusy}
                onChange={e => void saveSettings({ allowSignup: e.target.checked }, 'Signup mode updated.')}
              />
              Allow open signup (no invite required)
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={!!settings.allowAnonShare}
                disabled={settingsBusy}
                onChange={e => void saveSettings({ allowAnonShare: e.target.checked }, 'Anonymous quick tunnels updated.')}
              />
              Allow anonymous quick HTTPS tunnels
              <span className="font-mono text-[11px] text-slate-500">(1 active/IP)</span>
            </label>
          </div>

          <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs pt-2 border-t border-slate-200">
            <label className="block space-y-1">
              <span className="flex items-center justify-between gap-1 text-[11px] font-medium text-slate-600">
                <span>Default tunnels</span>
                <span className="inline-flex items-center gap-1 text-[10px] font-normal text-slate-500 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settingsDraft.defaultUnlimitedApps}
                    onChange={e => setSettingsDraft(d => ({ ...d, defaultUnlimitedApps: e.target.checked }))}
                  />
                  ∞
                </span>
              </span>
              <input
                type="number"
                min={0}
                max={1000}
                disabled={settingsDraft.defaultUnlimitedApps}
                value={settingsDraft.defaultUnlimitedApps ? '' : settingsDraft.defaultMaxApps}
                onChange={e => setSettingsDraft(d => ({ ...d, defaultMaxApps: e.target.value }))}
                placeholder="Unlimited (∞)"
                className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 placeholder-slate-400 disabled:opacity-50 focus:outline-none focus:border-emerald-600"
              />
            </label>

            <label className="block space-y-1">
              <span className="block text-[11px] font-medium text-slate-600">Default TCP/UDP ports</span>
              <input
                type="number"
                min={0}
                max={10000}
                value={settingsDraft.defaultMaxPorts}
                onChange={e => setSettingsDraft(d => ({ ...d, defaultMaxPorts: e.target.value }))}
                className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
              />
            </label>

            <label className="block space-y-1">
              <span className="block text-[11px] font-medium text-slate-600">Default custom domains</span>
              <input
                type="number"
                min={0}
                max={1000}
                value={settingsDraft.defaultMaxCustomDomains}
                onChange={e => setSettingsDraft(d => ({ ...d, defaultMaxCustomDomains: e.target.value }))}
                className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
              />
            </label>

            <label className="block space-y-1">
              <span className="block text-[11px] font-medium text-slate-600">Anon max concurrent</span>
              <input
                type="number"
                min={1}
                max={200}
                value={settingsDraft.anonMaxGlobal}
                onChange={e => setSettingsDraft(d => ({ ...d, anonMaxGlobal: e.target.value }))}
                title="Maximum active anonymous quick tunnels globally (1-200)"
                className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
              />
            </label>

            <label className="block space-y-1">
              <span className="block text-[11px] font-medium text-slate-600">Anon max TTL (min)</span>
              <input
                type="number"
                min={5}
                max={1440}
                value={settingsDraft.anonMaxTtlMinutes}
                onChange={e => setSettingsDraft(d => ({ ...d, anonMaxTtlMinutes: e.target.value }))}
                title="Max lifetime of an anonymous quick tunnel (5-1440 min)"
                className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
              />
            </label>
          </div>
        </form>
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
                    tunnels {u.appsUsed ?? 0}/{u.maxApps < 0 ? '∞' : u.maxApps} · tcp/udp ports {u.portsUsed ?? 0}/{u.maxPorts} · custom domains {u.maxCustomDomains}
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

        <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-4 shadow-xs">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 inline-flex items-center gap-1.5">
                <Ticket className="w-4 h-4 text-emerald-600" />
                Invite Codes
              </h3>
              <p className="text-[11px] text-slate-500 mt-0.5">
                Single-use or multi-use codes for private signup
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {staleInviteCount > 0 && (
                <button
                  type="button"
                  onClick={() => setPendingConfirm({ kind: 'purgeInvites', count: staleInviteCount })}
                  className="text-[11px] font-medium px-2 py-0.5 rounded-full border border-red-200 bg-red-50 text-red-700 hover:bg-red-100 cursor-pointer whitespace-nowrap"
                >
                  Clean up {staleInviteCount} stale
                </button>
              )}
              <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-600 whitespace-nowrap">
                {inviteCounts.active} active / {inviteCounts.all}
              </span>
            </div>
          </div>

          <form onSubmit={createInvite} className="rounded-xl bg-slate-50 border border-slate-200 p-3 space-y-2.5">
            <div className="grid sm:grid-cols-12 gap-2.5 items-end">
              <label className="sm:col-span-6 block space-y-1">
                <span className="block text-[11px] font-medium text-slate-600">Label</span>
                <input
                  value={inviteLabel}
                  onChange={e => setInviteLabel(e.target.value)}
                  placeholder="e.g. Alice, beta-team"
                  className="w-full rounded-lg bg-white border border-slate-300 px-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600"
                />
              </label>
              <label className="sm:col-span-3 block space-y-1">
                <span className="block text-[11px] font-medium text-slate-600">Max uses</span>
                <input
                  type="number"
                  min={1}
                  max={1000}
                  value={inviteUses}
                  onChange={e => setInviteUses(Number(e.target.value) || 1)}
                  className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:outline-none focus:border-emerald-600"
                />
              </label>
              <label className="sm:col-span-3 block space-y-1">
                <span className="block text-[11px] font-medium text-slate-600">Expires</span>
                <select
                  value={inviteExpiresDays}
                  onChange={e => setInviteExpiresDays(Number(e.target.value))}
                  className="w-full rounded-lg bg-white border border-slate-300 px-2 py-1.5 text-xs text-slate-900 focus:outline-none focus:border-emerald-600"
                >
                  <option value={0}>Never</option>
                  <option value={1}>1 day</option>
                  <option value={7}>7 days</option>
                  <option value={30}>30 days</option>
                  <option value={90}>90 days</option>
                </select>
              </label>
            </div>
            <div className="grid sm:grid-cols-12 gap-2.5 items-end">
              <label className="sm:col-span-5 block space-y-1">
                <span className="flex items-center justify-between gap-2 text-[11px] font-medium text-slate-600">
                  <span>Max tunnels</span>
                  <span className="inline-flex items-center gap-1 text-[10px] font-normal text-slate-500 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={inviteUnlimitedApps}
                      onChange={e => setInviteUnlimitedApps(e.target.checked)}
                    />
                    ∞ Unlimited
                  </span>
                </span>
                <input
                  type="number"
                  min={0}
                  max={1000}
                  disabled={inviteUnlimitedApps}
                  value={inviteUnlimitedApps ? '' : inviteMaxApps}
                  onChange={e => setInviteMaxApps(e.target.value)}
                  placeholder={inviteUnlimitedApps ? 'Unlimited (∞)' : `Default (${settings?.defaultMaxApps !== undefined && settings.defaultMaxApps < 0 ? '∞' : (settings?.defaultMaxApps ?? 3)})`}
                  title="Named endpoints with free HTTPS URL and :443 TLS routes (check Unlimited for ∞)"
                  className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 placeholder-slate-400 disabled:opacity-50 focus:outline-none focus:border-emerald-600"
                />
              </label>
              <label className="sm:col-span-4 block space-y-1">
                <span className="block text-[11px] font-medium text-slate-600">Max TCP/UDP ports</span>
                <input
                  type="number"
                  min={0}
                  max={10000}
                  value={inviteMaxPorts}
                  onChange={e => setInviteMaxPorts(e.target.value)}
                  placeholder={`Default (${settings?.defaultMaxPorts ?? 3}) · 0 = HTTPS/TLS only`}
                  title="Optional extra public ports (0 = HTTPS/TLS only — enough for most apps)"
                  className="w-full rounded-lg bg-white border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600"
                />
              </label>
              <button
                type="submit"
                className="sm:col-span-3 h-[30px] inline-flex items-center justify-center gap-1 px-3 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" /> Create
              </button>
            </div>
          </form>

          {newInviteCode && (
            <div className="rounded-xl bg-emerald-50 border border-emerald-200 p-3 space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-emerald-800">Invite code created — copy it now (shown only once)</span>
                <button
                  type="button"
                  onClick={() => setNewInviteCode('')}
                  className="text-emerald-700 hover:text-emerald-900 cursor-pointer"
                  aria-label="Dismiss invite code"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="flex items-center gap-2">
                <code className="flex-1 min-w-0 truncate rounded-lg bg-white border border-emerald-200 px-2.5 py-1.5 text-emerald-800 font-medium">
                  {newInviteCode}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(newInviteCode)
                    setCopied(true)
                    setTimeout(() => setCopied(false), 1500)
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-medium inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
                >
                  {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          )}

          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <div className="relative flex-1 min-w-[160px]">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  value={inviteQuery}
                  onChange={e => { setInviteQuery(e.target.value); setInvitePage(0) }}
                  placeholder="Search label, id, or creator..."
                  className="w-full rounded-lg bg-white border border-slate-300 pl-8 pr-2.5 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600"
                />
              </div>
              <select
                value={inviteLimit}
                onChange={e => { setInviteLimit(Number(e.target.value)); setInvitePage(0) }}
                aria-label="Invites per page"
                className="rounded-lg bg-white border border-slate-300 px-2 py-1.5 text-xs font-mono text-slate-900"
              >
                <option value={10}>10 / pg</option>
                <option value={25}>25 / pg</option>
                <option value={50}>50 / pg</option>
              </select>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[11px]">
              {([
                ['', `All (${inviteCounts.all})`],
                ['active', `Active (${inviteCounts.active})`],
                ['used', `Used up (${inviteCounts.used})`],
                ['expired', `Expired (${inviteCounts.expired})`],
              ] as const).map(([val, label]) => (
                <button
                  key={val || 'all'}
                  type="button"
                  onClick={() => { setInviteStatus(val); setInvitePage(0) }}
                  className={`px-2.5 py-1 rounded-full border font-medium cursor-pointer transition-colors ${
                    inviteStatus === val
                      ? 'bg-emerald-600 text-white border-emerald-600'
                      : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2 text-xs max-h-80 overflow-y-auto pr-0.5">
            {invites.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-300 px-4 py-6 text-center text-slate-500">
                {inviteCounts.all === 0
                  ? 'No invite codes yet. Create one above to share private signup access.'
                  : 'No invite codes match your current search or filter.'}
              </div>
            ) : invites.map(inv => {
              const status = getInviteStatus(inv)
              const pct = Math.min(100, Math.round((inv.uses / Math.max(1, inv.maxUses)) * 100))
              return (
                <div key={inv.id} className="rounded-xl bg-slate-50 border border-slate-200 p-3 space-y-2 hover:border-slate-300 transition-colors">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900 truncate">
                          {inv.label || 'Untitled invite'}
                        </span>
                        <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-semibold ${status.cls}`}>
                          {status.label}
                        </span>
                        <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono font-medium ${
                          inv.maxApps === -1
                            ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            : 'bg-slate-100 text-slate-600 border border-slate-200'
                        }`}>
                          {inv.maxApps === undefined
                            ? `${settings?.defaultMaxApps !== undefined && settings.defaultMaxApps < 0 ? '∞' : (settings?.defaultMaxApps ?? 3)} tunnels (def)`
                            : inv.maxApps < 0
                              ? '∞ tunnels'
                              : `${inv.maxApps} tunnel${inv.maxApps === 1 ? '' : 's'}`}
                        </span>
                        <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono font-medium ${
                          inv.maxPorts === 0
                            ? 'bg-sky-50 text-sky-700 border border-sky-200'
                            : 'bg-slate-100 text-slate-600 border border-slate-200'
                        }`}>
                          {inv.maxPorts === undefined
                            ? `${settings?.defaultMaxPorts ?? 3} ports (def)`
                            : inv.maxPorts === 0
                              ? '0 ports (HTTPS/TLS only)'
                              : `${inv.maxPorts} port${inv.maxPorts === 1 ? '' : 's'}`}
                        </span>
                      </div>
                      <div className="font-mono text-[10px] text-slate-400">
                        id: {inv.id}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => setPendingConfirm({ kind: 'deleteInvite', invite: inv })}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-transparent text-slate-400 hover:text-red-600 hover:bg-red-50 hover:border-red-200 cursor-pointer shrink-0"
                      aria-label={`Revoke invite ${inv.label || inv.id}`}
                      title="Revoke invite"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-slate-600">
                      <span>Usage</span>
                      <span className="font-mono font-medium text-slate-800">{inv.uses} / {inv.maxUses} used</span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-100 border border-slate-200 overflow-hidden">
                      <div className={`h-full rounded-full transition-all ${status.bar}`} style={{ width: `${pct}%` }} />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-slate-500">
                    <span>Created {formatTime(inv.createdAt)}</span>
                    {inv.createdBy && <span>by <span className="font-mono text-slate-700">{inv.createdBy}</span></span>}
                    <span>{inv.expiresAt > 0 ? `Expires ${formatTime(inv.expiresAt)}` : 'Never expires'}</span>
                  </div>
                </div>
              )
            })}
          </div>

          {inviteTotal > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-200 text-xs text-slate-600">
              <div>
                Showing <span className="font-mono font-medium text-slate-900">{invites.length}</span> of{' '}
                <span className="font-mono font-medium text-slate-900">{inviteTotal}</span>
                {' · '}Page <span className="font-mono font-medium text-slate-900">{invitePage + 1}</span>/
                <span className="font-mono font-medium text-slate-900">{Math.max(1, Math.ceil(inviteTotal / inviteLimit))}</span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={invitePage <= 0}
                  onClick={() => setInvitePage(p => Math.max(0, p - 1))}
                  className="px-2.5 py-1 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                >
                  ← Prev
                </button>
                <button
                  type="button"
                  disabled={(invitePage + 1) * inviteLimit >= inviteTotal}
                  onClick={() => setInvitePage(p => p + 1)}
                  className="px-2.5 py-1 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                >
                  Next →
                </button>
              </div>
            </div>
          )}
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
              .then(() => { setPendingConfirm(null); return Promise.all([loadInvites(), loadAudit()]) })
              .catch(err => { setError(err instanceof Error ? err.message : 'Delete failed'); setPendingConfirm(null) })
              .finally(() => setConfirmBusy(false))
          }}
        />
      )}

      {pendingConfirm?.kind === 'purgeInvites' && (
        <ConfirmModal
          title={`Clean up ${pendingConfirm.count} used/expired invite(s)?`}
          description="Permanently deletes all exhausted and expired invite codes. Active invites will not be touched."
          confirmLabel="Clean up stale"
          tone="danger"
          busy={confirmBusy}
          onCancel={() => setPendingConfirm(null)}
          onConfirm={() => {
            setConfirmBusy(true)
            void api('/api/admin/invites?stale=true', { method: 'DELETE' })
              .then(() => { setPendingConfirm(null); setInvitePage(0); return Promise.all([loadInvites(), loadAudit()]) })
              .catch(err => { setError(err instanceof Error ? err.message : 'Cleanup failed'); setPendingConfirm(null) })
              .finally(() => setConfirmBusy(false))
          }}
        />
      )}

      {pendingConfirm?.kind === 'releaseIPv6' && (
        <ConfirmModal
          title={`Release IPv6 "${pendingConfirm.ip}"?`}
          description="Detaches this unused secondary IPv6 address from the host NIC and cloud provider. The primary IPv6 address is protected and cannot be removed."
          confirmLabel="Release IPv6"
          tone="warning"
          busy={confirmBusy}
          onCancel={() => setPendingConfirm(null)}
          onConfirm={() => {
            setConfirmBusy(true)
            setError('')
            void api(`/api/admin/ipv6/${encodeURIComponent(pendingConfirm.ip)}`, { method: 'DELETE' })
              .then(() => { setPendingConfirm(null); return loadAll() })
              .catch(err => { setError(err instanceof Error ? err.message : 'IPv6 release failed'); setPendingConfirm(null) })
              .finally(() => setConfirmBusy(false))
          }}
        />
      )}
    </div>
  )
}
