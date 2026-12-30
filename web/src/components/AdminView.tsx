import { useEffect, useState, type FormEvent } from 'react'
import { Check, Copy, Plus, RefreshCw, Shield, Trash2 } from 'lucide-react'
import { api, formatTime } from '../api'
import type { AuditEvent, GatewayInfo, GatewaySettings, InviteRecord, User } from '../types'

export function AdminView() {
  const [info, setInfo] = useState<GatewayInfo | null>(null)
  const [users, setUsers] = useState<User[]>([])
  const [invites, setInvites] = useState<InviteRecord[]>([])
  const [settings, setSettings] = useState<GatewaySettings | null>(null)
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [inviteLabel, setInviteLabel] = useState('')
  const [inviteUses, setInviteUses] = useState(1)
  const [newInviteCode, setNewInviteCode] = useState('')
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')

  async function loadAll() {
    setError('')
    try {
      const [i, u, inv, st, ev] = await Promise.all([
        api<GatewayInfo>('/api/info'),
        api<{ users: User[] }>('/api/admin/users'),
        api<{ invites: InviteRecord[] }>('/api/admin/invites'),
        api<{ settings: GatewaySettings }>('/api/admin/settings'),
        api<{ events: AuditEvent[] }>('/api/audit?limit=60'),
      ])
      setInfo(i)
      setUsers(u.users || [])
      setInvites(inv.invites || [])
      setSettings(st.settings)
      setEvents(ev.events || [])
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load admin data')
    }
  }

  useEffect(() => {
    void loadAll()
  }, [])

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
                <button
                  type="button"
                  onClick={() => void api(`/api/admin/users/${u.id}`, {
                    method: 'PATCH',
                    body: JSON.stringify({ disabled: !u.disabled }),
                  }).then(loadAll)}
                  className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  {u.disabled ? 'Enable' : 'Suspend'}
                </button>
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
                  onClick={() => void api(`/api/admin/invites/${inv.id}`, { method: 'DELETE' }).then(loadAll)}
                  className="text-slate-400 hover:text-red-600 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs">
        <h3 className="text-sm font-semibold text-slate-900 mb-3">Global Audit Log</h3>
        <div className="divide-y divide-slate-200 text-xs max-h-96 overflow-y-auto">
          {events.map((ev, i) => (
            <div key={`${ev.ts}-${i}`} className="py-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="font-mono px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-800">{ev.action}</span>
                <span className="text-emerald-700 font-mono">{ev.actor}</span>
                {ev.appName && <span className="text-slate-800 font-medium">{ev.appName}</span>}
                <span className="text-slate-500 truncate">{ev.detail}</span>
              </div>
              <span className="text-slate-400 font-mono">{formatTime(ev.ts)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
