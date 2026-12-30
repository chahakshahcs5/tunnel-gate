import { useCallback, useEffect, useState } from 'react'
import { ExternalLink, KeyRound, LogOut, Plus, RefreshCw, Shield, Waypoints } from 'lucide-react'
import { api, countRangePorts, formatBytes, formatUptime } from './api'
import { AuthView } from './components/AuthView'
import { CreateTunnelModal } from './components/CreateTunnelModal'
import { TunnelDetail } from './components/TunnelDetail'
import { KeysDocsView } from './components/KeysDocsView'
import { AdminView } from './components/AdminView'
import type { AuthState, Overview, SessionInfo, TunnelApp } from './types'

type Tab = 'tunnels' | 'keys' | 'admin'

export default function App() {
  const [auth, setAuth] = useState<AuthState | null>(null)
  const [tab, setTab] = useState<Tab>('tunnels')
  const [apps, setApps] = useState<TunnelApp[]>([])
  const [overview, setOverview] = useState<Overview | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [showCreate, setShowCreate] = useState(false)
  const [error, setError] = useState('')

  const loadAuth = useCallback(async () => {
    const a = await api<AuthState>('/api/auth/me')
    setAuth(a)
  }, [])

  const loadData = useCallback(async () => {
    try {
      setError('')
      const [ov, ap] = await Promise.all([
        api<Overview>('/api/overview'),
        api<{ apps: TunnelApp[] }>('/api/apps'),
      ])
      setOverview(ov)
      setApps((ap.apps || []).sort((a, b) => a.name.localeCompare(b.name)))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load tunnels')
    }
  }, [])

  useEffect(() => {
    void loadAuth()
  }, [loadAuth])

  useEffect(() => {
    if (!auth?.authenticated) return
    void loadData()
    const id = setInterval(() => void loadData(), 10000)
    return () => clearInterval(id)
  }, [auth?.authenticated, loadData])

  async function logout() {
    await api('/api/auth/logout', { method: 'POST' })
    setApps([])
    setOverview(null)
    setSelectedId(null)
    setTab('tunnels')
    await loadAuth()
  }

  if (!auth) {
    return (
      <div className="min-h-screen bg-slate-950 flex items-center justify-center text-slate-400 text-sm">
        Loading...
      </div>
    )
  }

  if (!auth.authenticated) {
    return <AuthView auth={auth} onAuthenticated={() => void loadAuth()} />
  }

  const sessionMap = new Map<string, SessionInfo>()
  for (const s of overview?.sessions || []) {
    sessionMap.set(s.appId, s)
  }
  const selectedApp = selectedId ? apps.find(a => a.id === selectedId) : undefined

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <button
              type="button"
              onClick={() => { setTab('tunnels'); setSelectedId(null) }}
              className="flex items-center gap-2 cursor-pointer"
            >
              <div className="w-7 h-7 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
                <Waypoints className="w-4 h-4" />
              </div>
              <span className="font-semibold tracking-tight text-white">tunnel-gate</span>
            </button>

            <nav className="flex items-center gap-1 text-sm">
              <button
                type="button"
                onClick={() => { setTab('tunnels'); setSelectedId(null) }}
                className={`px-3 py-1.5 rounded-lg transition cursor-pointer ${tab === 'tunnels' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'}`}
              >
                Tunnels
              </button>
              <button
                type="button"
                onClick={() => setTab('keys')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition cursor-pointer ${tab === 'keys' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'}`}
              >
                <KeyRound className="w-3.5 h-3.5" /> API &amp; Docs
              </button>
              {auth.isAdmin && (
                <button
                  type="button"
                  onClick={() => setTab('admin')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition cursor-pointer ${tab === 'admin' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'}`}
                >
                  <Shield className="w-3.5 h-3.5" /> Admin
                </button>
              )}
            </nav>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <span className="hidden sm:inline text-slate-400">
              {auth.user?.username || 'admin'}
              {auth.isAdmin && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 font-semibold">admin</span>}
            </span>
            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-800 text-slate-300 hover:bg-slate-900 hover:text-white cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" /> Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {error && <div className="rounded-xl bg-red-500/10 border border-red-500/30 px-4 py-2.5 text-xs text-red-300">{error}</div>}

        {tab === 'keys' ? (
          <KeysDocsView panelHost={auth.panelHost} />
        ) : tab === 'admin' && auth.isAdmin ? (
          <AdminView />
        ) : selectedApp ? (
          <TunnelDetail
            app={selectedApp}
            session={sessionMap.get(selectedApp.id)}
            isAdmin={!!auth.isAdmin}
            onBack={() => setSelectedId(null)}
            onChanged={() => void loadData()}
          />
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-xl font-semibold text-white">Tunnels</h1>
                <p className="text-xs text-slate-400 mt-0.5">
                  Default domain: <span className="font-mono text-slate-200">*.{auth.defaultDomain || 'not configured'}</span>
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void loadData()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-800 bg-slate-900 text-slate-300 hover:text-white cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> Refresh
                </button>
                <button
                  type="button"
                  onClick={() => setShowCreate(true)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 cursor-pointer"
                >
                  <Plus className="w-4 h-4" /> New tunnel
                </button>
              </div>
            </div>

            {overview && (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                {[
                  ['Online', `${overview.appsOnline} / ${overview.appsTotal}${overview.quotas && !auth.isAdmin ? ` (max ${overview.quotas.maxApps})` : ''}`],
                  ['Ports Used', `${overview.portsUsed}${overview.quotas && !auth.isAdmin ? ` / ${overview.quotas.maxPorts}` : ''}`],
                  ['HTTP Requests', String(overview.httpRequests)],
                  ['Traffic', `${formatBytes(overview.bytesIn + overview.bytesOut)}`],
                ].map(([k, v]) => (
                  <div key={k} className="rounded-xl bg-slate-900 border border-slate-800 p-4">
                    <div className="text-[11px] text-slate-400">{k}</div>
                    <div className="text-lg font-semibold text-white mt-1 font-mono">{v}</div>
                  </div>
                ))}
              </div>
            )}

            {apps.length === 0 ? (
              <div className="rounded-2xl bg-slate-900/60 border border-dashed border-slate-800 p-12 text-center space-y-3">
                <Waypoints className="w-8 h-8 text-slate-600 mx-auto" />
                <div className="text-sm font-medium text-white">No tunnels yet</div>
                <p className="text-xs text-slate-400">Create your first tunnel to get an automatic HTTPS URL and optional TCP/UDP ports.</p>
                <button
                  type="button"
                  onClick={() => setShowCreate(true)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 cursor-pointer"
                >
                  <Plus className="w-4 h-4" /> Create tunnel
                </button>
              </div>
            ) : (
              <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
                {apps.map(a => {
                  const s = sessionMap.get(a.id)
                  const primaryDomain = a.domains?.[0]
                  const nTCP = countRangePorts(a.tcpPorts)
                  const nUDP = countRangePorts(a.udpPorts)
                  return (
                    <div
                      key={a.id}
                      onClick={() => setSelectedId(a.id)}
                      className="rounded-2xl bg-slate-900 border border-slate-800 hover:border-slate-600 p-5 space-y-3 transition cursor-pointer"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-semibold text-white truncate">{a.name}</div>
                          <div className="text-[11px] font-mono text-slate-500">{a.id}</div>
                        </div>
                        <span
                          className={`shrink-0 text-[10px] font-semibold px-2 py-0.5 rounded-full border ${
                            a.disabled
                              ? 'bg-red-500/10 text-red-300 border-red-500/30'
                              : a.online
                                ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                                : 'bg-slate-800 text-slate-400 border-slate-700'
                          }`}
                        >
                          {a.disabled ? 'DISABLED' : a.online ? 'ONLINE' : 'OFFLINE'}
                        </span>
                      </div>

                      {primaryDomain && (
                        <a
                          href={`https://${primaryDomain.replace(/^\*\./, '')}`}
                          target="_blank"
                          rel="noreferrer"
                          onClick={e => e.stopPropagation()}
                          className="inline-flex items-center gap-1 text-xs font-mono text-emerald-300 hover:underline truncate max-w-full"
                        >
                          {primaryDomain}
                          <ExternalLink className="w-3 h-3 shrink-0" />
                        </a>
                      )}

                      <div className="flex flex-wrap gap-1.5 text-[11px] font-mono text-slate-300">
                        {nTCP > 0 && <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800">TCP: {nTCP}</span>}
                        {nUDP > 0 && <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-sky-300">UDP: {nUDP}</span>}
                        {nTCP === 0 && nUDP === 0 && <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-500">HTTP only</span>}
                      </div>

                      <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400 font-mono">
                        <span>{s ? `up ${formatUptime(s.uptimeSec)}` : 'disconnected'}</span>
                        <span>{s ? `${s.httpRequests} req · ${formatBytes(s.bytesIn + s.bytesOut)}` : 'manage →'}</span>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </>
        )}
      </main>

      {showCreate && (
        <CreateTunnelModal
          defaultDomain={auth.defaultDomain}
          isAdmin={!!auth.isAdmin}
          onClose={() => setShowCreate(false)}
          onCreated={() => void loadData()}
        />
      )}
    </div>
  )
}
