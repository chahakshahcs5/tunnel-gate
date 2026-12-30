import { useCallback, useEffect, useState } from 'react'
import { ExternalLink, KeyRound, LogOut, Plus, RefreshCw, Shield, Waypoints } from 'lucide-react'
import { api, countRangePorts, formatBytes, formatUptime } from './api'
import { AuthView } from './components/AuthView'
import { CreateTunnelModal } from './components/CreateTunnelModal'
import { TunnelDetail } from './components/TunnelDetail'
import { KeysDocsView } from './components/KeysDocsView'
import { AdminView } from './components/AdminView'
import { ThemeToggle } from './components/ThemeToggle'
import type { AuthState, Overview, SessionInfo, TunnelApp } from './types'

type Tab = 'tunnels' | 'keys' | 'admin'

interface AppRoute {
  tab: Tab
  selectedId: string | null
}

function parseRoute(pathname: string): AppRoute {
  const clean = pathname.replace(/\/+$/, '') || '/'
  if (clean === '/keys' || clean === '/api-docs') return { tab: 'keys', selectedId: null }
  if (clean === '/admin') return { tab: 'admin', selectedId: null }
  const m = clean.match(/^\/tunnels\/([^/]+)$/)
  if (m) return { tab: 'tunnels', selectedId: decodeURIComponent(m[1]) }
  return { tab: 'tunnels', selectedId: null }
}

function routeToPath(route: AppRoute): string {
  if (route.tab === 'keys') return '/keys'
  if (route.tab === 'admin') return '/admin'
  if (route.selectedId) return `/tunnels/${encodeURIComponent(route.selectedId)}`
  return '/'
}

export default function App() {
  const [auth, setAuth] = useState<AuthState | null>(null)
  const [route, setRoute] = useState<AppRoute>(() => parseRoute(window.location.pathname))
  const [apps, setApps] = useState<TunnelApp[]>([])
  const [appsLoaded, setAppsLoaded] = useState(false)
  const [overview, setOverview] = useState<Overview | null>(null)
  const [showCreate, setShowCreate] = useState(false)
  const [error, setError] = useState('')

  const tab = route.tab
  const selectedId = route.selectedId

  const navigate = useCallback((next: AppRoute, replace = false) => {
    const path = routeToPath(next)
    if (window.location.pathname !== path) {
      if (replace) window.history.replaceState(null, '', path)
      else window.history.pushState(null, '', path)
    }
    setRoute(next)
  }, [])

  useEffect(() => {
    const onPop = () => setRoute(parseRoute(window.location.pathname))
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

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
      setAppsLoaded(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load tunnels')
      setAppsLoaded(true)
    }
  }, [])

  useEffect(() => {
    void loadAuth()
  }, [loadAuth])

  useEffect(() => {
    if (!auth?.authenticated) return
    if (route.tab === 'admin' && !auth.isAdmin) {
      navigate({ tab: 'tunnels', selectedId: null }, true)
    }
  }, [auth?.authenticated, auth?.isAdmin, route.tab, navigate])

  useEffect(() => {
    if (!auth?.authenticated) return
    void loadData()
    const id = setInterval(() => void loadData(), 10000)
    return () => clearInterval(id)
  }, [auth?.authenticated, loadData])

  async function logout() {
    await api('/api/auth/logout', { method: 'POST' })
    setApps([])
    setAppsLoaded(false)
    setOverview(null)
    navigate({ tab: 'tunnels', selectedId: null }, true)
    await loadAuth()
  }

  if (!auth) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-slate-500 text-sm">
        Loading TunnelGate...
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
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <button
              type="button"
              onClick={() => navigate({ tab: 'tunnels', selectedId: null })}
              className="flex items-center gap-2.5 cursor-pointer"
            >
              <div className="w-7 h-7 rounded-lg bg-emerald-600 flex items-center justify-center text-white shadow-xs">
                <Waypoints className="w-4 h-4" />
              </div>
              <span className="font-semibold tracking-tight text-slate-900">TunnelGate</span>
              <span className="hidden sm:inline text-[11px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 border border-slate-200 font-mono">
                v{auth.version}
              </span>
            </button>

            <nav className="flex items-center gap-1 text-sm">
              <button
                type="button"
                onClick={() => navigate({ tab: 'tunnels', selectedId: null })}
                className={`px-3 py-1.5 rounded-lg font-medium transition cursor-pointer ${tab === 'tunnels' ? 'bg-slate-100 text-slate-900' : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'}`}
              >
                Tunnels
              </button>
              <button
                type="button"
                onClick={() => navigate({ tab: 'keys', selectedId: null })}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition cursor-pointer ${tab === 'keys' ? 'bg-slate-100 text-slate-900' : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'}`}
              >
                <KeyRound className="w-3.5 h-3.5" /> API &amp; Docs
              </button>
              {auth.isAdmin && (
                <button
                  type="button"
                  onClick={() => navigate({ tab: 'admin', selectedId: null })}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition cursor-pointer ${tab === 'admin' ? 'bg-slate-100 text-slate-900' : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'}`}
                >
                  <Shield className="w-3.5 h-3.5" /> Admin
                </button>
              )}
            </nav>
          </div>

          <div className="flex items-center gap-2.5 text-xs">
            <ThemeToggle />
            <span className="hidden sm:inline text-slate-600 font-medium">
              {auth.user?.username || 'admin'}
              {auth.isAdmin && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-700 font-semibold">admin</span>}
            </span>
            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" /> Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {error && <div className="rounded-xl bg-red-50 border border-red-200 px-4 py-2.5 text-xs text-red-700">{error}</div>}

        {tab === 'keys' ? (
          <KeysDocsView panelHost={auth.panelHost} defaultDomain={auth.defaultDomain} version={auth.version} />
        ) : tab === 'admin' && auth.isAdmin ? (
          <AdminView currentUserId={auth.user?.id} />
        ) : selectedId && !appsLoaded ? (
          <div className="rounded-2xl bg-white border border-slate-200 p-10 text-center text-xs text-slate-500">
            Loading tunnel...
          </div>
        ) : selectedId && !selectedApp ? (
          <div className="rounded-2xl bg-white border border-slate-200 p-10 text-center space-y-3">
            <div className="text-sm font-medium text-slate-900">Tunnel not found</div>
            <p className="text-xs text-slate-500 font-mono">{selectedId}</p>
            <button
              type="button"
              onClick={() => navigate({ tab: 'tunnels', selectedId: null }, true)}
              className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              Back to Tunnels
            </button>
          </div>
        ) : selectedApp ? (
          <TunnelDetail
            app={selectedApp}
            session={sessionMap.get(selectedApp.id)}
            isAdmin={!!auth.isAdmin}
            onBack={() => navigate({ tab: 'tunnels', selectedId: null })}
            onChanged={() => void loadData()}
          />
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-xl font-semibold text-slate-900">Tunnels</h1>
                <p className="text-xs text-slate-500 mt-0.5">
                  Default domain: <span className="font-mono text-slate-800">*.{auth.defaultDomain || 'not configured'}</span>
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void loadData()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> Refresh
                </button>
                <button
                  type="button"
                  onClick={() => setShowCreate(true)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer shadow-xs"
                >
                  <Plus className="w-4 h-4" /> New tunnel
                </button>
              </div>
            </div>

            {overview && (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                {[
                  ['Online', `${overview.appsOnline} / ${overview.appsTotal}${overview.quotas && !auth.isAdmin ? ` (max ${overview.quotas.maxApps < 0 ? '∞' : overview.quotas.maxApps})` : ''}`],
                  ['Ports Used', `${overview.portsUsed}${overview.quotas && !auth.isAdmin ? ` / ${overview.quotas.maxPorts}` : ''}`],
                  ['HTTP Requests', String(overview.httpRequests)],
                  ['Traffic', `${formatBytes(overview.bytesIn + overview.bytesOut)}`],
                ].map(([k, v]) => (
                  <div key={k} className="rounded-xl bg-white border border-slate-200 p-4 shadow-xs">
                    <div className="text-[11px] text-slate-500">{k}</div>
                    <div className="text-lg font-semibold text-slate-900 mt-1 font-mono">{v}</div>
                  </div>
                ))}
              </div>
            )}

            {apps.length === 0 ? (
              <div className="rounded-2xl bg-white border border-dashed border-slate-300 p-12 text-center space-y-3">
                <Waypoints className="w-8 h-8 text-slate-400 mx-auto" />
                <div className="text-sm font-medium text-slate-900">No tunnels yet</div>
                <p className="text-xs text-slate-500">Create your first tunnel to get an automatic HTTPS URL, TLS routes on :443, and optional TCP/UDP ports.</p>
                <button
                  type="button"
                  onClick={() => setShowCreate(true)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer"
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
                  const nTLS = (a.tlsRoutes || []).length
                  return (
                    <div
                      key={a.id}
                      onClick={() => navigate({ tab: 'tunnels', selectedId: a.id })}
                      className="rounded-2xl bg-white border border-slate-200 hover:border-emerald-400 hover:shadow-md p-5 space-y-3 transition cursor-pointer shadow-xs"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-semibold text-slate-900 truncate">{a.name}</div>
                          <div className="text-[11px] font-mono text-slate-400">{a.id}</div>
                        </div>
                        <span
                          className={`shrink-0 text-[10px] font-semibold px-2 py-0.5 rounded-full border ${
                            a.disabled
                              ? 'bg-red-50 text-red-700 border-red-200'
                              : a.online
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                : 'bg-slate-100 text-slate-500 border-slate-200'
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
                          className="inline-flex items-center gap-1 text-xs font-mono text-emerald-700 hover:underline truncate max-w-full"
                        >
                          {primaryDomain}
                          <ExternalLink className="w-3 h-3 shrink-0" />
                        </a>
                      )}

                      <div className="flex flex-wrap gap-1.5 text-[11px] font-mono text-slate-700">
                        {a.ephemeral && <span className="px-2 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-700">TEMP</span>}
                        {(a.access?.ipAllowlist || a.access?.hasBasicAuth || a.access?.hasToken) && (
                          <span className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700">GATED</span>
                        )}
                        {nTLS > 0 && <span className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700">TLS: {nTLS}</span>}
                        {nTCP > 0 && <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200">TCP: {nTCP}</span>}
                        {nUDP > 0 && <span className="px-2 py-0.5 rounded bg-sky-50 border border-sky-200 text-sky-700">UDP: {nUDP}</span>}
                        {nTLS === 0 && nTCP === 0 && nUDP === 0 && <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-500">HTTP only</span>}
                      </div>

                      <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 font-mono">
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

      <footer className="border-t border-slate-200 bg-white/80 py-3 px-4 sm:px-6 text-[11px] text-slate-500">
        <div className="max-w-6xl mx-auto flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono">TunnelGate v{auth.version}</span>
          <div className="flex items-center gap-4">
            <a href="/llms.txt" target="_blank" rel="noreferrer" className="hover:text-slate-900">/llms.txt</a>
            <a href="/openapi.json" target="_blank" rel="noreferrer" className="hover:text-slate-900">/openapi.json</a>
            <a href="/healthz" target="_blank" rel="noreferrer" className="hover:text-slate-900">/healthz</a>
          </div>
        </div>
      </footer>

      {showCreate && (
        <CreateTunnelModal
          defaultDomain={auth.defaultDomain}
          username={auth.user?.username}
          isAdmin={!!auth.isAdmin}
          onClose={() => setShowCreate(false)}
          onCreated={() => void loadData()}
        />
      )}
    </div>
  )
}
