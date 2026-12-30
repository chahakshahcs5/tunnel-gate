import { useState, type FormEvent } from 'react'
import { ArrowRight, Lock, ShieldCheck, Waypoints } from 'lucide-react'
import { api } from '../api'
import { ThemeToggle } from './ThemeToggle'
import type { AuthState } from '../types'

interface Props {
  auth: AuthState
  onAuthenticated: () => void
}

export function AuthView({ auth, onAuthenticated }: Props) {
  const [mode, setMode] = useState<'login' | 'signup' | 'setup'>(auth.setupRequired ? 'setup' : 'login')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      if (mode === 'setup') {
        await api('/api/auth/setup', {
          method: 'POST',
          body: JSON.stringify({ username, email, password }),
        })
      } else if (mode === 'signup') {
        await api('/api/auth/signup', {
          method: 'POST',
          body: JSON.stringify({ username, email, password, inviteCode }),
        })
      } else {
        await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ username, password }),
        })
      }
      onAuthenticated()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      <header className="border-b border-slate-200 bg-white px-6 py-4 flex items-center justify-between">
        <div className="max-w-6xl w-full mx-auto flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-emerald-600 flex items-center justify-center text-white shadow-xs">
              <Waypoints className="w-4 h-4" />
            </div>
            <span className="font-semibold tracking-tight text-slate-900 text-base">TunnelGate</span>
            <span className="text-[11px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 border border-slate-200 font-mono">v{auth.version}</span>
          </div>
          <div className="flex items-center gap-4 text-sm text-slate-600">
            <a href="/llms.txt" target="_blank" rel="noreferrer" className="hover:text-slate-900 transition">Docs / llms.txt</a>
            <a href="/openapi.json" target="_blank" rel="noreferrer" className="hover:text-slate-900 transition">OpenAPI</a>
            <ThemeToggle />
          </div>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-4xl grid md:grid-cols-2 gap-10 items-center">
          <div className="space-y-6">
            <div className="inline-flex items-center gap-2 text-xs font-medium px-3 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
              <ShieldCheck className="w-3.5 h-3.5" />
              Self-hosted HTTPS, TCP &amp; UDP tunnels
            </div>
            <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 leading-tight">
              Expose local apps without opening router ports.
            </h1>
            <p className="text-slate-600 leading-relaxed">
              Every tunnel gets its own wildcard HTTPS subdomain under{' '}
              <code className="text-slate-800 bg-white px-1.5 py-0.5 rounded border border-slate-200 text-sm">
                *.{auth.defaultDomain || 'example.com'}
              </code>
              , optional custom domains with automatic TLS, zero-port TLS SNI/ALPN routing on <code className="text-slate-800 bg-white px-1 py-0.5 rounded border border-slate-200 text-sm">:443</code>, and auto-assigned TCP/UDP ports.
            </p>
            <div className="grid grid-cols-3 gap-3 pt-2">
              {[
                ['HTTPS / WS', 'Unlimited Host routes on :443'],
                ['TLS ALPN', 'Zero-port DB & SSH on :443'],
                ['1-Line CLI', 'Zero inbound firewall rules'],
              ].map(([k, v]) => (
                <div key={k} className="rounded-xl bg-white border border-slate-200 p-3 shadow-xs">
                  <div className="text-sm font-semibold text-slate-900">{k}</div>
                  <div className="text-xs text-slate-500 mt-1">{v}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl bg-white border border-slate-200 p-6 shadow-sm">
            <div className="flex items-center justify-between mb-5">
              <div>
                <h2 className="text-lg font-semibold text-slate-900">
                  {mode === 'setup' ? 'Create admin account' : mode === 'signup' ? 'Create account' : 'Sign in'}
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  {mode === 'setup'
                    ? 'First-time setup adopts existing gateway tunnels.'
                    : mode === 'signup'
                      ? auth.allowSignup
                        ? 'Open registration is enabled.'
                        : 'Registration requires an invite code.'
                      : 'Sign in to manage your TunnelGate tunnels.'}
                </p>
              </div>
              <Lock className="w-4 h-4 text-slate-400" />
            </div>

            {!auth.setupRequired && (
              <div className="grid grid-cols-2 bg-slate-100 p-1 rounded-lg border border-slate-200 mb-5 text-sm">
                <button
                  type="button"
                  onClick={() => { setMode('login'); setError('') }}
                  className={`py-1.5 rounded-md font-medium transition cursor-pointer ${mode === 'login' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-500 hover:text-slate-900'}`}
                >
                  Sign in
                </button>
                <button
                  type="button"
                  onClick={() => { setMode('signup'); setError('') }}
                  className={`py-1.5 rounded-md font-medium transition cursor-pointer ${mode === 'signup' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-500 hover:text-slate-900'}`}
                >
                  Sign up
                </button>
              </div>
            )}

            <form onSubmit={submit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  {mode === 'login' ? 'Username or email' : 'Username'}
                </label>
                <input
                  required
                  value={username}
                  onChange={e => setUsername(e.target.value)}
                  placeholder={mode === 'setup' ? 'admin' : 'alice'}
                  autoComplete="username"
                  className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600 focus:ring-2 focus:ring-emerald-600/15"
                />
              </div>

              {mode !== 'login' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">Email (optional)</label>
                  <input
                    type="email"
                    value={email}
                    onChange={e => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600 focus:ring-2 focus:ring-emerald-600/15"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Password</label>
                <input
                  required
                  type="password"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="••••••••"
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600 focus:ring-2 focus:ring-emerald-600/15"
                />
              </div>

              {mode === 'signup' && !auth.allowSignup && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">Invite code</label>
                  <input
                    required
                    value={inviteCode}
                    onChange={e => setInviteCode(e.target.value)}
                    placeholder="tg_inv_..."
                    className="w-full rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600 focus:ring-2 focus:ring-emerald-600/15"
                  />
                </div>
              )}

              {error && (
                <div className="rounded-lg bg-red-50 border border-red-200 px-3 py-2 text-xs text-red-700">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full flex items-center justify-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white font-semibold py-2.5 text-sm transition cursor-pointer shadow-xs"
              >
                {busy ? 'Working...' : mode === 'setup' ? 'Complete setup' : mode === 'signup' ? 'Create account' : 'Sign in'}
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          </div>
        </div>
      </main>
    </div>
  )
}
