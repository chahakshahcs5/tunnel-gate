import { useState, type FormEvent } from 'react'
import { ArrowRight, Lock, ShieldCheck, Waypoints } from 'lucide-react'
import { api } from '../api'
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
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800/80 px-6 py-4 flex items-center justify-between max-w-6xl w-full mx-auto">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <Waypoints className="w-4 h-4" />
          </div>
          <span className="font-semibold tracking-tight text-white">tunnel-gate</span>
          <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 font-mono">v{auth.version}</span>
        </div>
        <div className="flex items-center gap-4 text-sm text-slate-400">
          <a href="/llms.txt" target="_blank" rel="noreferrer" className="hover:text-white transition">Docs / llms.txt</a>
          <a href="/openapi.json" target="_blank" rel="noreferrer" className="hover:text-white transition">OpenAPI</a>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-4xl grid md:grid-cols-2 gap-10 items-center">
          <div className="space-y-6">
            <div className="inline-flex items-center gap-2 text-xs font-medium px-3 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <ShieldCheck className="w-3.5 h-3.5" />
              Self-hosted HTTPS, TCP &amp; UDP tunnels
            </div>
            <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-white leading-tight">
              Expose local apps without opening router ports.
            </h1>
            <p className="text-slate-400 leading-relaxed">
              Every tunnel gets its own wildcard HTTPS subdomain under{' '}
              <code className="text-slate-200 bg-slate-900 px-1.5 py-0.5 rounded border border-slate-800">
                *.{auth.defaultDomain || 'example.com'}
              </code>
              , optional custom domains with automatic TLS, and auto-assigned non-standardized TCP/UDP ports.
            </p>
            <div className="grid grid-cols-3 gap-3 pt-2">
              {[
                ['HTTPS / WS', 'Unlimited Host routes on :443'],
                ['TCP / UDP', 'Random non-standard ports'],
                ['1-Line CLI', 'Zero inbound firewall rules'],
              ].map(([k, v]) => (
                <div key={k} className="rounded-xl bg-slate-900/70 border border-slate-800 p-3">
                  <div className="text-sm font-medium text-white">{k}</div>
                  <div className="text-xs text-slate-400 mt-1">{v}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl bg-slate-900 border border-slate-800 p-6 shadow-2xl shadow-black/40">
            <div className="flex items-center justify-between mb-5">
              <div>
                <h2 className="text-lg font-semibold text-white">
                  {mode === 'setup' ? 'Create admin account' : mode === 'signup' ? 'Create account' : 'Sign in'}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  {mode === 'setup'
                    ? 'First-time setup adopts existing gateway tunnels.'
                    : mode === 'signup'
                      ? auth.allowSignup
                        ? 'Open registration is enabled.'
                        : 'Registration requires an invite code.'
                      : 'Sign in with your account to manage tunnels.'}
                </p>
              </div>
              <Lock className="w-4 h-4 text-slate-500" />
            </div>

            {!auth.setupRequired && (
              <div className="grid grid-cols-2 bg-slate-950 p-1 rounded-lg border border-slate-800 mb-5 text-sm">
                <button
                  type="button"
                  onClick={() => { setMode('login'); setError('') }}
                  className={`py-1.5 rounded-md font-medium transition ${mode === 'login' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'}`}
                >
                  Sign in
                </button>
                <button
                  type="button"
                  onClick={() => { setMode('signup'); setError('') }}
                  className={`py-1.5 rounded-md font-medium transition ${mode === 'signup' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'}`}
                >
                  Sign up
                </button>
              </div>
            )}

            <form onSubmit={submit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  {mode === 'login' ? 'Username or email' : 'Username'}
                </label>
                <input
                  required
                  value={username}
                  onChange={e => setUsername(e.target.value)}
                  placeholder={mode === 'setup' ? 'admin' : 'alice'}
                  autoComplete="username"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                />
              </div>

              {mode !== 'login' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Email (optional)</label>
                  <input
                    type="email"
                    value={email}
                    onChange={e => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
                <input
                  required
                  type="password"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="••••••••"
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                />
              </div>

              {mode === 'signup' && !auth.allowSignup && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Invite code</label>
                  <input
                    required
                    value={inviteCode}
                    onChange={e => setInviteCode(e.target.value)}
                    placeholder="tg_inv_..."
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm font-mono text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                  />
                </div>
              )}

              {error && (
                <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3 py-2 text-xs text-red-300">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full flex items-center justify-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-semibold py-2.5 text-sm transition cursor-pointer"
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
