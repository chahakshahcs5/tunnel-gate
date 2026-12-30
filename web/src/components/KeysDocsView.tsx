import { useEffect, useState, type FormEvent } from 'react'
import { Check, Copy, ExternalLink, KeyRound, Plus, Trash2 } from 'lucide-react'
import { api, formatTime } from '../api'
import type { APITokenRecord } from '../types'

export function KeysDocsView({ panelHost }: { panelHost: string }) {
  const [tokens, setTokens] = useState<APITokenRecord[]>([])
  const [name, setName] = useState('')
  const [createdToken, setCreatedToken] = useState('')
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  async function load() {
    try {
      const r = await api<{ tokens: APITokenRecord[] }>('/api/tokens')
      setTokens(r.tokens || [])
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load tokens')
    }
  }

  useEffect(() => {
    void load()
  }, [])

  async function create(e: FormEvent) {
    e.preventDefault()
    setError('')
    try {
      const r = await api<{ token: string }>('/api/tokens', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim() }),
      })
      setCreatedToken(r.token)
      setName('')
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create token')
    }
  }

  async function revoke(id: string) {
    try {
      await api(`/api/tokens/${id}`, { method: 'DELETE' })
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke token')
    }
  }

  const base = panelHost ? `https://${panelHost}` : window.location.origin

  return (
    <div className="space-y-6">
      <div className="rounded-2xl bg-slate-900 border border-slate-800 p-5 space-y-4">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-emerald-400" />
          <h3 className="text-sm font-semibold text-white">Personal API Tokens</h3>
        </div>
        <p className="text-xs text-slate-400">
          Use a personal token (<code className="text-slate-200">tg_pat_...</code>) from scripts or AI agents to manage only your tunnels within your quota.
        </p>

        <form onSubmit={create} className="flex flex-wrap gap-2">
          <input
            required
            value={name}
            onChange={e => setName(e.target.value)}
            placeholder="e.g. laptop-cli"
            className="flex-1 min-w-[200px] rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
          />
          <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-semibold rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 cursor-pointer">
            <Plus className="w-4 h-4" /> Create token
          </button>
        </form>

        {error && <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3 py-2 text-xs text-red-300">{error}</div>}

        {createdToken && (
          <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-3 space-y-2 text-xs">
            <div className="text-amber-200">Copy this token now — it will not be shown again:</div>
            <div className="flex items-center gap-2">
              <code className="flex-1 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-emerald-300 break-all">{createdToken}</code>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(createdToken)
                  setCopied(true)
                  setTimeout(() => setCopied(false), 1500)
                }}
                className="px-2.5 py-1.5 rounded bg-slate-800 text-white inline-flex items-center gap-1 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />} Copy
              </button>
            </div>
          </div>
        )}

        <div className="divide-y divide-slate-800 text-xs">
          {tokens.length === 0 ? (
            <div className="py-3 text-slate-500">No personal API tokens yet.</div>
          ) : tokens.map(t => (
            <div key={t.id} className="py-2.5 flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-white">{t.name}</div>
                <div className="font-mono text-slate-400">{t.prefix} · created {formatTime(t.createdAt)} · last used {formatTime(t.lastUsedAt)}</div>
              </div>
              <button type="button" onClick={() => void revoke(t.id)} className="text-slate-400 hover:text-red-400 cursor-pointer p-1">
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-2xl bg-slate-900 border border-slate-800 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">Docs &amp; Quick Start</h3>
          <div className="flex gap-3 text-xs">
            <a href="/llms.txt" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-emerald-400 hover:underline">
              /llms.txt <ExternalLink className="w-3 h-3" />
            </a>
            <a href="/openapi.json" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-emerald-400 hover:underline">
              /openapi.json <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
        <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs font-mono text-slate-200 overflow-x-auto">{`# Create a tunnel using your personal API token
curl -sS -X POST ${base}/api/apps \\
  -H "Authorization: Bearer tg_pat_..." \\
  -H "Content-Type: application/json" \\
  -d '{"name":"my-app","allocateTcp":1}'

# Auto-assign another non-standard port later
curl -sS -X POST ${base}/api/me/ports \\
  -H "X-Tunnel-App: <app-id>" \\
  -H "Authorization: Bearer <app-secret>" \\
  -H "Content-Type: application/json" \\
  -d '{"protocol":"tcp"}'`}</pre>
      </div>
    </div>
  )
}
