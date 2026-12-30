import { useEffect, useState, type FormEvent } from 'react'
import { Check, Copy, ExternalLink, KeyRound, Plus, Trash2 } from 'lucide-react'
import { api, formatTime } from '../api'
import { ConfirmModal } from './ConfirmModal'
import type { APITokenRecord } from '../types'

export function KeysDocsView({ panelHost, defaultDomain, version }: { panelHost: string; defaultDomain?: string; version?: string }) {
  const [tokens, setTokens] = useState<APITokenRecord[]>([])
  const [name, setName] = useState('')
  const [createdToken, setCreatedToken] = useState('')
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)
  const [revokeTarget, setRevokeTarget] = useState<APITokenRecord | null>(null)
  const [revokeBusy, setRevokeBusy] = useState(false)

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
  const appDom = defaultDomain || 'example.com'

  return (
    <div className="space-y-6">
      <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-4 shadow-xs">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-emerald-600" />
          <h3 className="text-sm font-semibold text-slate-900">Personal API Tokens</h3>
        </div>
        <p className="text-xs text-slate-600">
          Use a personal token (<code className="text-slate-800 bg-slate-100 px-1 rounded">tg_pat_...</code>) from scripts or AI agents to manage only your tunnels within your quota.
        </p>

        <form onSubmit={create} className="flex flex-wrap gap-2">
          <input
            required
            value={name}
            onChange={e => setName(e.target.value)}
            placeholder="e.g. laptop-cli"
            className="flex-1 min-w-[200px] rounded-lg bg-white border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:outline-none focus:border-emerald-600"
          />
          <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer">
            <Plus className="w-4 h-4" /> Create token
          </button>
        </form>

        {error && <div className="rounded-lg bg-red-50 border border-red-200 px-3 py-2 text-xs text-red-700">{error}</div>}

        {createdToken && (
          <div className="rounded-xl bg-amber-50 border border-amber-200 p-3 space-y-2 text-xs">
            <div className="text-amber-800 font-medium">Copy this token now — it will not be shown again:</div>
            <div className="flex items-center gap-2">
              <code className="flex-1 bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-emerald-300 break-all">{createdToken}</code>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(createdToken)
                  setCopied(true)
                  setTimeout(() => setCopied(false), 1500)
                }}
                className="px-2.5 py-1.5 rounded bg-slate-900 text-white inline-flex items-center gap-1 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />} Copy
              </button>
            </div>
          </div>
        )}

        <div className="divide-y divide-slate-200 text-xs">
          {tokens.length === 0 ? (
            <div className="py-3 text-slate-400">No personal API tokens yet.</div>
          ) : tokens.map(t => (
            <div key={t.id} className="py-2.5 flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-slate-900">{t.name}</div>
                <div className="font-mono text-slate-500">{t.prefix} · created {formatTime(t.createdAt)} · last used {formatTime(t.lastUsedAt)}</div>
              </div>
              <button type="button" onClick={() => setRevokeTarget(t)} className="text-slate-400 hover:text-red-600 cursor-pointer p-1" aria-label="Revoke token">
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-2xl bg-white border border-slate-200 p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Docs &amp; Quick Start</h3>
            {version && (
              <span className="text-[11px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 border border-slate-200 font-mono">
                v{version}
              </span>
            )}
          </div>
          <div className="flex gap-3 text-xs">
            <a href="/llms.txt" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-emerald-700 hover:underline font-medium">
              /llms.txt <ExternalLink className="w-3 h-3" />
            </a>
            <a href="/openapi.json" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-emerald-700 hover:underline font-medium">
              /openapi.json <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
        <pre className="rounded-xl bg-slate-900 border border-slate-800 p-4 text-xs font-mono text-slate-100 overflow-x-auto">{`# Install tunnel-client pre-configured for this gateway (no --server needed!)
# Linux / macOS / Termux:
curl -fsSL ${base}/install.sh | sh
# Windows (PowerShell):
irm ${base}/install.ps1 | iex

# 0. Anonymous quick HTTPS tunnel (when enabled by admin; 1/IP, auto-deletes on Ctrl+C)
tunnel-client --3000

# 1. Recommended: zero-port HTTPS/TLS tunnel (add A + AAAA for custom domains)
curl -sS -X POST ${base}/api/apps \\
  -H "Authorization: Bearer tg_pat_..." \\
  -H "Content-Type: application/json" \\
  -d '{"name":"my-app"}'

# 2. Quick ephemeral HTTPS demo (auto-deletes on Ctrl+C)
tunnel-client share 3000 --server ${base} --token tg_pat_...

# 3. Prefer port 443 TLS SNI+ALPN over TCP/UDP ports (passthrough = E2E encrypted)
ssh -o ProxyCommand="tunnel-client connect --host ssh-app.${appDom} --alpn tg-tcp" user@ssh-app.${appDom}

# 4. Last resort only: auto-assign a non-standard TCP/UDP port
curl -sS -X POST ${base}/api/me/ports \\
  -H "X-Tunnel-App: <app-id>" \\
  -H "Authorization: Bearer <app-secret>" \\
  -H "Content-Type: application/json" \\
  -d '{"protocol":"tcp"}'`}</pre>
      </div>

      {revokeTarget && (
        <ConfirmModal
          title={`Revoke token "${revokeTarget.name}"?`}
          description={`Any scripts or CLI commands using ${revokeTarget.prefix} will immediately lose access.`}
          confirmLabel="Revoke token"
          tone="danger"
          busy={revokeBusy}
          onCancel={() => setRevokeTarget(null)}
          onConfirm={() => {
            setRevokeBusy(true)
            void revoke(revokeTarget.id)
              .finally(() => { setRevokeBusy(false); setRevokeTarget(null) })
          }}
        />
      )}
    </div>
  )
}
