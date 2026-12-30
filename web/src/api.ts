export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set('X-Requested-With', 'tunnel-gate')
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  const res = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
  })
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = { error: text }
    }
  }
  if (!res.ok) {
    const errMsg =
      data && typeof data === 'object' && 'error' in data && typeof (data as { error: unknown }).error === 'string'
        ? (data as { error: string }).error
        : `HTTP ${res.status}`
    throw new Error(errMsg)
  }
  return data as T
}

export function formatBytes(n: number): string {
  if (!n || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 10 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`
}

export function formatUptime(sec: number): string {
  if (sec < 60) return `${sec}s`
  const m = Math.floor(sec / 60)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  if (h < 48) return `${h}h ${m % 60}m`
  const d = Math.floor(h / 24)
  return `${d}d ${h % 24}h`
}

export function formatTime(ts: number): string {
  if (!ts) return '—'
  return new Date(ts * 1000).toLocaleString()
}

export function sanitizeNamePreview(raw: string): string {
  return raw
    .toLowerCase()
    .trim()
    .replace(/[\s_.]+/g, '-')
    .replace(/[^a-z0-9-]+/g, '')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
}

export function expandPorts(ranges?: { start: number; end: number }[]): { label: string; port: number; single: boolean }[] {
  if (!ranges || ranges.length === 0) return []
  const out: { label: string; port: number; single: boolean }[] = []
  for (const r of ranges) {
    if (r.start === r.end) {
      out.push({ label: String(r.start), port: r.start, single: true })
    } else {
      out.push({ label: `${r.start}-${r.end}`, port: r.start, single: false })
    }
  }
  return out
}

export function countRangePorts(ranges?: { start: number; end: number }[]): number {
  if (!ranges) return 0
  return ranges.reduce((acc, r) => acc + Math.max(0, r.end - r.start + 1), 0)
}
