export interface PortRange {
  start: number
  end: number
}

export interface TLSRule {
  domain: string
  alpn: string
  mode?: 'terminate' | 'passthrough'
}

export interface AccessView {
  ipAllowlist?: string
  basicUser?: string
  hasBasicAuth?: boolean
  hasToken?: boolean
}

export interface TunnelApp {
  id: string
  ownerUserId?: string
  name: string
  domains?: string[]
  tcpPorts?: PortRange[]
  udpPorts?: PortRange[]
  tlsRoutes?: TLSRule[]
  access?: AccessView
  ephemeral?: boolean
  disabled?: boolean
  allowSelfDomains?: boolean
  allowSelfPorts?: boolean
  allowSpecificPorts?: boolean
  maxSelfPorts?: number
  online: boolean
  createdAt: number
  updatedAt: number
}

export interface SessionInfo {
  appId: string
  appName: string
  remoteAddr?: string
  connectedAt: number
  uptimeSec: number
  domains?: string[]
  tcpPorts?: number[]
  udpPorts?: number[]
  httpRequests: number
  tcpConns: number
  tlsConns?: number
  udpPackets: number
  tlsRoutes?: string[]
  bytesIn: number
  bytesOut: number
  lastError?: string
  lastErrorAt?: number
}

export interface User {
  id: string
  username: string
  email?: string
  role: 'admin' | 'user'
  maxApps: number
  maxPorts: number
  maxCustomDomains: number
  disabled: boolean
  createdAt: number
  updatedAt: number
  appsUsed?: number
  portsUsed?: number
}

export interface AuthState {
  authenticated: boolean
  dbEnabled: boolean
  setupRequired: boolean
  allowSignup: boolean
  defaultDomain: string
  panelHost: string
  version: string
  isAdmin?: boolean
  breakGlass?: boolean
  user?: User
}

export interface Overview {
  version: string
  panelHost: string
  defaultDomain: string
  connectUrl: string
  appsTotal: number
  appsOnline: number
  portsUsed: number
  customDomainsUsed: number
  httpRequests: number
  tcpConns: number
  tlsConns?: number
  udpPackets: number
  tlsRoutes?: string[]
  bytesIn: number
  bytesOut: number
  sessions?: SessionInfo[]
  quotas?: {
    maxApps: number
    maxPorts: number
    maxCustomDomains: number
  }
}

export interface APITokenRecord {
  id: string
  userId: string
  name: string
  prefix: string
  createdAt: number
  lastUsedAt: number
}

export interface InviteRecord {
  id: string
  label?: string
  maxUses: number
  uses: number
  maxApps?: number
  maxPorts?: number
  expiresAt: number
  createdBy?: string
  createdAt: number
}

export interface GatewaySettings {
  allowSignup: boolean
  defaultMaxApps: number
  defaultMaxPorts: number
  defaultMaxCustomDomains: number
  allowAnonShare?: boolean
  anonMaxGlobal?: number
  anonMaxTtlMinutes?: number
}

export interface IPv6PoolInfo {
  addresses: string[]
  primaryAddresses?: string[]
  provisionerEnabled: boolean
  releaseEnabled?: boolean
  bindings?: { appId: string; appName: string; proto: string; port: number; bindIP: string }[]
}

export interface AuditEvent {
  ts: number
  action: string
  actor: string
  appId?: string
  appName?: string
  remote?: string
  detail?: string
}

export interface GatewayInfo {
  version: string
  panelHost: string
  defaultDomain: string
  connectUrl: string
  uptimeSec: number
  appsTotal: number
  sessionsOnline: number
  firewallTcpPorts: string[]
  firewallUdpPorts: string[]
  usedTcpPorts: { appId: string; appName: string; start: number; end: number }[]
  usedUdpPorts: { appId: string; appName: string; start: number; end: number }[]
  freeTcpPorts: string[]
  freeUdpPorts: string[]
  suggestedTcpPort: number
  suggestedUdpPort: number
  warnings?: string[]
}
