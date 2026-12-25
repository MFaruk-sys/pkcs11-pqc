export type Lang = 'en' | 'tr'

export type FlowEvent = {
  id: string
  operation: string
  algorithm: string | null
  family: string
  phase: string
  target: string
  latencyMs: number | null
  result: string | null
}

export type KeyInfo = {
  label: string
  algorithm: string
  state: string
  startDate?: string | null
  endDate?: string | null
  checkValue?: string | null
  canSign?: boolean
  canVerify?: boolean
  canEncrypt?: boolean
  canDecrypt?: boolean
  canEncapsulate?: boolean
  canDecapsulate?: boolean
}

export const quietOps = new Set([
  'list',
  'metrics',
  'monitor',
  'audit-list',
  'audit-verify',
  'token',
  'pqc-catalog',
  'pqc-report',
  'pqc-measure',
  'cbom',
  'trials-last',
  'policy',
  'cleanup',
  'get',
  'kcv',
])

export function familyOf(algorithm?: string | null) {
  if (!algorithm) return 'classic'
  return algorithm.startsWith('ML-') || algorithm.startsWith('SLH-') ? 'pqc' : 'classic'
}

export function purposeOf(key: KeyInfo, lang: Lang) {
  if (key.canEncapsulate || key.canDecapsulate) return 'KEM'
  if (key.canSign || key.canVerify) return lang === 'tr' ? 'imza' : 'sign'
  if (key.canEncrypt || key.canDecrypt) return lang === 'tr' ? 'şifreleme' : 'encrypt'
  if (key.algorithm === 'X25519') return 'derive'
  return '—'
}

export function b64(text: string) {
  return btoa(unescape(encodeURIComponent(text)))
}

export function reducedMotion() {
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

export function apiKey() {
  return sessionStorage.getItem('kripta-api') || ''
}

export function setApiKey(value: string) {
  sessionStorage.setItem('kripta-api', value)
}

export async function api<T = unknown>(path: string, opts: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      'X-Api-Key': apiKey(),
      ...(opts.headers || {}),
    },
  })
  const text = await res.text()
  let body: { error?: string } | T | null = null
  try {
    body = text ? (JSON.parse(text) as T) : null
  } catch {
    body = { error: text }
  }
  if (!res.ok) {
    const message = body && typeof body === 'object' && 'error' in body ? body.error : null
    throw new Error(message || `HTTP ${res.status}`)
  }
  return body as T
}
