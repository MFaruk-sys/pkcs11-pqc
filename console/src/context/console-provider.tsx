import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { api, apiKey, b64, reducedMotion, setApiKey, type FlowEvent, type Lang } from '@/lib/kripta'

type FeedItem = FlowEvent & { at: number }

type ConsoleState = {
  lang: Lang
  setLang: (lang: Lang) => void
  key: string
  saveKey: (value: string) => void
  feed: FeedItem[]
  pulses: Record<string, number>
  active: FlowEvent | null
  demoRunning: boolean
  runDemo: () => Promise<void>
}

const ConsoleContext = createContext<ConsoleState | null>(null)

export function ConsoleProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => (localStorage.getItem('kripta-lang') as Lang) || 'en')
  const [key, setKey] = useState(() => apiKey())
  const [feed, setFeed] = useState<FeedItem[]>([])
  const [pulses, setPulses] = useState<Record<string, number>>({})
  const [active, setActive] = useState<FlowEvent | null>(null)
  const [demoRunning, setDemoRunning] = useState(false)
  const abortRef = useRef<AbortController | null>(null)

  const setLang = (next: Lang) => {
    localStorage.setItem('kripta-lang', next)
    document.documentElement.lang = next
    setLangState(next)
  }

  const saveKey = (value: string) => {
    setApiKey(value)
    setKey(value)
  }

  const pulse = (node: string) => {
    setPulses((prev) => ({ ...prev, [node]: Date.now() }))
  }

  const onFlow = useCallback((ev: FlowEvent) => {
    if (ev.phase === 'start') {
      setActive(ev)
      pulse('client')
      window.setTimeout(() => pulse('api'), reducedMotion() ? 0 : 450)
      if (ev.family === 'payment') {
        window.setTimeout(() => pulse('payshield'), reducedMotion() ? 0 : 1100)
      } else {
        window.setTimeout(() => pulse('pkcs11'), reducedMotion() ? 0 : 900)
        window.setTimeout(() => pulse('softhsm'), reducedMotion() ? 0 : 1350)
      }
    }
    if (ev.phase === 'done') {
      setFeed((prev) => [{ ...ev, at: Date.now() }, ...prev].slice(0, 12))
      pulse(ev.family === 'payment' ? 'payshield' : 'softhsm')
      window.setTimeout(() => setActive((cur) => (cur?.id === ev.id ? null : cur)), reducedMotion() ? 200 : 1400)
    }
  }, [])

  useEffect(() => {
    document.documentElement.lang = lang
  }, [lang])

  useEffect(() => {
    if (!key) return
    abortRef.current?.abort()
    const abort = new AbortController()
    abortRef.current = abort
    ;(async () => {
      try {
        const res = await fetch('/v1/events', {
          headers: { 'X-Api-Key': key },
          signal: abort.signal,
        })
        if (!res.ok || !res.body) return
        const reader = res.body.getReader()
        const decoder = new TextDecoder()
        let buf = ''
        while (true) {
          const { value, done } = await reader.read()
          if (done) break
          buf += decoder.decode(value, { stream: true })
          const parts = buf.split('\n\n')
          buf = parts.pop() || ''
          for (const part of parts) {
            const line = part.split('\n').find((l) => l.startsWith('data: '))
            if (!line) continue
            try {
              onFlow(JSON.parse(line.slice(6)) as FlowEvent)
            } catch {
              /* ignore malformed event */
            }
          }
        }
      } catch (err) {
        if ((err as Error).name !== 'AbortError') {
          window.setTimeout(() => setKey((cur) => cur), 1500)
        }
      }
    })()
    return () => abort.abort()
  }, [key, onFlow])

  const runDemo = async () => {
    if (!key || demoRunning) return
    const wait = (ms: number) => new Promise((r) => setTimeout(r, reducedMotion() ? 80 : ms))
    const data = b64('linkedin-demo')
    setDemoRunning(true)
    try {
      const enc = await api<{ ciphertext: string }>('/v1/keys/demo-mlkem/encapsulate', { method: 'POST' })
      await wait(1400)
      await api('/v1/keys/demo-mlkem/decapsulate', {
        method: 'POST',
        body: JSON.stringify({ ciphertext: enc.ciphertext }),
      })
      await wait(1400)
      const mldsa = await api<{ signature: string }>('/v1/keys/demo-mldsa/sign', {
        method: 'POST',
        body: JSON.stringify({ data }),
      })
      await wait(1400)
      await api('/v1/keys/demo-mldsa/verify', {
        method: 'POST',
        body: JSON.stringify({ data, signature: mldsa.signature }),
      })
      await wait(1400)
      await api('/v1/keys/demo-slh/sign', { method: 'POST', body: JSON.stringify({ data }) })
      await wait(1400)
      await api('/v1/hybrid/encapsulate', {
        method: 'POST',
        body: JSON.stringify({
          mlKemLabel: 'demo-mlkem',
          x25519Label: 'demo-x25519',
          peerLabel: 'peer-demo-' + Date.now(),
        }),
      })
      await wait(1400)
      await api('/v1/keys/demo-ecdsa/sign', { method: 'POST', body: JSON.stringify({ data }) })
      await wait(1400)
      await api('/v1/keys/demo-aes/encrypt', { method: 'POST', body: JSON.stringify({ data }) })
      await wait(1400)
      await api('/v1/payment/health')
      await api('/v1/keys/cleanup', { method: 'POST' })
    } finally {
      setDemoRunning(false)
    }
  }

  const value = useMemo(
    () => ({ lang, setLang, key, saveKey, feed, pulses, active, demoRunning, runDemo }),
    [lang, key, feed, pulses, active, demoRunning]
  )

  return <ConsoleContext value={value}>{children}</ConsoleContext>
}

export function useConsole() {
  const ctx = useContext(ConsoleContext)
  if (!ctx) throw new Error('useConsole must be used within ConsoleProvider')
  return ctx
}
