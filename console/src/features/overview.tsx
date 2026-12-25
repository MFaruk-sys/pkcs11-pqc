import { useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Activity, KeyRound, Server, Shield, Sparkles } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { PageShell } from '@/components/page-shell'
import { KpiCard } from '@/components/kpi-card'
import { RequestFlowPanel } from '@/components/request-flow'
import { AlgBadge } from '@/components/alg-badge'
import { TimeStamp } from '@/components/time-stamp'
import { ErrorState, LoadingState } from '@/components/state-panel'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { api, familyOf, type KeyInfo } from '@/lib/kripta'

type Monitor = {
  api: { status: string; uptimeSeconds: number }
  token: { ok: boolean; info?: { label: string } }
  payment: { ok: boolean }
  metrics: { operations: number; errorRate: number; rejectionRate?: number }
}

type AuditRow = { timestamp: string; operation: string; keyLabel?: string; result: string }

export function OverviewPage() {
  const { lang, key, feed, runDemo, demoRunning } = useConsole()
  const [monitor, setMonitor] = useState<Monitor | null>(null)
  const [keys, setKeys] = useState<KeyInfo[]>([])
  const [recent, setRecent] = useState<AuditRow[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!key) return
    setLoading(true)
    Promise.all([
      api<Monitor>('/v1/monitor'),
      api<KeyInfo[]>('/v1/keys'),
      api<AuditRow[]>('/v1/audit?take=8'),
    ])
      .then(([m, k, a]) => {
        setMonitor(m)
        setKeys(k)
        setRecent(a.slice().reverse())
        setError('')
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false))
  }, [key, feed.length])

  const pqc = keys.filter((k) => familyOf(k.algorithm) === 'pqc').length
  const classic = keys.length - pqc
  const series = feed.map((f) => f.latencyMs || 0).reverse()
  const chart = [
    { name: 'PQC', keys: pqc },
    { name: 'Classic', keys: classic },
  ]

  return (
    <PageShell title='overview'>
      <Card className='mb-4 overflow-hidden border-primary/20 bg-gradient-to-br from-primary/15 via-card to-card py-6'>
        <CardHeader>
          <p className='text-xs font-medium tracking-wide text-primary uppercase'>{t(lang, 'heroKicker')}</p>
          <CardTitle className='text-3xl'>{t(lang, 'heroTitle')}</CardTitle>
          <CardDescription className='max-w-2xl text-base'>{t(lang, 'heroLede')}</CardDescription>
        </CardHeader>
        <CardContent className='flex flex-wrap items-center gap-2'>
          <AlgBadge algorithm='ML-KEM-768' />
          <AlgBadge algorithm='ML-DSA-65' />
          <AlgBadge algorithm='SLH-DSA-SHA2-128S' />
          <AlgBadge algorithm='ECDSA-P256' />
          <div className='ms-auto flex flex-wrap gap-2'>
            <Button asChild variant='outline'>
              <Link to='/pqc'>
                <Sparkles className='size-4' />
                {t(lang, 'openPqc')}
              </Link>
            </Button>
            <Button onClick={() => void runDemo()} disabled={!key || demoRunning}>
              {t(lang, 'demo')}
            </Button>
          </div>
        </CardContent>
      </Card>

      {loading && !monitor ? <LoadingState label={t(lang, 'loading')} /> : null}
      {error ? <ErrorState title={t(lang, 'error')} detail={error} /> : null}

      <div className='mb-4 grid gap-4 sm:grid-cols-2 xl:grid-cols-4'>
        <KpiCard title={t(lang, 'api')} value={monitor?.api.status || '—'} hint={`${Math.round(monitor?.api.uptimeSeconds || 0)}s`} icon={Server} series={series} />
        <KpiCard title={t(lang, 'token')} value={monitor?.token.ok ? monitor.token.info?.label || 'kripta' : t(lang, 'down')} hint='SoftHSM2' icon={KeyRound} series={series} />
        <KpiCard title={t(lang, 'pqcKeys')} value={String(pqc)} hint={`${classic} ${t(lang, 'classicCount')}`} icon={Shield} series={[classic, pqc]} />
        <KpiCard title={t(lang, 'pay')} value={monitor?.payment.ok ? t(lang, 'connected') : t(lang, 'down')} hint='TEST/DEMO' icon={Activity} series={series} />
      </div>

      <div className='mb-4'>
        <RequestFlowPanel />
      </div>

      <div className='grid gap-4 lg:grid-cols-2'>
        <Card>
          <CardHeader>
            <CardTitle className='flex items-center gap-2'>
              <Shield className='size-4 text-primary' />
              {t(lang, 'compareTitle')}
            </CardTitle>
            <CardDescription>{lang === 'tr' ? 'Tokendaki post-kuantum ve klasik anahtar sayıları.' : 'Post-quantum and classic key counts on this token.'}</CardDescription>
          </CardHeader>
          <CardContent className='h-56'>
            <ResponsiveContainer width='100%' height='100%'>
              <BarChart data={chart}>
                <CartesianGrid strokeDasharray='3 3' className='stroke-border' />
                <XAxis dataKey='name' />
                <YAxis allowDecimals={false} />
                <Tooltip />
                <Bar dataKey='keys' fill='var(--primary)' radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className='flex items-center gap-2'>
              <Activity className='size-4 text-primary' />
              {t(lang, 'recent')}
            </CardTitle>
          </CardHeader>
          <CardContent className='space-y-2'>
            {recent.length === 0 ? (
              <p className='text-sm text-muted-foreground'>{t(lang, 'emptyLogs')}</p>
            ) : (
              recent.map((row, i) => (
                <div key={row.timestamp + i} className='flex items-center justify-between gap-2 rounded-lg border px-3 py-2'>
                  <div>
                    <div className='text-sm font-medium'>{row.operation}</div>
                    <div className='text-xs text-muted-foreground'>{row.keyLabel || row.operation}</div>
                    <TimeStamp value={row.timestamp} lang={lang} />
                  </div>
                  <Badge variant={row.result === 'ok' ? 'secondary' : 'outline'}>{row.result}</Badge>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </PageShell>
  )
}
