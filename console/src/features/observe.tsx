import { useEffect, useState } from 'react'
import { Activity, ScrollText, ShieldAlert, Timer } from 'lucide-react'
import { PageShell } from '@/components/page-shell'
import { KpiCard } from '@/components/kpi-card'
import { RequestFlowPanel } from '@/components/request-flow'
import { TimeStamp } from '@/components/time-stamp'
import { EmptyState, ErrorState, LoadingState } from '@/components/state-panel'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { api } from '@/lib/kripta'

type Monitor = {
  api: { status: string; uptimeSeconds: number }
  token: { ok: boolean; info?: { label: string } }
  payment: { ok: boolean }
  metrics: {
    operations: number
    errors: number
    rejections?: number
    errorRate: number
    rejectionRate?: number
    byOperation: { operation: string; count: number; errors: number; rejections?: number; avgMs: number; maxMs: number }[]
  }
}
type AuditRow = { timestamp: string; operation: string; keyLabel?: string; result: string }
type Trial = { empty?: boolean; passed?: boolean; passedCount?: number; failedCount?: number; steps?: { name: string; passed: boolean; milliseconds: number; detail: string }[] }

export function ObservePage() {
  const { lang, key } = useConsole()
  const [monitor, setMonitor] = useState<Monitor | null>(null)
  const [logs, setLogs] = useState<AuditRow[]>([])
  const [chain, setChain] = useState<boolean | null>(null)
  const [trial, setTrial] = useState<Trial | null>(null)
  const [q, setQ] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = () => {
    if (!key) return
    setLoading(true)
    const query = q ? `?q=${encodeURIComponent(q)}` : ''
    Promise.all([
      api<Monitor>('/v1/monitor'),
      api<AuditRow[]>('/v1/audit' + query),
      api<{ ok: boolean }>('/v1/audit/verify'),
      api<Trial>('/v1/trials/last'),
    ])
      .then(([m, rows, c, last]) => {
        setMonitor(m)
        setLogs(rows.slice().reverse().slice(0, 40))
        setChain(c.ok)
        setTrial(last)
        setError('')
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false))
  }

  useEffect(load, [key])

  const series = (monitor?.metrics.byOperation || []).map((o) => o.avgMs)

  return (
    <PageShell title='observe'>
      {loading && !monitor ? <LoadingState label={t(lang, 'loading')} /> : null}
      {error ? <ErrorState title={t(lang, 'error')} detail={error} /> : null}
      <div className='mb-4 grid gap-4 sm:grid-cols-2 xl:grid-cols-4'>
        <KpiCard title='API' value={monitor?.api.status || '—'} hint={`${Math.round(monitor?.api.uptimeSeconds || 0)}s`} icon={Activity} series={series} />
        <KpiCard title='SoftHSM' value={monitor?.token.ok ? monitor.token.info?.label || 'kripta' : t(lang, 'down')} hint='token' icon={Timer} series={series} />
        <KpiCard title={t(lang, 'errorRate')} value={`${((monitor?.metrics.errorRate || 0) * 100).toFixed(1)}%`} hint={`${monitor?.metrics.errors || 0} real errors`} icon={ShieldAlert} series={series} />
        <KpiCard title={t(lang, 'rejectionRate')} value={`${((monitor?.metrics.rejectionRate || 0) * 100).toFixed(1)}%`} hint={`${monitor?.metrics.rejections || 0} validation / negative tests`} icon={ScrollText} series={series} />
      </div>
      <div className='mb-4'>
        <RequestFlowPanel compact />
      </div>
      <Card className='mb-4'>
        <CardHeader>
          <CardTitle>{t(lang, 'opsTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          {(monitor?.metrics.byOperation || []).length === 0 ? (
            <EmptyState title={t(lang, 'empty')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Operation</TableHead>
                  <TableHead>Count</TableHead>
                  <TableHead>Errors</TableHead>
                  <TableHead>Rejects</TableHead>
                  <TableHead>Avg ms</TableHead>
                  <TableHead>Max ms</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {monitor?.metrics.byOperation.map((row) => (
                  <TableRow key={row.operation}>
                    <TableCell>{row.operation}</TableCell>
                    <TableCell>{row.count}</TableCell>
                    <TableCell>{row.errors}</TableCell>
                    <TableCell>{row.rejections ?? 0}</TableCell>
                    <TableCell>{row.avgMs.toFixed(1)}</TableCell>
                    <TableCell>{row.maxMs.toFixed(1)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
      <Card className='mb-4'>
        <CardHeader className='flex flex-row items-center justify-between'>
          <CardTitle>{t(lang, 'logsTitle')}</CardTitle>
          <Badge variant={chain ? 'secondary' : 'destructive'}>{chain ? t(lang, 'chainOk') : t(lang, 'chainBad')}</Badge>
        </CardHeader>
        <CardContent>
          <div className='mb-3 flex gap-2'>
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t(lang, 'search')} />
            <Button variant='outline' onClick={load}>
              {t(lang, 'apply')}
            </Button>
          </div>
          {logs.length === 0 ? (
            <EmptyState title={t(lang, 'emptyLogs')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Operation</TableHead>
                  <TableHead>Key</TableHead>
                  <TableHead>Result</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs.map((row, i) => (
                  <TableRow key={row.timestamp + i}>
                    <TableCell>
                      <TimeStamp value={row.timestamp} lang={lang} />
                    </TableCell>
                    <TableCell>{row.operation}</TableCell>
                    <TableCell>{row.keyLabel || '—'}</TableCell>
                    <TableCell>
                      <Badge variant={row.result === 'ok' ? 'secondary' : row.result === 'error' ? 'destructive' : 'outline'}>{row.result}</Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader className='flex flex-row items-center justify-between'>
          <CardTitle>{t(lang, 'trialsTitle')}</CardTitle>
          <Button
            disabled={!key || busy}
            onClick={async () => {
              setBusy(true)
              try {
                setTrial(await api<Trial>('/v1/trials/run', { method: 'POST' }))
              } catch (err) {
                setError((err as Error).message)
              } finally {
                setBusy(false)
              }
            }}
          >
            {t(lang, 'runTrials')}
          </Button>
        </CardHeader>
        <CardContent>
          {!trial || trial.empty ? (
            <EmptyState title={t(lang, 'noTrial')} />
          ) : (
            <>
              <p className='mb-2 text-sm'>
                <Badge variant={trial.passed ? 'secondary' : 'destructive'}>{trial.passed ? 'passed' : 'failed'}</Badge>{' '}
                {trial.passedCount} passed · {trial.failedCount} failed
              </p>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Step</TableHead>
                    <TableHead>Result</TableHead>
                    <TableHead>Time</TableHead>
                    <TableHead>Detail</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(trial.steps || []).map((step) => (
                    <TableRow key={step.name}>
                      <TableCell>{step.name}</TableCell>
                      <TableCell>{step.passed ? 'pass' : 'fail'}</TableCell>
                      <TableCell>{step.milliseconds.toFixed(1)} ms</TableCell>
                      <TableCell>{step.detail}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </>
          )}
        </CardContent>
      </Card>
    </PageShell>
  )
}
