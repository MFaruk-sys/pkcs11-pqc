import { useEffect, useState } from 'react'
import { Atom, Gauge, ShieldCheck, Sparkles } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { PageShell } from '@/components/page-shell'
import { AlgBadge } from '@/components/alg-badge'
import { Badge } from '@/components/ui/badge'
import { KpiCard } from '@/components/kpi-card'
import { ErrorState, LoadingState } from '@/components/state-panel'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { api, b64 } from '@/lib/kripta'

type Ready = {
  ready: boolean
  quantumVulnerable: string[]
  postQuantum: string[]
  timeline: { note: string; source: string; deprecateAfter: number; disallowAfter: number }
}
type Catalog = { source: string; rows: { algorithm: string; family: string; publicKey?: number; ciphertext?: number; signature?: number }[] }
type Measure = { samples: { algorithm: string; operation: string; latencyMs: number }[] }

export function PqcPage() {
  const { lang, key } = useConsole()
  const [ready, setReady] = useState<Ready | null>(null)
  const [catalog, setCatalog] = useState<Catalog | null>(null)
  const [measured, setMeasured] = useState<Measure | null>(null)
  const [out, setOut] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = () => {
    if (!key) return
    setLoading(true)
    Promise.all([api<Ready>('/v1/reports/pqc-readiness'), api<Catalog>('/v1/pqc/catalog')])
      .then(([r, c]) => {
        setReady(r)
        setCatalog(c)
        setError('')
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false))
  }

  useEffect(load, [key])

  const latency = Object.fromEntries((measured?.samples || []).map((s) => [s.algorithm, s]))
  const chart = (catalog?.rows || []).map((r) => ({
    name: r.algorithm.replace('SLH-DSA-SHA2-', 'SLH-'),
    size: r.signature || r.ciphertext || r.publicKey || 0,
  }))

  const run = async (kind: string) => {
    setBusy(true)
    setOut('')
    try {
      if (kind === 'kem') {
        const enc = await api<{ ciphertext: string }>('/v1/keys/demo-mlkem/encapsulate', { method: 'POST' })
        await api('/v1/keys/demo-mlkem/decapsulate', { method: 'POST', body: JSON.stringify({ ciphertext: enc.ciphertext }) })
        setOut('ML-KEM-768 encapsulate and decapsulate succeeded.')
      } else if (kind === 'hybrid') {
        const hy = await api<{ sharedSecretLabel: string }>('/v1/hybrid/encapsulate', {
          method: 'POST',
          body: JSON.stringify({ mlKemLabel: 'demo-mlkem', x25519Label: 'demo-x25519', peerLabel: 'peer-' + Date.now() }),
        })
        setOut('Hybrid secret ' + hy.sharedSecretLabel)
      } else {
        const label = kind === 'slh' ? 'demo-slh' : 'demo-mldsa'
        const data = b64('pqc-console')
        const signed = await api<{ signature: string }>('/v1/keys/' + label + '/sign', { method: 'POST', body: JSON.stringify({ data }) })
        const verified = await api<{ valid: boolean }>('/v1/keys/' + label + '/verify', {
          method: 'POST',
          body: JSON.stringify({ data, signature: signed.signature }),
        })
        setOut(label + ' verify: ' + (verified.valid ? 'valid' : 'invalid'))
      }
      await api('/v1/keys/cleanup', { method: 'POST' })
    } catch (err) {
      setOut((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <PageShell title='pqc'>
      {loading ? <LoadingState label={t(lang, 'loading')} /> : null}
      {error ? <ErrorState title={t(lang, 'error')} detail={error} /> : null}
      <div className='mb-4 grid gap-4 sm:grid-cols-3'>
        <KpiCard title={t(lang, 'readyTitle')} value={ready ? (ready.ready ? t(lang, 'ready') : t(lang, 'hybrid')) : '—'} hint={ready?.timeline.source || ''} icon={ShieldCheck} series={[ready?.postQuantum.length || 0, ready?.quantumVulnerable.length || 0]} />
        <KpiCard title={t(lang, 'vulnerable')} value={String(ready?.quantumVulnerable.length ?? '—')} hint='RSA · ECDSA' icon={Gauge} series={[ready?.quantumVulnerable.length || 0]} />
        <KpiCard title={t(lang, 'postQuantum')} value={String(ready?.postQuantum.length ?? '—')} hint='ML-KEM · ML-DSA · SLH-DSA' icon={Atom} series={[ready?.postQuantum.length || 0]} />
      </div>
      <Card className='mb-4'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2'>
            <Sparkles className='size-4 text-primary' />
            {t(lang, 'readyTitle')}
          </CardTitle>
          <CardDescription>{ready?.timeline.note}</CardDescription>
        </CardHeader>
        <CardContent className='flex flex-wrap gap-2'>
          {(ready?.postQuantum || []).map((label) => (
            <Badge key={label} variant='outline' className='border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300'>
              {label}
            </Badge>
          ))}
          {(ready?.quantumVulnerable || []).map((label) => (
            <Badge key={label} variant='outline' className='border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'>
              {label}
            </Badge>
          ))}
        </CardContent>
      </Card>
      <Card className='mb-4'>
        <CardHeader className='flex flex-row items-center justify-between'>
          <div>
            <CardTitle>{t(lang, 'compareTitle')}</CardTitle>
            <CardDescription>{t(lang, 'compareLede')}</CardDescription>
          </div>
          <Button
            onClick={async () => {
              setBusy(true)
              try {
                setMeasured(await api<Measure>('/v1/pqc/measure', { method: 'POST' }))
              } catch (err) {
                setError((err as Error).message)
              } finally {
                setBusy(false)
              }
            }}
            disabled={!key || busy}
          >
            {t(lang, 'measure')}
          </Button>
        </CardHeader>
        <CardContent>
          <div className='mb-4 h-52'>
            <ResponsiveContainer width='100%' height='100%'>
              <BarChart data={chart}>
                <CartesianGrid strokeDasharray='3 3' />
                <XAxis dataKey='name' tick={{ fontSize: 10 }} interval={0} angle={-25} textAnchor='end' height={50} />
                <YAxis />
                <Tooltip />
                <Bar dataKey='size' fill='var(--primary)' radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Algorithm</TableHead>
                <TableHead>Family</TableHead>
                <TableHead>Public key</TableHead>
                <TableHead>Ciphertext</TableHead>
                <TableHead>Signature</TableHead>
                <TableHead>Latency</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(catalog?.rows || []).map((row) => (
                <TableRow key={row.algorithm}>
                  <TableCell>
                    <AlgBadge algorithm={row.algorithm} />
                  </TableCell>
                  <TableCell>{row.family}</TableCell>
                  <TableCell>{row.publicKey ?? '—'} B</TableCell>
                  <TableCell>{row.ciphertext == null ? '—' : row.ciphertext + ' B'}</TableCell>
                  <TableCell>{row.signature == null ? '—' : row.signature + ' B'}</TableCell>
                  <TableCell>
                    {latency[row.algorithm]
                      ? `${latency[row.algorithm].latencyMs.toFixed(1)} ms · ${latency[row.algorithm].operation}`
                      : '—'}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <p className='mt-2 text-xs text-muted-foreground'>{catalog?.source}</p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Live PQC operations</CardTitle>
        </CardHeader>
        <CardContent className='flex flex-wrap gap-2'>
          <Button variant='outline' disabled={!key || busy} onClick={() => void run('kem')}>
            ML-KEM-768
          </Button>
          <Button variant='outline' disabled={!key || busy} onClick={() => void run('mldsa')}>
            ML-DSA-65
          </Button>
          <Button variant='outline' disabled={!key || busy} onClick={() => void run('slh')}>
            SLH-DSA
          </Button>
          <Button variant='outline' disabled={!key || busy} onClick={() => void run('hybrid')}>
            Hybrid
          </Button>
          {out ? <p className='w-full text-sm text-muted-foreground'>{out}</p> : null}
        </CardContent>
      </Card>
    </PageShell>
  )
}
