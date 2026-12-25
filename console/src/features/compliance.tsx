import { useEffect, useState } from 'react'
import { CalendarClock, FileLock, Scale, Users } from 'lucide-react'
import { PageShell } from '@/components/page-shell'
import { AlgBadge } from '@/components/alg-badge'
import { EmptyState, ErrorState, LoadingState } from '@/components/state-panel'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { api, type KeyInfo } from '@/lib/kripta'

type Cbom = {
  bomFormat: string
  specVersion: string
  components: { name: string; cryptoProperties?: { algorithmProperties?: { primitive?: string; parameterSetIdentifier?: string; nistQuantumSecurityLevel?: number } } }[]
}
type Policy = { allowed: string[]; minRsaBits: number; defaultCryptoperiodDays: number; onePurposePerKey: boolean }

export function CompliancePage() {
  const { lang, key } = useConsole()
  const [cbom, setCbom] = useState<Cbom | null>(null)
  const [policy, setPolicy] = useState<Policy | null>(null)
  const [keys, setKeys] = useState<KeyInfo[]>([])
  const [dual, setDual] = useState('')
  const [label, setLabel] = useState('demo-aes')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const load = () => {
    if (!key) return
    setLoading(true)
    Promise.all([api<Cbom>('/v1/inventory/cbom'), api<Policy>('/v1/policy'), api<KeyInfo[]>('/v1/keys')])
      .then(([c, p, k]) => {
        setCbom(c)
        setPolicy(p)
        setKeys(k)
        setError('')
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false))
  }

  useEffect(load, [key])

  return (
    <PageShell title='compliance'>
      {loading ? <LoadingState label={t(lang, 'loading')} /> : null}
      {error ? <ErrorState title={t(lang, 'error')} detail={error} /> : null}
      <div className='grid gap-4 lg:grid-cols-2'>
        <Card>
          <CardHeader>
            <CardTitle className='flex items-center gap-2'>
              <FileLock className='size-4 text-primary' />
              CBOM
            </CardTitle>
          </CardHeader>
          <CardContent>
            {!cbom ? (
              <EmptyState title={t(lang, 'empty')} />
            ) : (
              <>
                <p className='mb-2 text-sm text-muted-foreground'>
                  {cbom.bomFormat} {cbom.specVersion} · {cbom.components.length} assets
                </p>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Primitive</TableHead>
                      <TableHead>NIST</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {cbom.components.map((row) => (
                      <TableRow key={row.name}>
                        <TableCell>{row.name}</TableCell>
                        <TableCell>{row.cryptoProperties?.algorithmProperties?.primitive || '—'}</TableCell>
                        <TableCell>{row.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel ?? '—'}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className='flex items-center gap-2'>
              <Scale className='size-4 text-primary' />
              {t(lang, 'policyTitle')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {policy ? (
              <>
                <p className='mb-3 text-sm text-muted-foreground'>
                  Minimum RSA {policy.minRsaBits} bits. Default cryptoperiod {policy.defaultCryptoperiodDays} days. One purpose per key:{' '}
                  {policy.onePurposePerKey ? 'yes' : 'no'}.
                </p>
                <div className='flex flex-wrap gap-2'>
                  {policy.allowed.map((alg) => (
                    <AlgBadge key={alg} algorithm={alg} />
                  ))}
                </div>
              </>
            ) : (
              <EmptyState title={t(lang, 'empty')} />
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className='flex items-center gap-2'>
              <CalendarClock className='size-4 text-primary' />
              {t(lang, 'periodTitle')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Label</TableHead>
                  <TableHead>Start</TableHead>
                  <TableHead>End</TableHead>
                  <TableHead>State</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {keys.map((item) => (
                  <TableRow key={item.label}>
                    <TableCell>{item.label}</TableCell>
                    <TableCell>{item.startDate || '—'}</TableCell>
                    <TableCell>{item.endDate || '—'}</TableCell>
                    <TableCell>
                      <Badge variant='outline'>{item.state}</Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className='flex items-center gap-2'>
              <Users className='size-4 text-primary' />
              {t(lang, 'dualTitle')}
            </CardTitle>
          </CardHeader>
          <CardContent className='space-y-3'>
            <Input value={label} onChange={(e) => setLabel(e.target.value)} />
            <Button
              disabled={!key}
              onClick={async () => {
                try {
                  const opened = await api<{ id: string }>('/v1/dual-control', {
                    method: 'POST',
                    body: JSON.stringify({ label, m: 2, n: 3 }),
                  })
                  await api('/v1/dual-control/' + opened.id + '/approve', { method: 'POST', body: JSON.stringify({ actor: 'alice' }) })
                  const done = await api<{ approvals: number; complete: boolean }>('/v1/dual-control/' + opened.id + '/approve', {
                    method: 'POST',
                    body: JSON.stringify({ actor: 'bob' }),
                  })
                  setDual(`approvals ${done.approvals} · complete ${String(done.complete)}`)
                } catch (err) {
                  setDual((err as Error).message)
                }
              }}
            >
              {t(lang, 'openDual')}
            </Button>
            {dual ? <p className='text-sm text-muted-foreground'>{dual}</p> : <EmptyState title={t(lang, 'empty')} hint='Open a 2-of-3 request to see the approval trail.' />}
          </CardContent>
        </Card>
      </div>
    </PageShell>
  )
}
