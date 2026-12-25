import { useEffect, useState } from 'react'
import { KeyRound, Plus, RefreshCw, Shield, Trash2 } from 'lucide-react'
import { PageShell } from '@/components/page-shell'
import { AlgBadge } from '@/components/alg-badge'
import { KpiCard } from '@/components/kpi-card'
import { EmptyState, ErrorState, LoadingState } from '@/components/state-panel'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { api, familyOf, purposeOf, type KeyInfo } from '@/lib/kripta'

const algorithms = ['ML-DSA-65', 'ML-KEM-768', 'SLH-DSA-SHA2-128S', 'AES-256', 'ECDSA-P256', 'RSA-3072', 'X25519']

export function KeysPage() {
  const { lang, key } = useConsole()
  const [keys, setKeys] = useState<KeyInfo[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [label, setLabel] = useState('app-mldsa')
  const [algorithm, setAlgorithm] = useState('ML-DSA-65')
  const [out, setOut] = useState('')

  const load = () => {
    if (!key) return
    setLoading(true)
    api<KeyInfo[]>('/v1/keys')
      .then((rows) => {
        setKeys(rows)
        setError('')
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false))
  }

  useEffect(load, [key])

  const pqc = keys.filter((item) => familyOf(item.algorithm) === 'pqc').length
  const classic = keys.length - pqc
  const active = keys.filter((item) => item.state === 'active').length

  return (
    <PageShell title='keys'>
      <div className='mb-4 grid gap-4 sm:grid-cols-2 xl:grid-cols-4'>
        <KpiCard title={t(lang, 'totalKeys')} value={String(keys.length)} hint={t(lang, 'keysTitle')} icon={KeyRound} series={[classic, pqc, keys.length]} />
        <KpiCard title={t(lang, 'pqcKeys')} value={String(pqc)} hint={`${classic} ${t(lang, 'classicCount')}`} icon={Shield} series={[classic, pqc]} />
        <KpiCard title={t(lang, 'classicKeys')} value={String(classic)} hint='RSA · ECDSA · AES · X25519' icon={KeyRound} series={[pqc, classic]} />
        <KpiCard title={t(lang, 'activeKeys')} value={String(active)} hint={t(lang, 'periodTitle')} icon={RefreshCw} series={[active]} />
      </div>
      <div className='mb-4 flex flex-wrap gap-2'>
        <Button variant='outline' onClick={load} disabled={!key}>
          <RefreshCw className='size-4' />
          {t(lang, 'refresh')}
        </Button>
        <Button
          variant='outline'
          disabled={!key}
          onClick={async () => {
            await api('/v1/keys/cleanup', { method: 'POST' })
            load()
          }}
        >
          <Trash2 className='size-4' />
          {t(lang, 'cleanup')}
        </Button>
      </div>
      <Card className='mb-4'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2'>
            <Plus className='size-4 text-primary' />
            {t(lang, 'generate')}
          </CardTitle>
        </CardHeader>
        <CardContent className='grid gap-3 md:grid-cols-[1fr_1fr_auto]'>
          <div>
            <Label htmlFor='gen-label'>{t(lang, 'fieldLabel')}</Label>
            <Input id='gen-label' value={label} onChange={(e) => setLabel(e.target.value)} />
          </div>
          <div>
            <Label>{t(lang, 'fieldAlgorithm')}</Label>
            <Select value={algorithm} onValueChange={setAlgorithm}>
              <SelectTrigger className='w-full'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {algorithms.map((item) => (
                  <SelectItem key={item} value={item}>
                    {item}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className='flex items-end'>
            <Button
              disabled={!key}
              onClick={async () => {
                try {
                  const created = await api<KeyInfo>('/v1/keys', {
                    method: 'POST',
                    body: JSON.stringify({ label, algorithm }),
                  })
                  setOut(`${created.label} · ${created.algorithm}`)
                  load()
                } catch (err) {
                  setOut((err as Error).message)
                }
              }}
            >
              {t(lang, 'generate')}
            </Button>
          </div>
          {out ? <p className='text-sm text-muted-foreground md:col-span-3'>{out}</p> : null}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className='flex items-center gap-2'>
            <KeyRound className='size-4 text-primary' />
            {t(lang, 'keysTitle')}
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <LoadingState label={t(lang, 'loading')} /> : null}
          {error ? <ErrorState title={t(lang, 'error')} detail={error} /> : null}
          {!loading && !error && keys.length === 0 ? <EmptyState title={t(lang, 'emptyKeys')} /> : null}
          {keys.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t(lang, 'fieldLabel')}</TableHead>
                  <TableHead>{t(lang, 'fieldAlgorithm')}</TableHead>
                  <TableHead>{t(lang, 'purpose')}</TableHead>
                  <TableHead>{t(lang, 'state')}</TableHead>
                  <TableHead>KCV</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {keys.map((item) => (
                  <TableRow key={item.label}>
                    <TableCell className='font-medium'>{item.label}</TableCell>
                    <TableCell>
                      <AlgBadge algorithm={item.algorithm} />
                    </TableCell>
                    <TableCell>{purposeOf(item, lang)}</TableCell>
                    <TableCell>
                      <Badge variant={item.state === 'active' ? 'secondary' : 'outline'}>{item.state}</Badge>
                    </TableCell>
                    <TableCell>{item.checkValue || '—'}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : null}
        </CardContent>
      </Card>
      <Card className='mt-4'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2'>
            <Shield className='size-4 text-primary' />
            {t(lang, 'purposeTitle')}
          </CardTitle>
          <CardDescription>{t(lang, 'purposeLede')}</CardDescription>
        </CardHeader>
        <CardContent className='flex flex-wrap gap-2'>
          {keys.map((item) => (
            <Badge key={item.label} variant='outline' className='gap-2 py-1'>
              <AlgBadge algorithm={item.algorithm} />
              <span>{item.label}</span>
              <span className='text-muted-foreground'>{purposeOf(item, lang)}</span>
            </Badge>
          ))}
        </CardContent>
      </Card>
    </PageShell>
  )
}
