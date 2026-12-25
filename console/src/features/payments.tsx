import { useState } from 'react'
import { CreditCard, ShieldAlert } from 'lucide-react'
import { PageShell } from '@/components/page-shell'
import { ErrorState } from '@/components/state-panel'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { api } from '@/lib/kripta'

export function PaymentsPage() {
  const { lang, key } = useConsole()
  const [pan, setPan] = useState('4992739871649999')
  const [pin, setPin] = useState('1234')
  const [out, setOut] = useState('')
  const [error, setError] = useState('')

  const run = async (fn: () => Promise<string>) => {
    setError('')
    try {
      setOut(await fn())
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <PageShell title='payments'>
      <Alert className='mb-4'>
        <ShieldAlert />
        <AlertTitle>TEST/DEMO ONLY</AlertTitle>
        <AlertDescription>{t(lang, 'paymentWarn')}</AlertDescription>
      </Alert>
      <div className='grid gap-4 lg:grid-cols-2'>
        <Card>
          <CardHeader>
            <CardTitle className='flex items-center gap-2'>
              <CreditCard className='size-4 text-primary' />
              PayShieldSim
            </CardTitle>
          </CardHeader>
          <CardContent className='space-y-3'>
            <div>
              <Label>PAN (test)</Label>
              <Input value={pan} onChange={(e) => setPan(e.target.value)} />
            </div>
            <div>
              <Label>PIN (test)</Label>
              <Input value={pin} onChange={(e) => setPin(e.target.value)} />
            </div>
            <div className='flex flex-wrap gap-2'>
              <Button disabled={!key} variant='outline' onClick={() => run(async () => JSON.stringify(await api('/v1/payment/health'), null, 2))}>
                {t(lang, 'payHealth')}
              </Button>
              <Button
                disabled={!key}
                onClick={() =>
                  run(async () => {
                    const r = await api<{ verified: boolean }>('/v1/payment/cvv', {
                      method: 'POST',
                      body: JSON.stringify({ pan, expiry: '2912', serviceCode: '101' }),
                    })
                    return `CVV issued (TEST) · verified ${String(r.verified)}`
                  })
                }
              >
                CVV
              </Button>
              <Button
                disabled={!key}
                variant='outline'
                onClick={() =>
                  run(async () => {
                    await api('/v1/payment/pin-translate', { method: 'POST', body: JSON.stringify({ pin, pan }) })
                    return 'PIN block returned (TEST)'
                  })
                }
              >
                PIN translate
              </Button>
              <Button
                disabled={!key}
                variant='outline'
                onClick={() =>
                  run(async () => {
                    const r = await api<{ verified: boolean }>('/v1/payment/pvv', {
                      method: 'POST',
                      body: JSON.stringify({ pan, pin, pvki: 1 }),
                    })
                    return `PVV issued (TEST) · verified ${String(r.verified)}`
                  })
                }
              >
                PVV
              </Button>
              <Button
                disabled={!key}
                variant='outline'
                onClick={() =>
                  run(async () => {
                    const r = await api<{ warning: string; keyBlock: string }>('/v1/tr31/wrap', {
                      method: 'POST',
                      body: JSON.stringify({ kbpkLabel: 'demo-aes', keyLabel: 'demo-aes' }),
                    })
                    return `${r.warning} · ${r.keyBlock.slice(0, 28)}…`
                  })
                }
              >
                TR-31
              </Button>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Result</CardTitle>
          </CardHeader>
          <CardContent>
            {error ? <ErrorState title={t(lang, 'error')} detail={error} /> : null}
            {out ? <pre className='overflow-auto rounded-md bg-muted p-3 text-xs'>{out}</pre> : <p className='text-sm text-muted-foreground'>Run a TEST/DEMO payment check to fill this panel.</p>}
          </CardContent>
        </Card>
      </div>
    </PageShell>
  )
}
