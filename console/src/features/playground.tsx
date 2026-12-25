import { useState } from 'react'
import { Copy, FlaskConical, Play } from 'lucide-react'
import { PageShell } from '@/components/page-shell'
import { ErrorState } from '@/components/state-panel'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { api, b64 } from '@/lib/kripta'

type Field = { name: string; value: string }
type Fn = {
  id: string
  title: string
  method: string
  path: (f: Record<string, string>) => string
  body?: (f: Record<string, string>) => unknown
  fields: Field[]
}

const functions: Fn[] = [
  { id: 'sign', title: 'ML-DSA sign', method: 'POST', fields: [{ name: 'label', value: 'demo-mldsa' }, { name: 'text', value: 'hello' }], path: (f) => `/v1/keys/${f.label}/sign`, body: (f) => ({ data: b64(f.text) }) },
  { id: 'encap', title: 'ML-KEM encapsulate', method: 'POST', fields: [{ name: 'label', value: 'demo-mlkem' }], path: (f) => `/v1/keys/${f.label}/encapsulate` },
  { id: 'slh', title: 'SLH-DSA sign', method: 'POST', fields: [{ name: 'label', value: 'demo-slh' }, { name: 'text', value: 'hello' }], path: (f) => `/v1/keys/${f.label}/sign`, body: (f) => ({ data: b64(f.text) }) },
  { id: 'hybrid', title: 'Hybrid X25519 + ML-KEM', method: 'POST', fields: [{ name: 'mlKemLabel', value: 'demo-mlkem' }, { name: 'x25519Label', value: 'demo-x25519' }], path: () => '/v1/hybrid/encapsulate', body: (f) => ({ mlKemLabel: f.mlKemLabel, x25519Label: f.x25519Label, peerLabel: 'peer-' + Date.now() }) },
  { id: 'encrypt', title: 'Encrypt AES-GCM', method: 'POST', fields: [{ name: 'label', value: 'demo-aes' }, { name: 'text', value: 'hello' }], path: (f) => `/v1/keys/${f.label}/encrypt`, body: (f) => ({ data: b64(f.text) }) },
  { id: 'kcv', title: 'KCV', method: 'GET', fields: [{ name: 'label', value: 'demo-aes' }], path: (f) => `/v1/keys/${f.label}/kcv` },
  { id: 'gen', title: 'Generate key', method: 'POST', fields: [{ name: 'label', value: 'app-play' }, { name: 'algorithm', value: 'ML-DSA-65' }], path: () => '/v1/keys', body: (f) => ({ label: f.label, algorithm: f.algorithm }) },
]

function curlFor(fn: Fn, values: Record<string, string>) {
  const body = fn.body ? fn.body(values) : null
  const lines = [`curl -fsS ${fn.method === 'GET' ? '' : '-X ' + fn.method + ' '}-H "X-Api-Key: $KEY" -H "Content-Type: application/json" \\`]
  if (body) lines.push(`  -d '${JSON.stringify(body)}' \\`)
  lines.push(`  http://127.0.0.1:8080${fn.path(values)}`)
  return lines.join('\n')
}

export function PlaygroundPage() {
  const { lang, key } = useConsole()
  const [values, setValues] = useState<Record<string, Record<string, string>>>(() =>
    Object.fromEntries(functions.map((fn) => [fn.id, Object.fromEntries(fn.fields.map((f) => [f.name, f.value]))]))
  )
  const [out, setOut] = useState<Record<string, string>>({})
  const [err, setErr] = useState<Record<string, string>>({})

  return (
    <PageShell title='playground'>
      <p className='mb-4 text-sm text-muted-foreground'>{t(lang, 'playLede')}</p>
      <div className='grid gap-4 md:grid-cols-2'>
        {functions.map((fn) => (
          <Card key={fn.id}>
            <CardHeader className='flex flex-row items-center justify-between'>
              <CardTitle className='flex items-center gap-2 text-base'>
                <FlaskConical className='size-4 text-primary' />
                {fn.title}
              </CardTitle>
              <Badge variant='outline'>{fn.method}</Badge>
            </CardHeader>
            <CardContent className='space-y-2'>
              {fn.fields.map((field) => (
                <div key={field.name}>
                  <Label>
                    {field.name === 'text'
                      ? t(lang, 'fieldText')
                      : field.name === 'algorithm'
                        ? t(lang, 'fieldAlgorithm')
                        : field.name === 'mlKemLabel'
                          ? t(lang, 'mlkemLabel')
                          : field.name === 'x25519Label'
                            ? t(lang, 'x25519Label')
                            : t(lang, 'fieldLabel')}
                  </Label>
                  <Input
                    value={values[fn.id][field.name]}
                    onChange={(e) =>
                      setValues((prev) => ({ ...prev, [fn.id]: { ...prev[fn.id], [field.name]: e.target.value } }))
                    }
                  />
                </div>
              ))}
              <div className='flex gap-2'>
                <Button
                  disabled={!key}
                  onClick={async () => {
                    setErr((prev) => ({ ...prev, [fn.id]: '' }))
                    try {
                      const body = fn.body ? fn.body(values[fn.id]) : undefined
                      const result = await api<Record<string, unknown>>(fn.path(values[fn.id]), {
                        method: fn.method,
                        body: body ? JSON.stringify(body) : undefined,
                      })
                      setOut((prev) => ({ ...prev, [fn.id]: JSON.stringify(result, null, 2) }))
                      if (fn.id === 'encap' || fn.id === 'hybrid') await api('/v1/keys/cleanup', { method: 'POST' })
                    } catch (e) {
                      setErr((prev) => ({ ...prev, [fn.id]: (e as Error).message }))
                    }
                  }}
                >
                  <Play className='size-4' />
                  {t(lang, 'run')}
                </Button>
                <Button variant='outline' onClick={() => navigator.clipboard.writeText(curlFor(fn, values[fn.id]))}>
                  <Copy className='size-4' />
                  {t(lang, 'copy')}
                </Button>
              </div>
              {err[fn.id] ? <ErrorState title={t(lang, 'error')} detail={err[fn.id]} /> : null}
              {out[fn.id] ? <pre className='overflow-auto rounded-md bg-muted p-2 text-xs'>{out[fn.id]}</pre> : null}
              <pre className='overflow-auto rounded-md bg-muted/60 p-2 text-[11px] text-muted-foreground'>{curlFor(fn, values[fn.id])}</pre>
            </CardContent>
          </Card>
        ))}
      </div>
    </PageShell>
  )
}
