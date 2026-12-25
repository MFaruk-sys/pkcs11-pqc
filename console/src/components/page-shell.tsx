import { Link } from '@tanstack/react-router'
import { Languages, Play } from 'lucide-react'
import { Header } from '@/components/layout/header'
import { Main } from '@/components/layout/main'
import { Search } from '@/components/search'
import { ThemeSwitch } from '@/components/theme-switch'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { useConsole } from '@/context/console-provider'
import { t, type MessageKey } from '@/lib/i18n'

export function PageShell({
  title,
  children,
}: {
  title: MessageKey
  children: React.ReactNode
}) {
  const { lang, setLang, key, saveKey, demoRunning, runDemo } = useConsole()
  return (
    <>
      <Header fixed className='h-auto min-h-16'>
        <Search className='me-auto hidden md:flex' placeholder={t(lang, 'search')} />
        <Input
          className='hidden h-8 w-44 md:block'
          type='password'
          autoComplete='off'
          spellCheck={false}
          placeholder={t(lang, 'apiKey')}
          defaultValue={key}
          onChange={(e) => saveKey(e.target.value)}
          aria-label={t(lang, 'apiKey')}
        />
        <Button
          variant='outline'
          size='sm'
          onClick={() => setLang(lang === 'en' ? 'tr' : 'en')}
        >
          <Languages className='size-4' />
          {t(lang, 'lang')}
        </Button>
        <ThemeSwitch />
        <Button size='sm' onClick={() => void runDemo()} disabled={!key || demoRunning}>
          <Play className='size-4' />
          <span className='hidden sm:inline'>{t(lang, 'demo')}</span>
        </Button>
      </Header>
      <Main>
        <div className='mb-4 flex flex-wrap items-end justify-between gap-3'>
          <div>
            <p className='text-xs text-muted-foreground'>PKCS#11 3.2 · Kripta</p>
            <h1 className='text-2xl font-bold tracking-tight'>{t(lang, title)}</h1>
          </div>
          <div className='md:hidden w-full'>
            <Input
              type='password'
              autoComplete='off'
              placeholder={t(lang, 'apiKey')}
              defaultValue={key}
              onChange={(e) => saveKey(e.target.value)}
              aria-label={t(lang, 'apiKey')}
            />
          </div>
        </div>
        {!key ? (
          <Alert className='mb-4'>
            <AlertDescription>
              {t(lang, 'needKey')}{' '}
              <Link to='/' className='underline'>
                {t(lang, 'overview')}
              </Link>
            </AlertDescription>
          </Alert>
        ) : null}
        {children}
      </Main>
    </>
  )
}
