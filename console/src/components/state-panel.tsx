import { AlertCircle, Inbox, LoaderCircle } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Skeleton } from '@/components/ui/skeleton'

export function LoadingState({ label }: { label: string }) {
  return (
    <div className='space-y-3' role='status' aria-live='polite'>
      <div className='flex items-center gap-2 text-sm text-muted-foreground'>
        <LoaderCircle className='size-4 animate-spin' />
        {label}
      </div>
      <Skeleton className='h-8 w-2/3' />
      <Skeleton className='h-24 w-full' />
      <Skeleton className='h-24 w-full' />
    </div>
  )
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className='flex min-h-40 flex-col items-center justify-center gap-2 rounded-xl border border-dashed p-8 text-center'>
      <Inbox className='size-8 text-muted-foreground' />
      <p className='font-medium'>{title}</p>
      {hint ? <p className='text-sm text-muted-foreground'>{hint}</p> : null}
    </div>
  )
}

export function ErrorState({ title, detail }: { title: string; detail: string }) {
  return (
    <Alert variant='destructive'>
      <AlertCircle />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{detail}</AlertDescription>
    </Alert>
  )
}
