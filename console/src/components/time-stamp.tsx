import { formatLocalTime, formatRelativeTime, useNow } from '@/lib/time'
import type { Lang } from '@/lib/kripta'

export function TimeStamp({ value, lang }: { value: string | number; lang: Lang }) {
  const now = useNow()
  return (
    <time dateTime={typeof value === 'number' ? new Date(value).toISOString() : value} className='text-xs text-muted-foreground'>
      {formatLocalTime(value)}
      <span className='ms-1'>· {formatRelativeTime(value, lang, now)}</span>
    </time>
  )
}
