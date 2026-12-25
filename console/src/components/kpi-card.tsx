import type { LucideIcon } from 'lucide-react'
import { Area, AreaChart, ResponsiveContainer } from 'recharts'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'

export function KpiCard({
  title,
  value,
  hint,
  icon: Icon,
  series,
}: {
  title: string
  value: string
  hint: string
  icon: LucideIcon
  series: number[]
}) {
  const padded = series.length >= 4 ? series : [...Array(Math.max(0, 6 - series.length)).fill(series[0] || 0), ...series, ...(series.length ? [series[series.length - 1]] : [0])]
  const data = padded.map((v, i) => ({ i, v }))
  return (
    <Card className='gap-3 py-4'>
      <CardHeader className='flex flex-row items-center justify-between space-y-0 px-4 pb-0'>
        <CardTitle className='text-sm font-medium'>{title}</CardTitle>
        <span className='rounded-md bg-primary/10 p-1.5 text-primary'>
          <Icon className='size-4' />
        </span>
      </CardHeader>
      <CardContent className='px-4'>
        <div className='text-2xl font-bold tracking-tight'>{value}</div>
        <p className='text-xs text-muted-foreground'>{hint}</p>
        <div className='mt-3 h-10'>
          <ResponsiveContainer width='100%' height='100%'>
            <AreaChart data={data}>
              <Area type='monotone' dataKey='v' stroke='var(--primary)' fill='var(--primary)' fillOpacity={0.18} strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </CardContent>
    </Card>
  )
}
