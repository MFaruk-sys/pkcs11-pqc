import { Badge } from '@/components/ui/badge'
import { familyOf } from '@/lib/kripta'
import { cn } from '@/lib/utils'

export function AlgBadge({ algorithm }: { algorithm: string }) {
  const pqc = familyOf(algorithm) === 'pqc'
  return (
    <Badge
      variant='outline'
      className={cn(
        pqc
          ? 'border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300'
          : 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'
      )}
    >
      {algorithm}
    </Badge>
  )
}
