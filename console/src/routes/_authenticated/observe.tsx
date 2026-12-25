import { createFileRoute } from '@tanstack/react-router'
import { ObservePage } from '@/features/observe'

export const Route = createFileRoute('/_authenticated/observe')({
  component: ObservePage,
})
