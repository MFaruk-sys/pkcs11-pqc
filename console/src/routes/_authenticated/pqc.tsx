import { createFileRoute } from '@tanstack/react-router'
import { PqcPage } from '@/features/pqc'

export const Route = createFileRoute('/_authenticated/pqc')({
  component: PqcPage,
})
