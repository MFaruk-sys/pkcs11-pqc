import { useEffect, useState } from 'react'
import type { Lang } from '@/lib/kripta'

export function useNow(intervalMs = 1000) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs)
    return () => window.clearInterval(id)
  }, [intervalMs])
  return now
}

export function parseTime(value: string | number) {
  const date = typeof value === 'number' ? new Date(value) : new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

export function formatLocalTime(value: string | number) {
  const date = parseTime(value)
  if (!date) return '—'
  return new Intl.DateTimeFormat(navigator.language || undefined, {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date)
}

export function formatRelativeTime(value: string | number, lang: Lang, now = Date.now()) {
  const date = parseTime(value)
  if (!date) return ''
  const seconds = Math.max(0, Math.round((now - date.getTime()) / 1000))
  if (seconds < 5) return lang === 'tr' ? 'az önce' : 'just now'
  if (seconds < 60) return lang === 'tr' ? `${seconds} sn önce` : `${seconds}s ago`
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return lang === 'tr' ? `${minutes} dk önce` : `${minutes}m ago`
  const hours = Math.round(minutes / 60)
  if (hours < 48) return lang === 'tr' ? `${hours} sa önce` : `${hours}h ago`
  const days = Math.round(hours / 24)
  return lang === 'tr' ? `${days} gün önce` : `${days}d ago`
}
