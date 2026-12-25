import {
  Activity,
  Atom,
  CreditCard,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  ShieldCheck,
  Command,
} from 'lucide-react'
import { type SidebarData } from '../types'
import { t } from '@/lib/i18n'
import type { Lang } from '@/lib/kripta'

export function sidebarData(lang: Lang): SidebarData {
  return {
    user: {
      name: 'Kripta console',
      email: 'local PKCS#11 session',
      avatar: '',
    },
    teams: [
      {
        name: 'Kripta',
        logo: Command,
        plan: 'PQC · PKCS#11 3.2',
      },
    ],
    navGroups: [
      {
        title: t(lang, 'console'),
        items: [
          { title: t(lang, 'overview'), url: '/', icon: LayoutDashboard },
          { title: t(lang, 'pqc'), url: '/pqc', icon: Atom },
          { title: t(lang, 'keys'), url: '/keys', icon: KeyRound },
          { title: t(lang, 'playground'), url: '/playground', icon: FlaskConical },
          { title: t(lang, 'observe'), url: '/observe', icon: Activity },
          { title: t(lang, 'compliance'), url: '/compliance', icon: ShieldCheck },
          { title: t(lang, 'payments'), url: '/payments', icon: CreditCard },
        ],
      },
    ],
  }
}
