import { useLayout } from '@/context/layout-provider'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarRail,
} from '@/components/ui/sidebar'
import { sidebarData } from './data/sidebar-data'
import { NavGroup } from './nav-group'
import { TeamSwitcher } from './team-switcher'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'

export function AppSidebar() {
  const { collapsible, variant } = useLayout()
  const { lang, key } = useConsole()
  const data = sidebarData(lang)
  return (
    <Sidebar collapsible={collapsible} variant={variant}>
      <SidebarHeader>
        <TeamSwitcher teams={data.teams} />
      </SidebarHeader>
      <SidebarContent>
        {data.navGroups.map((props) => (
          <NavGroup key={props.title} {...props} />
        ))}
      </SidebarContent>
      <SidebarFooter>
        <div className='rounded-lg border px-3 py-2 text-xs text-muted-foreground'>
          {key ? t(lang, 'apiKey') + ' · ' + t(lang, 'session') : t(lang, 'needKey')}
        </div>
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  )
}
