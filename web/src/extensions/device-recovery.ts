import { LifeBuoy } from 'lucide-react'
import type { WebExtension } from './types'

/** 视图由后端扩展在 `/me` 里下发；恢复服务未启用时没有这个视图，菜单不显示。 */
export const deviceRecovery: WebExtension = {
  id: 'device-recovery',
  views: [{ id: 'device-recovery', route: '/device-recovery' }],
  nav: [
    {
      group: '协议',
      item: { title: '设备恢复', url: '/device-recovery', icon: LifeBuoy },
    },
  ],
}
