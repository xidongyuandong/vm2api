import { canOpenPath, normalizeMeViews } from '@/config/nav'
import { describe, expect, it } from 'vitest'
import { visibleNavGroups } from '@/components/layout/data/sidebar-data'

const urls = (role: string, views: string[]) =>
  visibleNavGroups({ role, views }).flatMap((g) =>
    g.items.map((i) => String(i.url))
  )

describe('device recovery entry', () => {
  it.each(['admin', 'user'])(
    'shows for %s when the backend enables it',
    (role) => {
      expect(urls(role, ['vm', 'device-recovery'])).toContain(
        '/device-recovery'
      )
    }
  )

  it('stays hidden and closed when the backend does not list it', () => {
    for (const role of ['admin', 'super', 'user']) {
      expect(urls(role, ['vm'])).not.toContain('/device-recovery')
      expect(
        canOpenPath(normalizeMeViews(role, ['vm']), '/device-recovery')
      ).toBe(false)
    }
  })
})
