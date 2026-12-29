import { describe, expect, it } from 'vitest'
import { homePathFor, navGroupsFor, visibleNavGroups } from './sidebar-data'

describe('sidebar permissions', () => {
  it('does not treat an explicit empty view list as unrestricted', () => {
    expect(navGroupsFor([])).toEqual([])
  })

  it('shows only routes named by the panel capability list', () => {
    const groups = navGroupsFor(['overview', 'logs'])
    const urls = groups.flatMap((group) => group.items.map((item) => item.url))

    expect(urls).toEqual(['/overview', '/logs'])
  })

  it('keeps the monitoring pages together in hub order', () => {
    // A stale `usage` capability from an older server must not resurrect the removed page.
    const groups = navGroupsFor([
      'usage',
      'logs',
      'statistics',
      'overview',
      'vm',
    ])

    expect(groups[0].title).toBe('监控')
    expect(groups[0].items.map((item) => item.url)).toEqual([
      '/overview',
      '/statistics',
      '/logs',
    ])
    // 账号生命周期是独立视图：裸 `vm` 不再带出它，归一后的 `/me` 会补上。
    expect(groups[1].items.map((item) => item.url)).toEqual([
      '/vm',
      '/api/panel/device-recovery/view',
    ])
    expect(
      navGroupsFor(['vm', 'lifecycles'])[0].items.map((item) => item.url)
    ).toEqual(['/vm', '/lifecycles', '/api/panel/device-recovery/view'])
  })

  it('consolidates 自助解封 under 资源 as a full-page entry for user and admin, hidden for super and empty views', () => {
    const userGroups = navGroupsFor(['vm', 'keys', 'logs'], undefined, 'user')
    const resourceGroup = userGroups.find((g) => g.title === '资源')
    expect(resourceGroup).toBeDefined()
    const recoveryItems = userGroups
      .flatMap((g) => g.items)
      .filter((item) => item.url === '/api/panel/device-recovery/view')
    expect(recoveryItems).toHaveLength(1)
    expect(recoveryItems[0]).toMatchObject({
      title: '自助解封',
      url: '/api/panel/device-recovery/view',
      fullPage: true,
      requiredView: 'vm',
    })

    const adminGroups = visibleNavGroups({ role: 'admin', views: ['overview', 'vm'] })
    expect(
      adminGroups
        .find((g) => g.title === '资源')
        ?.items.some((item) => item.url === '/api/panel/device-recovery/view')
    ).toBe(true)

    const superGroups = visibleNavGroups({ role: 'super', views: ['overview', 'vm'] })
    expect(
      superGroups
        .flatMap((g) => g.items)
        .some((item) => item.url === '/api/panel/device-recovery/view')
    ).toBe(false)

    expect(navGroupsFor([], undefined, 'user')).toEqual([])
  })

  it('lands each role on 总览, else 虚拟机, else its first SPA page', () => {
    expect(homePathFor(null)).toBe('/overview')
    expect(homePathFor(['overview', 'cluster', 'logs', 'vm'])).toBe('/overview')
    expect(homePathFor(['vm', 'proxies', 'keys', 'logs'])).toBe('/vm')
    expect(homePathFor(['keys', 'logs'])).toBe('/logs')
    expect(homePathFor(['billing'])).toBe('/welcome')
    expect(homePathFor([])).toBe('/welcome')
  })

  it('shows nothing until /me arrives and nothing for an unknown role', () => {
    expect(visibleNavGroups(null)).toEqual([])
    expect(visibleNavGroups(undefined)).toEqual([])
    expect(visibleNavGroups({ role: 'guest', views: ['overview'] })).toEqual([])
    expect(visibleNavGroups({ views: null })).toEqual([])
  })

  it('normalises /me before filtering the sidebar', () => {
    const urls = visibleNavGroups({
      role: 'user',
      views: ['/vm', 'keys'],
    }).flatMap((group) => group.items.map((item) => item.url))
    expect(urls).toEqual([
      '/vm',
      '/lifecycles',
      '/api/panel/device-recovery/view',
      '/keys',
    ])
    expect(visibleNavGroups({ role: 'admin', views: null })).toEqual(
      navGroupsFor(null, undefined, 'admin')
    )
  })
})
