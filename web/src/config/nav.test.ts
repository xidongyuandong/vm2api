import { describe, expect, it } from 'vitest'
import { navGroupsFor } from '@/components/layout/data/sidebar-data'
import type { NavItem, NavLink } from '@/components/layout/types'
import {
  ROUTE_VIEWS,
  canOpenPath,
  canonicalPath,
  canonicalViewId,
  hasPanelView,
  normalizeMeViews,
  viewForPath,
  type ViewId,
} from './nav'

const isNavLink = (item: NavItem): item is NavLink =>
  'url' in item && item.url != null

// Every page file under _authenticated, as the path the router serves.
const PAGE_PATHS = Object.keys(
  import.meta.glob('/src/routes/_authenticated/**/*.tsx')
)
  .map((file) =>
    file.replace('/src/routes/_authenticated', '').replace(/\.tsx$/, '')
  )
  .filter((path) => !path.endsWith('/route'))
  .map((path) => path.replace(/\/index$/, '') || '/')
  .sort()

// Mirror of PANEL_VIEWS in crates/control-plane/vm2-panel/src/acl.rs.
const BACKEND_VIEWS: ViewId[] = [
  'overview',
  'cluster',
  'vm',
  'import',
  'pools',
  'specs',
  'proxies',
  'models',
  'risk',
  'system',
  'keys',
  'api',
  'anthropic',
  'logs',
  'statistics',
  'database',
  'settings',
  'plugins',
  'users',
  'wrap',
  'billing',
  'crag-subscription',
  'machines',
]
// 前端独立出来、后端还没单独下发的视图：由 normalizeMeViews 跟随 `vm` 补上。
const FRONTEND_VIEWS: ViewId[] = ['lifecycles']
const PANEL_VIEWS: ViewId[] = [...BACKEND_VIEWS, ...FRONTEND_VIEWS]
// `/me` 归一之后各角色的视图（后端视图 + 跟随 `vm` 的 lifecycles）。
const ROLE_VIEWS: Record<'admin' | 'super' | 'user', ViewId[]> = {
  admin: PANEL_VIEWS,
  super: [
    'overview',
    'cluster',
    'logs',
    'statistics',
    'vm',
    'lifecycles',
    'specs',
    'crag-subscription',
  ],
  user: [
    'vm',
    'lifecycles',
    'specs',
    'proxies',
    'keys',
    'billing',
    'logs',
    'statistics',
    'crag-subscription',
  ],
}

const concrete = (path: string) =>
  path
    .replace('$id', 'vm-01')
    .replace('$poolId', 'pool_12345678')
    .replace('$tab', 'about')
const openPages = (views: string[] | null) =>
  PAGE_PATHS.filter((path) => canOpenPath(views, concrete(path)))

describe('route ↔ view table', () => {
  it('finds the page files', () => {
    expect(PAGE_PATHS).toContain('/')
    expect(PAGE_PATHS).toContain('/vm/$id')
    expect(PAGE_PATHS).toContain('/pools')
    expect(PAGE_PATHS).toContain('/pools/$poolId')
    expect(PAGE_PATHS).toContain('/settings/$tab')
    expect(PAGE_PATHS).not.toContain('/route')
  })

  it('assigns every page under _authenticated to a view', () => {
    expect(
      PAGE_PATHS.filter((path) => viewForPath(path) === undefined)
    ).toEqual([])
  })

  it('has no entry without a page', () => {
    const heads = new Set(PAGE_PATHS.map((path) => `/${path.split('/')[1]}`))
    expect(Object.keys(ROUTE_VIEWS).filter((key) => !heads.has(key))).toEqual(
      []
    )
  })

  it('only names views the backend defines or the frontend derives', () => {
    const named = Object.values(ROUTE_VIEWS).filter((view) => view !== null)
    expect(named.filter((view) => !PANEL_VIEWS.includes(view))).toEqual([])
    expect([...new Set(named)].sort()).toEqual([...PANEL_VIEWS].sort())
  })

  it('maps every sidebar link through the same table (and validates fullPage entries)', () => {
    const items = navGroupsFor(null)
      .flatMap((group) => group.items)
      .filter(isNavLink)
    const spaUrls = items
      .filter((item) => !item.fullPage)
      .map((item) => String(item.url))
    expect(spaUrls.filter((url) => !viewForPath(url))).toEqual([])
    const fullPageItems = items.filter((item) => item.fullPage)
    expect(fullPageItems.length).toBeGreaterThan(0)
    for (const item of fullPageItems) {
      expect(String(item.url).startsWith('/api/panel/')).toBe(true)
      expect(
        item.requiredView &&
          PANEL_VIEWS.includes(item.requiredView as (typeof PANEL_VIEWS)[number])
      ).toBe(true)
    }
  })
})

describe('nested pages follow their parent view', () => {
  it.each([
    ['/vm/vm-01', 'vm'],
    ['/vm/vm-01?tab=usage', 'vm'],
    ['/vm/', 'vm'],
    ['/pools/pool_12345678', 'pools'],
    ['/pools/', 'pools'],
    ['/settings/about', 'settings'],
    ['/settings/', 'settings'],
    ['/', null],
  ] as const)('%s → %s', (path, view) => {
    expect(viewForPath(path)).toBe(view)
  })

  it('leaves unknown paths to the not-found page', () => {
    expect(viewForPath('/nope')).toBeUndefined()
    expect(canOpenPath(ROLE_VIEWS.user, '/nope')).toBe(true)
  })

  it('blocks a child exactly when its parent is blocked', () => {
    for (const views of Object.values(ROLE_VIEWS)) {
      expect(canOpenPath(views, '/vm/vm-01')).toBe(canOpenPath(views, '/vm'))
      expect(canOpenPath(views, '/pools/pool_12345678')).toBe(
        canOpenPath(views, '/pools')
      )
      expect(canOpenPath(views, '/settings/about')).toBe(
        canOpenPath(views, '/settings')
      )
    }
  })
})

describe('pages each role can open', () => {
  it('admin opens every page', () => {
    expect(openPages(ROLE_VIEWS.admin)).toEqual(PAGE_PATHS)
  })

  it('super opens monitoring, subscriptions and the VM pages', () => {
    expect(openPages(ROLE_VIEWS.super)).toEqual([
      '/',
      '/account',
      '/cluster',
      '/crag-subscription',
      '/lifecycles',
      '/logs',
      '/overview',
      '/specs',
      '/statistics',
      '/vm',
      '/vm/$id',
    ])
  })

  it('user opens its tenant pages only', () => {
    expect(openPages(ROLE_VIEWS.user)).toEqual([
      '/',
      '/account',
      '/billing',
      '/crag-subscription',
      '/keys',
      '/lifecycles',
      '/logs',
      '/proxies',
      '/specs',
      '/statistics',
      '/vm',
      '/vm/$id',
    ])
  })

  it('keeps the sidebar and the guard in agreement', () => {
    const all = navGroupsFor(null)
      .flatMap((group) => group.items)
      .filter(isNavLink)
    for (const [role, views] of Object.entries(ROLE_VIEWS)) {
      const shown = navGroupsFor(views, undefined, role)
        .flatMap((group) => group.items)
        .filter(isNavLink)
        .map((item) => String(item.url))
      const expected = all
        .filter((item) => {
          if (item.fullPage) {
            return (
              role !== 'super' &&
              item.requiredView != null &&
              hasPanelView(views, item.requiredView)
            )
          }
          return canOpenPath(views, String(item.url))
        })
        .map((item) => String(item.url))
      expect(expected).toEqual(shown)
    }
  })

  it('treats a missing view list as unrestricted and an empty one as none', () => {
    expect(openPages(null)).toEqual(PAGE_PATHS)
    expect(openPages([])).toEqual(['/', '/account'])
    expect(hasPanelView(['/keys'], 'keys')).toBe(true)
  })
})

describe('canonical paths and view ids', () => {
  it.each([
    ['/VM/one', '/vm/one'],
    ['//vm//one/', '/vm/one'],
    ['/Logs?x=1#top', '/logs'],
    ['vm', '/vm'],
    ['/', '/'],
    ['', '/'],
  ])('%s → %s', (path, canonical) => {
    expect(canonicalPath(path)).toBe(canonical)
  })

  it('does not let case or slashes bypass the guard', () => {
    const user = ROLE_VIEWS.user
    expect(canOpenPath(user, '/USERS')).toBe(false)
    expect(canOpenPath(user, '//users/')).toBe(false)
    expect(canOpenPath(user, '/Settings/about')).toBe(false)
    expect(viewForPath('/VM/one')).toBe('vm')
  })

  it('strips leading slashes and ignores non-string view ids', () => {
    expect(canonicalViewId('/keys')).toBe('keys')
    expect(canonicalViewId('//keys')).toBe('keys')
    expect(canonicalViewId(42)).toBe('')
    expect(canonicalViewId(null)).toBe('')
    expect(hasPanelView([42, null, '/users'], 'users')).toBe(true)
    expect(hasPanelView([42, null], 'users')).toBe(false)
  })
})

describe('normalizeMeViews', () => {
  it('keeps a server without role tables unrestricted for core roles', () => {
    for (const role of ['admin', 'super', 'user']) {
      expect(normalizeMeViews(role, undefined)).toBeUndefined()
      expect(normalizeMeViews(role, null)).toBeUndefined()
    }
  })

  it('fails closed for missing or unknown roles whatever views arrive', () => {
    for (const role of [undefined, null, '', 'guest', 'ADMIN', 7]) {
      expect(normalizeMeViews(role, ['overview', 'users'])).toEqual([])
      expect(normalizeMeViews(role, undefined)).toEqual([])
    }
  })

  it('treats a malformed views field as an empty list, not as unrestricted', () => {
    expect(normalizeMeViews('admin', 'users')).toEqual([])
    expect(normalizeMeViews('admin', [1, '', null])).toEqual([])
  })

  it('canonicalises, dedupes, and lets lifecycles follow vm', () => {
    expect(normalizeMeViews('user', ['/vm', 'vm', 'keys'])).toEqual([
      'vm',
      'keys',
      'lifecycles',
    ])
    expect(normalizeMeViews('super', ['logs'])).toEqual(['logs'])
    expect(normalizeMeViews('admin', ['vm', 'lifecycles'])).toEqual([
      'vm',
      'lifecycles',
    ])
  })

  it('is idempotent', () => {
    const once = normalizeMeViews('user', ['/vm', 'keys'])
    expect(normalizeMeViews('user', once)).toEqual(once)
  })
})
