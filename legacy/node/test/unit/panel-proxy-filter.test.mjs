import test from 'node:test'
import assert from 'node:assert/strict'
import { filterPanelProxies, normalizeProxyQueryTerms } from '../../src/lib/admin/panel-proxy-filter.mjs'

test('normalizeProxyQueryTerms strips credentials and preserves exact IPv6 endpoint', () => {
  assert.deepEqual(normalizeProxyQueryTerms('socks5://user:pass@198.51.100.22:1080'), ['198.51.100.22:1080'])
  assert.deepEqual(normalizeProxyQueryTerms('198.51.100.22:1080:user:pass'), ['198.51.100.22:1080'])
  assert.deepEqual(normalizeProxyQueryTerms('user:pass:198.51.100.22:1080'), ['198.51.100.22:1080'])
  assert.deepEqual(normalizeProxyQueryTerms('[2001:db8::1]:10808:user:pass'), ['[2001:db8::1]:10808'])
  assert.deepEqual(normalizeProxyQueryTerms('user:pass@[2001:db8::1]:10808'), ['[2001:db8::1]:10808'])
  assert.deepEqual(normalizeProxyQueryTerms('[2001:db8::1]'), ['2001:db8::1'])
})

test('filterPanelProxies matches full/disabled proxies by IP, exact IPv6 port, and keyword', () => {
  const list = [
    { id: 'px-1', host: '198.51.100.11', port: 1080, label: 'Tokyo Full', disabled: true, geo: { ip: '198.51.100.11', country: 'JP' } },
    { id: 'px-v6', host: '2001:db8::1', port: 10808, label: 'IPv6 Box', geo_v6: { ip: '2001:db8::1' } },
  ]
  assert.deepEqual(filterPanelProxies(list, { ip: '198.51.100.11:1080:u:p' }).map((p) => p.id), ['px-1'])
  assert.deepEqual(filterPanelProxies(list, { ip: '[2001:db8::1]:10808' }).map((p) => p.id), ['px-v6'])
  assert.deepEqual(filterPanelProxies(list, { ip: '[2001:db8::1]:1080' }), [])
  assert.deepEqual(filterPanelProxies(list, { q: 'tokyo' }).map((p) => p.id), ['px-1'])
})
