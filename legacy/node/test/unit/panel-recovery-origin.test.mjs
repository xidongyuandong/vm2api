import test from 'node:test'
import assert from 'node:assert/strict'
import { isAllowedRecoveryOrigin, recoveryRoute } from '../../src/lib/admin/panel-recovery.mjs'

test('isAllowedRecoveryOrigin allows same-origin HTTP and HTTPS generically across domains, IPs, and ports', () => {
  const allowed = [
    ['https://vm.llmname.com', 'vm.llmname.com'],
    ['http://vm.llmname.com', 'vm.llmname.com'],
    ['http://43.162.107.50', '43.162.107.50'],
    ['http://10.20.30.40', '10.20.30.40'],
    ['https://10.20.30.40', '10.20.30.40'],
    ['http://10.20.30.40:8080', '10.20.30.40:8080'],
    ['https://vm.llmname.com:8443', 'vm.llmname.com:8443'],
    ['https://vm.llmname.com', 'vm.llmname.com:443'],
    ['https://vm.llmname.com:443', 'vm.llmname.com'],
    ['http://vm.llmname.com', 'vm.llmname.com:80'],
    ['http://vm.llmname.com:80', 'vm.llmname.com'],
    ['https://VM.LLMNAME.COM', 'vm.llmname.com'],
    ['http://[::1]:3000', '[::1]:3000'],
    ['http://[::1]', '[::1]:80'],
    [undefined, 'vm.llmname.com'],
    ['', 'vm.llmname.com'],
  ]
  for (const [origin, host] of allowed) {
    assert.equal(
      isAllowedRecoveryOrigin(origin, host),
      true,
      `expected origin=${String(origin)} host=${String(host)} to be allowed`,
    )
  }
})

test('isAllowedRecoveryOrigin rejects cross-origin, mismatched ports, null, and malformed headers', () => {
  const denied = [
    ['https://evil.example', 'vm.llmname.com'],
    ['http://evil.example', 'vm.llmname.com'],
    ['https://evil.vm.llmname.com', 'vm.llmname.com'],
    ['http://43.162.107.51', '43.162.107.50'],
    ['http://vm.llmname.com:8080', 'vm.llmname.com'],
    ['https://vm.llmname.com:8443', 'vm.llmname.com'],
    ['http://vm.llmname.com', 'vm.llmname.com:443'],
    ['https://vm.llmname.com', 'vm.llmname.com:80'],
    ['null', 'vm.llmname.com'],
    ['javascript://vm.llmname.com', 'vm.llmname.com'],
    ['file:///etc/passwd', 'vm.llmname.com'],
    ['https://vm.llmname.com/', 'vm.llmname.com'],
    ['https://vm.llmname.com/path', 'vm.llmname.com'],
    ['https://vm.llmname.com?a=1', 'vm.llmname.com'],
    ['https://user@vm.llmname.com', 'vm.llmname.com'],
    ['http://vm.llmname.com', ''],
    ['http://vm.llmname.com', undefined],
    ['http://vm.llmname.com', 'vm.llmname.com:'],
    ['http://vm.llmname.com', 'vm.llmname.com/extra'],
  ]
  for (const [origin, host] of denied) {
    assert.equal(
      isAllowedRecoveryOrigin(origin, host),
      false,
      `expected origin=${String(origin)} host=${String(host)} to be rejected`,
    )
  }
})

test('recoveryRoute rejects cross-origin with 403 and accepts same-origin HTTP/HTTPS past the origin gate', async () => {
  const token = 'kin-panel-test-token'
  const callRoute = async (headers) => {
    let status = 0
    let body = null
    const req = {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
        ...headers,
      },
      panelUserId: 'user-id-12345678',
      panelUser: 'alice',
      panelRole: 'user',
    }
    const res = { setHeader() {} }
    const readBody = async () => ({ action: 'list' })
    const json = (_res, code, payload) => {
      status = code
      body = payload
    }
    await recoveryRoute(req, res, {}, token, readBody, json)
    return { status, body }
  }

  // Cross-origin must fail immediately at recoveryRoute's origin gate with the generic identity error.
  const cross = await callRoute({ origin: 'http://evil.example', host: 'vm.llmname.com' })
  assert.equal(cross.status, 403)
  assert.equal(cross.body.error, '无法核实本人身份或设备归属。')

  // Same-origin HTTP and HTTPS pass recoveryRoute's origin gate and reach runRecovery
  // (where without a mounted policy file, runRecovery returns its tenant-policy message instead of the origin-gate message).
  for (const headers of [
    { origin: 'http://vm.llmname.com', host: 'vm.llmname.com' },
    { origin: 'https://vm.llmname.com', host: 'vm.llmname.com' },
    { origin: 'http://203.0.113.10', host: '203.0.113.10' },
  ]) {
    const res = await callRoute(headers)
    assert.notEqual(
      res.body?.error,
      '无法核实本人身份或设备归属。',
      `same-origin ${headers.origin} should not fail the recoveryRoute origin gate`,
    )
  }
})
