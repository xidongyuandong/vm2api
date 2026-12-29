import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const BACKEND_REPO = path.resolve(HERE, '../../../..')
const SCRIPT = path.resolve(HERE, '../../scripts/verify-recovery-origin-and-nav.mjs')

function createPortableFrontendFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vm2api-frontend-fixture-'))
  const write = (rel, content) => {
    const full = path.join(dir, rel)
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content, 'utf8')
  }
  write('web/src/components/profile-dropdown.tsx', 'export function ProfileDropdown() { return null }\n')
  write('web/src/components/layout/nav-user.tsx', 'export function NavUser() { return null }\n')
  write(
    'web/src/components/layout/data/sidebar-data.ts',
    `export const sidebarData = { navGroups: [
      { title: '资源', items: [{ title: '自助解封', url: '/api/panel/device-recovery/view', fullPage: true, requiredView: 'vm' }] },
      { title: '协议', items: [] },
    ] }\n`,
  )
  write(
    'web/src/components/layout/nav-group.tsx',
    'export function NavGroup({ item }: any) { return item.fullPage ? <a href={String(item.url)}>{item.title}</a> : null }\n',
  )
  write(
    'web/src/components/command-menu.tsx',
    'export function runNav(navItem: any) { if (navItem.fullPage) window.location.assign(String(navItem.url)) }\n',
  )
  write(
    'web/dist/assets/sidebar-fixture.js',
    'const g={title:"资源",items:[{title:"自助解封",url:"/api/panel/device-recovery/view",fullPage:!0}]};\n',
  )
  return dir
}

function runVerifier(frontendRepo, extraArgs = []) {
  const r = spawnSync(
    process.execPath,
    [SCRIPT, '--backend-repo', BACKEND_REPO, '--frontend-repo', frontendRepo, '--json', ...extraArgs],
    { encoding: 'utf8' },
  )
  return { exitCode: r.status, json: JSON.parse(r.stdout), stderr: r.stderr }
}

test('verifier fails closed when a duplicate recovery link is reintroduced in ProfileDropdown', () => {
  const tmp = createPortableFrontendFixture()
  try {
    const pdPath = path.join(tmp, 'web/src/components/profile-dropdown.tsx')
    fs.appendFileSync(pdPath, "\n// regression: '/api/panel/device-recovery/view' 自助解封\n")

    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--backend-repo', BACKEND_REPO, '--frontend-repo', tmp, '--json'],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 1, 'verifier must exit non-zero on duplicate entry regression')
    const out = JSON.parse(r.stdout)
    const gate = out.gates.find((g) => g.id === 'frontend_source_consolidation')
    assert.equal(gate.status, 'fail')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('verifier fails closed when backend hardcodes a specific IP or https://', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vm2api-eval-ip-'))
  const frontendTmp = createPortableFrontendFixture()
  try {
    const recRel = 'legacy/node/src/lib/admin/panel-recovery.mjs'
    const htmlRel = 'legacy/node/src/lib/admin/recovery-page.html'
    for (const rel of [recRel, htmlRel]) {
      const dst = path.join(tmp, rel)
      fs.mkdirSync(path.dirname(dst), { recursive: true })
      fs.copyFileSync(path.join(BACKEND_REPO, rel), dst)
    }
    fs.appendFileSync(path.join(tmp, recRel), "\n// forbidden hardcoded ip: 43.162.107.50\n")

    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--backend-repo', tmp, '--frontend-repo', frontendTmp, '--json'],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 1, 'verifier must exit non-zero on hardcoded IP exception')
    const out = JSON.parse(r.stdout)
    const gate = out.gates.find((g) => g.id === 'backend_source_contract')
    assert.equal(gate.status, 'fail')
    assert.match(gate.error, /hardcoded specific IP/i)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
    fs.rmSync(frontendTmp, { recursive: true, force: true })
  }
})

test('verifier passes all local gates on the implemented repositories', () => {
  const frontendTmp = createPortableFrontendFixture()
  try {
    const { exitCode, json } = runVerifier(frontendTmp)
    assert.equal(exitCode, 0, `expected exit 0, got ${exitCode}: ${JSON.stringify(json.gates.filter((g) => g.status === 'fail'))}`)
    assert.equal(json.ok, true)
    assert.equal(json.failed, 0)
    for (const id of ['backend_source_contract', 'origin_protocol_matrix', 'frontend_source_consolidation', 'frontend_dist_bundle_check']) {
      const g = json.gates.find((x) => x.id === id)
      assert.equal(g?.status, 'pass', `gate ${id} should pass`)
    }
  } finally {
    fs.rmSync(frontendTmp, { recursive: true, force: true })
  }
})
