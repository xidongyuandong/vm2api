#!/usr/bin/env node
/**
 * Evaluation, verification, and acceptance module for:
 *   1. Protocol-agnostic HTTP & HTTPS same-origin handling on `/api/panel/device-recovery`
 *   2. Consolidation of client-visible "自助解封" entry under left sidebar "资源"
 *
 * Usage:
 *   node verify-recovery-origin-and-nav.mjs \
 *     --backend-repo /Users/mac/programs/githubs/vm2api-deploy-20237-legacy \
 *     --frontend-repo /Users/mac/programs/githubs/vm2api-deploy-client-version-gate \
 *     [--run-tests] \
 *     [--http-base http://vm.llmname.com] \
 *     [--https-base https://vm.llmname.com] \
 *     [--json]
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_BACKEND_REPO = path.resolve(SCRIPT_DIR, '../../..')
const DEFAULT_FRONTEND_REPO = DEFAULT_BACKEND_REPO
const RECOVERY_PATH = '/api/panel/device-recovery/view'

function parseArgs(argv) {
  const opts = {
    backendRepo: DEFAULT_BACKEND_REPO,
    frontendRepo: DEFAULT_FRONTEND_REPO,
    runTests: false,
    httpBase: null,
    httpsBase: null,
    token: null,
    json: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--backend-repo') opts.backendRepo = argv[++i]
    else if (a === '--frontend-repo') opts.frontendRepo = argv[++i]
    else if (a === '--run-tests') opts.runTests = true
    else if (a === '--http-base') opts.httpBase = argv[++i]
    else if (a === '--https-base') opts.httpsBase = argv[++i]
    else if (a === '--token') opts.token = argv[++i]
    else if (a === '--json') opts.json = true
    else throw new Error(`Unknown argument: ${a}`)
  }
  return opts
}

function sha256File(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex')
}

function walkFiles(dir, predicate, acc = []) {
  if (!fs.existsSync(dir)) return acc
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walkFiles(full, predicate, acc)
    else if (predicate(full, entry.name)) acc.push(full)
  }
  return acc
}

async function runGate(id, title, fn) {
  const started = Date.now()
  try {
    const detail = await fn()
    return {
      id,
      title,
      status: detail?.status || 'pass',
      duration_ms: Date.now() - started,
      ...detail,
    }
  } catch (err) {
    return {
      id,
      title,
      status: 'fail',
      duration_ms: Date.now() - started,
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

async function gateBackendSourceContract(backendRepo) {
  const recoveryFile = path.join(backendRepo, 'legacy/node/src/lib/admin/panel-recovery.mjs')
  const pageFile = path.join(backendRepo, 'legacy/node/src/lib/admin/recovery-page.html')
  const src = fs.readFileSync(recoveryFile, 'utf8')
  const page = fs.readFileSync(pageFile, 'utf8')

  const checks = []
  assert.ok(!src.includes("req.headers.origin === 'https://' + req.headers.host"), 'hardcoded https:// origin check still present')
  checks.push('removed_hardcoded_https_origin')

  assert.ok(!/43\.162\.107\.50/.test(src), 'hardcoded specific IP exception must not exist in panel-recovery.mjs')
  checks.push('no_hardcoded_ip_exception')

  assert.ok(/export\s+function\s+isAllowedRecoveryOrigin\s*\(/.test(src), 'missing exported isAllowedRecoveryOrigin')
  assert.ok(/isAllowedRecoveryOrigin\s*\(\s*req\.headers\.origin\s*,\s*req\.headers\.host\s*\)/.test(src), 'recoveryRoute does not invoke isAllowedRecoveryOrigin')
  checks.push('uses_isAllowedRecoveryOrigin')

  assert.ok(src.includes("req.method === 'POST'"), 'POST method guard missing')
  assert.ok(src.includes('!req.apiKeyKind'), 'non-apiKeyKind guard missing')
  assert.ok(src.includes("frame-ancestors 'none'"), 'frame-ancestors none CSP missing')
  checks.push('preserves_security_invariants')

  assert.ok(page.includes("fetch('/api/panel/device-recovery'"), 'recovery-page.html must call relative /api/panel/device-recovery')
  assert.ok(!/https?:\/\/43\.162\.107\.50/.test(page), 'recovery-page.html must not hardcode IP URL')
  checks.push('relative_recovery_page_paths')

  return {
    proved: 'Backend recovery source removes hardcoded https:// and IP exceptions while preserving POST/Bearer/CSP invariants.',
    cannot_prove: 'Does not prove live container mounts match local source until deployed.',
    checks,
    artifacts: {
      [recoveryFile]: sha256File(recoveryFile),
      [pageFile]: sha256File(pageFile),
    },
  }
}

async function gateOriginProtocolMatrix(backendRepo) {
  const recoveryFile = path.join(backendRepo, 'legacy/node/src/lib/admin/panel-recovery.mjs')
  const mod = await import(pathToFileURL(recoveryFile).href)
  assert.equal(typeof mod.isAllowedRecoveryOrigin, 'function', 'isAllowedRecoveryOrigin must be exported')
  assert.equal(typeof mod.recoveryRoute, 'function', 'recoveryRoute must be exported')
  assert.equal(typeof mod.serveRecoveryPage, 'function', 'serveRecoveryPage must be exported')

  const allowedMatrix = [
    ['https://vm.llmname.com', 'vm.llmname.com'],
    ['https://vm.llmname.com', 'vm.llmname.com:443'],
    ['https://vm.llmname.com:443', 'vm.llmname.com'],
    ['https://VM.LLMNAME.COM', 'vm.llmname.com'],
    ['https://vm.llmname.com:8443', 'vm.llmname.com:8443'],
    ['http://vm.llmname.com', 'vm.llmname.com'],
    ['http://vm.llmname.com', 'vm.llmname.com:80'],
    ['http://vm.llmname.com:80', 'vm.llmname.com'],
    ['http://vm.llmname.com:8080', 'vm.llmname.com:8080'],
    ['http://198.51.100.12', '198.51.100.12'],
    ['https://198.51.100.12', '198.51.100.12'],
    ['http://203.0.113.45:8080', '203.0.113.45:8080'],
    ['http://43.162.107.50', '43.162.107.50'],
    ['http://[::1]:3000', '[::1]:3000'],
    ['http://[::1]', '[::1]:80'],
    [undefined, 'vm.llmname.com'],
    ['', 'vm.llmname.com'],
  ]
  const deniedMatrix = [
    ['https://evil.example', 'vm.llmname.com'],
    ['http://evil.example', 'vm.llmname.com'],
    ['https://vm.llmname.com.evil.example', 'vm.llmname.com'],
    ['https://evil.vm.llmname.com', 'vm.llmname.com'],
    ['http://203.0.113.46', '203.0.113.45'],
    ['http://vm.llmname.com:8080', 'vm.llmname.com'],
    ['https://vm.llmname.com:8443', 'vm.llmname.com'],
    ['http://vm.llmname.com', 'vm.llmname.com:443'],
    ['https://vm.llmname.com', 'vm.llmname.com:80'],
    ['null', 'vm.llmname.com'],
    ['javascript://vm.llmname.com', 'vm.llmname.com'],
    ['file:///etc/passwd', 'vm.llmname.com'],
    ['https://vm.llmname.com/', 'vm.llmname.com'],
    ['https://vm.llmname.com/api', 'vm.llmname.com'],
    ['https://vm.llmname.com?x=1', 'vm.llmname.com'],
    ['https://user@vm.llmname.com', 'vm.llmname.com'],
    ['http://vm.llmname.com', ''],
    ['http://vm.llmname.com', undefined],
    ['http://vm.llmname.com', 'vm.llmname.com:'],
    ['http://vm.llmname.com', 'vm.llmname.com/path'],
  ]

  for (const [origin, host] of allowedMatrix) {
    assert.equal(mod.isAllowedRecoveryOrigin(origin, host), true, `Expected ALLOW for origin=${origin} host=${host}`)
  }
  for (const [origin, host] of deniedMatrix) {
    assert.equal(mod.isAllowedRecoveryOrigin(origin, host), false, `Expected DENY for origin=${origin} host=${host}`)
  }

  // Real local HTTP server E2E test of serveRecoveryPage + recoveryRoute over loopback TCP.
  const token = 'kin-panel-eval-token'
  const server = http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === RECOVERY_PATH) {
      return mod.serveRecoveryPage(res)
    }
    if (req.method === 'POST' && req.url === '/api/panel/device-recovery') {
      req.panelUserId = 'eval-user-12345678'
      req.panelUser = 'eval_tenant'
      req.panelRole = 'user'
      const readBody = async () => {
        const chunks = []
        for await (const c of req) chunks.push(c)
        return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')
      }
      const json = (r, code, payload) => {
        r.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' })
        r.end(JSON.stringify(payload))
      }
      return mod.recoveryRoute(req, res, {}, token, readBody, json)
    }
    res.writeHead(404)
    res.end('not found')
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  const base = `http://127.0.0.1:${port}`
  const e2eResults = []
  try {
    const viewResp = await fetch(`${base}${RECOVERY_PATH}`)
    assert.equal(viewResp.status, 200)
    assert.match(viewResp.headers.get('content-type') || '', /text\/html/)
    assert.match(viewResp.headers.get('content-security-policy') || '', /frame-ancestors 'none'/)
    e2eResults.push({ case: 'GET recovery view', status: viewResp.status })

    const postWithOrigin = async (origin) => {
      const resp = await fetch(`${base}/api/panel/device-recovery`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          ...(origin ? { Origin: origin } : {}),
        },
        body: JSON.stringify({ action: 'list' }),
      })
      const data = await resp.json()
      return { status: resp.status, error: data.error }
    }

    const sameHttp = await postWithOrigin(`http://127.0.0.1:${port}`)
    assert.notEqual(sameHttp.error, '无法核实本人身份或设备归属。', 'same-origin HTTP should pass origin gate')
    e2eResults.push({ case: 'POST same-origin HTTP', ...sameHttp, origin_gate: 'passed' })

    const sameHttps = await postWithOrigin(`https://127.0.0.1:${port}`)
    assert.notEqual(sameHttps.error, '无法核实本人身份或设备归属。', 'same-origin HTTPS should pass origin gate')
    e2eResults.push({ case: 'POST same-origin HTTPS', ...sameHttps, origin_gate: 'passed' })

    const crossOrigin = await postWithOrigin('http://evil.example')
    assert.equal(crossOrigin.status, 403)
    assert.equal(crossOrigin.error, '无法核实本人身份或设备归属。')
    e2eResults.push({ case: 'POST cross-origin', ...crossOrigin, origin_gate: 'blocked' })
  } finally {
    await new Promise((resolve) => server.close(resolve))
  }

  return {
    proved: `Origin matrix (${allowedMatrix.length} allow + ${deniedMatrix.length} deny) and loopback HTTP E2E passed 100%.`,
    cannot_prove: 'Does not query production PostgreSQL or Caddy TLS termination.',
    metrics: {
      allowed_cases: allowedMatrix.length,
      denied_cases: deniedMatrix.length,
      total_matrix_cases: allowedMatrix.length + deniedMatrix.length,
      e2e_checks: e2eResults.length,
    },
    e2e: e2eResults,
  }
}

async function gateFrontendSourceConsolidation(frontendRepo) {
  const srcRoot = path.join(frontendRepo, 'web/src')
  const nonTestFiles = walkFiles(
    srcRoot,
    (full, name) => /\.(ts|tsx)$/.test(name) && !/\.test\.(ts|tsx)$/.test(name),
  )

  const recoveryUrlMatches = []
  const selfUnbanLabelMatches = []
  for (const f of nonTestFiles) {
    const content = fs.readFileSync(f, 'utf8')
    const rel = path.relative(frontendRepo, f)
    const urlCount = (content.match(/\/api\/panel\/device-recovery\/view/g) || []).length
    if (urlCount > 0) recoveryUrlMatches.push({ file: rel, count: urlCount })
    const labelCount = (content.match(/自助解封/g) || []).length
    if (labelCount > 0) selfUnbanLabelMatches.push({ file: rel, count: labelCount })
  }

  assert.deepEqual(
    recoveryUrlMatches,
    [{ file: 'web/src/components/layout/data/sidebar-data.ts', count: 1 }],
    `Expected exactly 1 recovery URL in sidebar-data.ts, got: ${JSON.stringify(recoveryUrlMatches)}`,
  )
  assert.deepEqual(
    selfUnbanLabelMatches,
    [{ file: 'web/src/components/layout/data/sidebar-data.ts', count: 1 }],
    `Expected exactly 1 自助解封 label in sidebar-data.ts, got: ${JSON.stringify(selfUnbanLabelMatches)}`,
  )

  const profileDropdown = fs.readFileSync(path.join(srcRoot, 'components/profile-dropdown.tsx'), 'utf8')
  const navUser = fs.readFileSync(path.join(srcRoot, 'components/layout/nav-user.tsx'), 'utf8')
  const sidebarData = fs.readFileSync(path.join(srcRoot, 'components/layout/data/sidebar-data.ts'), 'utf8')
  const navGroup = fs.readFileSync(path.join(srcRoot, 'components/layout/nav-group.tsx'), 'utf8')
  const commandMenu = fs.readFileSync(path.join(srcRoot, 'components/command-menu.tsx'), 'utf8')

  assert.ok(!profileDropdown.includes('device-recovery') && !profileDropdown.includes('自助解封'), 'ProfileDropdown still contains recovery entry')
  assert.ok(!navUser.includes('device-recovery') && !navUser.includes('自助解封'), 'NavUser contains recovery entry')

  // Verify it sits inside the 资源 group block in sidebar-data.ts.
  const resourceBlockMatch = sidebarData.match(/title:\s*'资源'[\s\S]*?title:\s*'协议'/)
  assert.ok(resourceBlockMatch, 'Could not locate 资源 sidebar group before 协议')
  assert.ok(resourceBlockMatch[0].includes("title: '自助解封'"), '自助解封 is not under 资源 group')
  assert.ok(resourceBlockMatch[0].includes(`url: '${RECOVERY_PATH}'`), 'Recovery URL missing under 资源 group')
  assert.ok(resourceBlockMatch[0].includes('fullPage: true'), 'fullPage: true missing on recovery item')
  assert.ok(resourceBlockMatch[0].includes("requiredView: 'vm'"), 'requiredView missing on recovery item')

  assert.ok(navGroup.includes('item.fullPage') && navGroup.includes('<a href={String(item.url)}'), 'nav-group.tsx must render native <a> for fullPage')
  assert.ok(commandMenu.includes('navItem.fullPage') && commandMenu.includes('window.location.assign'), 'command-menu.tsx must navigate fullPage via window.location.assign')

  return {
    proved: 'Frontend source has exactly 1 client-visible 自助解封 entry, located under 资源 in sidebar-data.ts, using native full-page navigation, with 0 residual entries in ProfileDropdown/NavUser.',
    cannot_prove: 'Static source audit does not verify compiled Vite bundle or live browser rendering.',
    metrics: {
      scanned_non_test_files: nonTestFiles.length,
      recovery_url_occurrences: recoveryUrlMatches.reduce((n, x) => n + x.count, 0),
      self_unban_label_occurrences: selfUnbanLabelMatches.reduce((n, x) => n + x.count, 0),
    },
    matches: { recoveryUrlMatches, selfUnbanLabelMatches },
  }
}

async function gateFrontendDistBundle(frontendRepo) {
  const distDir = path.join(frontendRepo, 'web/dist')
  const assetsDir = path.join(distDir, 'assets')
  assert.ok(fs.existsSync(assetsDir), `Missing built dist assets at ${assetsDir}`)

  const jsFiles = walkFiles(assetsDir, (_full, name) => name.endsWith('.js'))
  assert.ok(jsFiles.length > 0, 'No JS bundles found in web/dist/assets')

  const hits = []
  let foundInSidebarChunk = false
  let foundOldLabelInDropdown = false
  for (const f of jsFiles) {
    const s = fs.readFileSync(f, 'utf8')
    const base = path.basename(f)
    if (s.includes(RECOVERY_PATH)) {
      hits.push({ file: base, sha256: sha256File(f) })
      if (s.includes('资源') && s.includes('自助解封') && /fullPage:!0|fullPage:true/.test(s)) {
        foundInSidebarChunk = true
      }
    }
    if (s.includes('设备自助解封')) {
      foundOldLabelInDropdown = true
    }
  }

  assert.equal(hits.length, 1, `Expected recovery URL in exactly 1 dist chunk (sidebar-data), got: ${JSON.stringify(hits)}`)
  assert.ok(foundInSidebarChunk, 'Built sidebar chunk does not contain 资源 + 自助解封 + fullPage')
  assert.ok(!foundOldLabelInDropdown, 'Built dist still contains old 设备自助解封 dropdown label')

  return {
    proved: `Compiled web/dist contains ${RECOVERY_PATH} in exactly 1 sidebar chunk with 资源/自助解封/fullPage and 0 occurrences of legacy 设备自助解封 dropdown label.`,
    cannot_prove: 'Does not prove production web server is serving this dist until deployed and probed.',
    metrics: {
      dist_js_files: jsFiles.length,
      recovery_chunks: hits.length,
    },
    artifacts: hits,
  }
}

async function gateAutomatedTests(opts) {
  if (!opts.runTests) {
    return {
      status: 'skipped',
      proved: 'Skipped (pass --run-tests to execute unit/typecheck suites).',
      cannot_prove: 'Unit tests and tsc were not executed inside this invocation.',
    }
  }
  const runs = []
  const exec = (label, cmd, args, cwd) => {
    const r = spawnSync(cmd, args, { cwd, encoding: 'utf8' })
    runs.push({ label, exitCode: r.status, stdout_tail: (r.stdout || '').slice(-400), stderr_tail: (r.stderr || '').slice(-400) })
    assert.equal(r.status, 0, `${label} failed (exit ${r.status}): ${(r.stderr || r.stdout || '').slice(-500)}`)
  }

  exec(
    'backend-origin-unit-test',
    'node',
    ['--test', 'legacy/node/test/unit/panel-recovery-origin.test.mjs'],
    opts.backendRepo,
  )
  exec(
    'frontend-typecheck',
    'pnpm',
    ['exec', 'tsc', '-b'],
    path.join(opts.frontendRepo, 'web'),
  )
  exec(
    'frontend-nav-vitest',
    'pnpm',
    [
      'exec',
      'vitest',
      'run',
      'src/components/layout/data/sidebar-data.test.ts',
      'src/config/nav.test.ts',
      'src/components/header-controls-audit.test.tsx',
      'src/components/layout/authenticated-layout.test.tsx',
    ],
    path.join(opts.frontendRepo, 'web'),
  )

  return {
    proved: 'Backend origin unit tests, frontend TypeScript build check, and 4 frontend navigation/layout Vitest suites passed.',
    cannot_prove: 'Does not cover unrelated backend DB integration tests or real browser clicks.',
    runs: runs.map(({ label, exitCode }) => ({ label, exitCode })),
  }
}

async function gateLiveEndpoints(opts) {
  const bases = [
    ...(opts.httpBase ? [{ kind: 'http', base: opts.httpBase.replace(/\/$/, '') }] : []),
    ...(opts.httpsBase ? [{ kind: 'https', base: opts.httpsBase.replace(/\/$/, '') }] : []),
  ]
  if (!bases.length) {
    return {
      status: 'skipped',
      proved: 'Skipped (local-only verification; pass --http-base and/or --https-base for live acceptance).',
      cannot_prove: 'Production live HTTP/HTTPS responses and online SPA bundle were not probed.',
    }
  }

  const results = []
  for (const { kind, base } of bases) {
    const viewResp = await fetch(`${base}${RECOVERY_PATH}`, { redirect: 'manual' })
    assert.equal(viewResp.status, 200, `${base}${RECOVERY_PATH} returned ${viewResp.status}`)
    assert.match(viewResp.headers.get('content-type') || '', /text\/html/)
    assert.match(viewResp.headers.get('content-security-policy') || '', /frame-ancestors 'none'/)

    const entry = { kind, base, view_status: viewResp.status }
    if (opts.token) {
      const origin = new URL(base).origin
      const okResp = await fetch(`${base}/api/panel/device-recovery`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${opts.token}`,
          'Content-Type': 'application/json',
          Origin: origin,
        },
        body: JSON.stringify({ action: 'list' }),
      })
      assert.equal(okResp.status, 200, `${base} same-origin POST expected 200, got ${okResp.status}`)
      const badResp = await fetch(`${base}/api/panel/device-recovery`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${opts.token}`,
          'Content-Type': 'application/json',
          Origin: 'https://evil.invalid',
        },
        body: JSON.stringify({ action: 'list' }),
      })
      assert.equal(badResp.status, 403, `${base} cross-origin POST expected 403, got ${badResp.status}`)
      entry.same_origin_post = okResp.status
      entry.cross_origin_post = badResp.status
    }
    results.push(entry)
  }

  return {
    proved: `Live endpoint probe succeeded for ${results.map((r) => r.base).join(', ')}.`,
    cannot_prove: opts.token ? 'Does not test actual device unban write mutation.' : 'Authenticated POST not probed because --token was omitted.',
    results,
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  const gates = [
    await runGate('backend_source_contract', '后端源码防回归契约（无硬编码 https:// 与特定 IP）', () =>
      gateBackendSourceContract(opts.backendRepo),
    ),
    await runGate('origin_protocol_matrix', '后端 HTTP/HTTPS 通用同源评测矩阵 + 本地回环 E2E', () =>
      gateOriginProtocolMatrix(opts.backendRepo),
    ),
    await runGate('frontend_source_consolidation', '前端源码【自助解封】唯一收口至左侧栏【资源】', () =>
      gateFrontendSourceConsolidation(opts.frontendRepo),
    ),
    await runGate('frontend_dist_bundle_check', '前端编译产物 web/dist 单一入口验收', () =>
      gateFrontendDistBundle(opts.frontendRepo),
    ),
    await runGate('automated_test_gates', '前后端自动化单测与类型检查门禁', () => gateAutomatedTests(opts)),
    await runGate('live_endpoint_acceptance', '线上双协议端点验收（可选）', () => gateLiveEndpoints(opts)),
  ]

  const failed = gates.filter((g) => g.status === 'fail')
  const summary = {
    ok: failed.length === 0,
    passed: gates.filter((g) => g.status === 'pass').length,
    skipped: gates.filter((g) => g.status === 'skipped').length,
    failed: failed.length,
    timestamp: new Date().toISOString(),
    gates,
  }

  if (opts.json) {
    console.log(JSON.stringify(summary, null, 2))
  } else {
    for (const g of gates) {
      const icon = g.status === 'pass' ? 'PASS' : g.status === 'skipped' ? 'SKIP' : 'FAIL'
      console.log(`[${icon}] ${g.id} — ${g.title} (${g.duration_ms}ms)`)
      if (g.error) console.log(`       ERROR: ${g.error}`)
      else if (g.proved) console.log(`       PROVED: ${g.proved}`)
    }
    console.log(`\nSummary: ok=${summary.ok} pass=${summary.passed} skip=${summary.skipped} fail=${summary.failed}`)
  }

  process.exit(summary.ok ? 0 : 1)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
