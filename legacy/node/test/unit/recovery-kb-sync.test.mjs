import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  getKbSyncStatus,
  triggerKbIncrementalPr,
  deployKbFromMain,
  rollbackKbVersion,
  resetKbSyncLockForTest,
} from '../../src/lib/admin/recovery-kb-sync.mjs'
import { runAdmin, runRecovery, serveKbGraphPage, serveKbGraphVendor } from '../../src/lib/admin/panel-recovery.mjs'
import { getActiveUgcCatalog, resetUgcCatalogCache } from '../../src/lib/admin/recovery-diagnostics-4d.mjs'
import { getActiveCatalogSnapshot, resetAnalysisCatalogCache } from '../../src/lib/admin/recovery-analysis-contract.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const BUNDLED_CATALOG_PATH = resolve(HERE, '../../src/lib/admin/recovery-ugc-catalog.json')
const BUNDLED_KB_GRAPH_DATA_PATH = resolve(HERE, '../../src/lib/admin/kb-graph/kb-graph-data.json')
const BUNDLED_KB_GRAPH_HTML_PATH = resolve(HERE, '../../src/lib/admin/kb-graph/kb-graph.html')
const KB_REPO_DIR = process.env.ACCOUNT_BANS_KB_DIR || '/Users/mac/programs/githubs/account-bans-kb'
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex')

function readKbOrFallback(relPath, fallbackBuf) {
  const candidate = join(KB_REPO_DIR, relPath)
  return existsSync(candidate) ? readFileSync(candidate) : fallbackBuf
}

function buildSignedRepoFiles(extraTag = '') {
  const catalogRaw = JSON.parse(readFileSync(BUNDLED_CATALOG_PATH, 'utf8'))
  if (extraTag) {
    catalogRaw.checkedAt = extraTag
  }
  const files = {
    'dist/recovery-ugc-catalog.json': Buffer.from(JSON.stringify(catalogRaw, null, 2) + '\n', 'utf8'),
    'dist/kb-graph-data.json': readFileSync(BUNDLED_KB_GRAPH_DATA_PATH),
    'dist/kb-graph.html': readFileSync(BUNDLED_KB_GRAPH_HTML_PATH),
    'cases.jsonl': readKbOrFallback('cases.jsonl', Buffer.from('{"id":"GH-1","layer":"root_cause"}\n', 'utf8')),
    'sub-root-causes.json': readKbOrFallback('sub-root-causes.json', Buffer.from('{"entities":[]}\n', 'utf8')),
    'root-causes.json': readKbOrFallback('root-causes.json', Buffer.from('{"families":[]}\n', 'utf8')),
    'ban-prompts.json': readKbOrFallback('ban-prompts.json', Buffer.from('{"prompts":[]}\n', 'utf8')),
    'ontology.schema.json': readKbOrFallback('ontology.schema.json', Buffer.from('{"type":"object"}\n', 'utf8')),
    'scripts/ugc_refusal_kb.py': readKbOrFallback('scripts/ugc_refusal_kb.py', Buffer.from('# portable ci fixture\n', 'utf8')),
  }
  const manifest = {
    schemaVersion: 'account-bans-kb-manifest-v1',
    files: Object.fromEntries(Object.entries(files).map(([k, buf]) => [k, sha256(buf)])),
  }
  files['dist/manifest.sha256'] = Buffer.from(JSON.stringify(manifest, null, 2) + '\n', 'utf8')
  return files
}

function makeMockResponse(status, bodyObj) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async text() {
      return typeof bodyObj === 'string' ? bodyObj : JSON.stringify(bodyObj)
    },
  }
}

test('tenant runRecovery rejects kb_sync actions and non-admin runAdmin rejects kb_sync actions', async () => {
  const dummyDb = { query: async () => ({ rows: [{ n: '0' }] }) }
  const tenantCfg = {
    owner: 'user_tenant_001',
    username: 'alice',
    secret: 'a'.repeat(64),
    writes: true,
    monthlyQuota: 4,
  }
  const tenantAuth = { id: 'user_tenant_001', username: 'alice', role: 'user', token: 'kin-panel-tenanttoken123' }

  // All authenticated tenants & admins can read public Cytoscape KB graph data
  const tenantGraph = await runRecovery(dummyDb, tenantCfg, tenantAuth, { action: 'kb_graph_data' })
  assert.equal(tenantGraph.schemaVersion, 'kb-cytoscape-graph-v1')
  assert.equal(tenantGraph.meta.caseCount, 69)

  // Admin-only GitOps write/sync actions remain strictly rejected for tenants
  for (const action of ['kb_sync_status', 'kb_sync_create_pr', 'kb_sync_deploy_main', 'kb_sync_rollback']) {
    await assert.rejects(
      () => runAdmin(dummyDb, tenantAuth, { action }),
      /需要管理员登录/,
    )
    await assert.rejects(
      () => runRecovery(dummyDb, tenantCfg, tenantAuth, { action }),
      /事件引用已失效|不支持此请求/,
    )
  }

  // Admin can also read Cytoscape graph data & static viewer serves valid CSP and allowlisted vendors only
  const adminAuth = { id: 'admin_1', username: 'root', role: 'admin', token: 'kin-panel-admintoken123' }
  const graphData = await runAdmin(dummyDb, adminAuth, { action: 'kb_graph_data' })
  assert.equal(graphData.schemaVersion, 'kb-cytoscape-graph-v1')
  assert.equal(graphData.meta.caseCount, 69)
  assert.equal(graphData.meta.entityCount, 29)
  assert.equal(graphData.meta.banPromptCount, 11)

  let pageStatus = 0, pageHeaders = {}, pageBody = ''
  serveKbGraphPage({ writeHead(s, h) { pageStatus = s; pageHeaders = h }, end(b) { pageBody = b } })
  assert.equal(pageStatus, 200)
  assert.ok(pageBody.includes('/api/panel/device-recovery/kb-graph/vendor/cytoscape.min.js'))
  const scriptInner = pageBody.match(/<script>([\s\S]*?)<\/script>/)[1]
  const expectedScriptHash = "'sha256-" + createHash('sha256').update(scriptInner).digest('base64') + "'"
  assert.ok(pageHeaders['Content-Security-Policy'].includes(expectedScriptHash))

  let vStatus = 0
  serveKbGraphVendor({ writeHead(s) { vStatus = s }, end() {} }, 'cytoscape.min.js')
  assert.equal(vStatus, 200)
  serveKbGraphVendor({ writeHead(s) { vStatus = s }, end() {} }, '../secret.js')
  assert.equal(vStatus, 404)
})

test('triggerKbIncrementalPr scans only public GitHub/HN, filters noise/secrets, opens PR on branch, and enforces 60s cooldown', async () => {
  resetKbSyncLockForTest()
  const tmpDir = mkdtempSync(join(tmpdir(), 'kb-sync-pr-'))
  const prevEnv = process.env.RECOVERY_KB_DIR
  const calls = []
  const baseSha = '1111111111111111111111111111111111111111'

  const mockFetch = async (url, opts = {}) => {
    calls.push({ url, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null })
    if (url.startsWith('https://api.github.com/search/issues')) {
      return makeMockResponse(200, {
        items: [
          {
            number: 139991,
            title: 'Opus 5.6 unable to respond on read-only ssh config audit',
            body: 'Repro steps with 4 confirmations on claude code',
            state: 'open',
            comments: 5,
            reactions: { total_count: 8 },
            created_at: '2026-12-29T08:00:00Z',
            html_url: 'https://github.com/anthropics/claude-code/issues/139991',
          },
          {
            number: 139992,
            title: 'Low-signal noise issue with 0 comments',
            body: 'just testing',
            state: 'open',
            comments: 0,
            reactions: { total_count: 0 },
            created_at: '2026-12-29T08:01:00Z',
            html_url: 'https://github.com/anthropics/claude-code/issues/139992',
          },
          {
            number: 139993,
            title: 'Issue leaking secret sk-ant-api03-SUPERSECRET123456',
            body: 'bad secret',
            state: 'open',
            comments: 10,
            reactions: { total_count: 10 },
            created_at: '2026-12-29T08:02:00Z',
            html_url: 'https://github.com/anthropics/claude-code/issues/139993',
          },
        ],
      })
    }
    if (url.startsWith('https://hn.algolia.com/api/v1/search_by_date')) {
      return makeMockResponse(200, {
        hits: [
          {
            objectID: '52000123',
            title: 'Claude Code auto mode classifier gave no verdict outage discussion',
            points: 88,
            num_comments: 42,
            created_at: '2026-12-29T09:00:00Z',
          },
        ],
      })
    }
    if (url.startsWith('https://api.github.com/repos/anthropics/claude-code/issues/')) {
      const closed = url.endsWith('/120489')
      return makeMockResponse(200, { state: closed ? 'closed' : 'open', state_reason: closed ? 'completed' : null })
    }
    if (url === 'https://api.github.com/repos/xidongyuandong/account-bans-kb/git/ref/heads/main') {
      return makeMockResponse(200, { object: { sha: baseSha } })
    }
    if (url === 'https://api.github.com/repos/xidongyuandong/account-bans-kb/git/refs') {
      return makeMockResponse(201, { ref: opts.body ? JSON.parse(opts.body).ref : '' })
    }
    if (url.includes('/contents/proposals/incremental-')) {
      return makeMockResponse(201, { content: { path: 'proposals/ok.json' } })
    }
    if (url === 'https://api.github.com/repos/xidongyuandong/account-bans-kb/pulls') {
      return makeMockResponse(201, { number: 7, html_url: 'https://github.com/xidongyuandong/account-bans-kb/pull/7' })
    }
    throw new Error(`unexpected_fetch:${url}`)
  }

  try {
    const policy = {
      base: {
        kbSync: {
          repo: 'xidongyuandong/account-bans-kb',
          branch: 'main',
          dataDir: tmpDir,
          githubToken: 'mock_pat_token_for_unit_test',
        },
      },
    }
    const now = Date.parse('2026-12-29T12:00:00Z')
    const res = await triggerKbIncrementalPr(policy, { fetchFn: mockFetch, now, actor: 'rootadmin' })
    assert.equal(res.ok, true)
    assert.equal(res.status, 'pr_created')
    assert.equal(res.prNumber, 7)
    assert.equal(res.candidatesCount, 2) // 139991 + HN-52000123; 139992 (low signal) & 139993 (secret) filtered out!
    assert.equal(res.freshnessUpdatesCount, 1) // GH-120489 closed -> resolved proposal
    assert.match(res.branch, /^kb-sync\/20261229120000$/)

    // Never commits directly to `main`
    const putCall = calls.find((c) => c.method === 'PUT')
    assert.ok(putCall)
    assert.equal(putCall.body.branch, res.branch)
    const committed = JSON.parse(Buffer.from(putCall.body.content, 'base64').toString('utf8'))
    assert.deepEqual(
      committed.candidates.map((c) => c.id),
      ['GH-139991', 'HN-52000123'],
    )
    assert.equal(committed.candidates[1].primaryLayer, 'client_or_service_bug')
    assert.deepEqual(committed.candidates[1].subRootCauseIds, ['BUG-AUTO-CLASSIFIER-OUTAGE'])

    // Verify 60s cooldown lock rejects immediate replay
    const second = await triggerKbIncrementalPr(policy, { fetchFn: mockFetch, now: now + 10000, actor: 'rootadmin' })
    assert.equal(second.ok, false)
    assert.equal(second.status, 'cooldown')
    assert.equal(second.cooldownSec, 50)
  } finally {
    if (prevEnv === undefined) delete process.env.RECOVERY_KB_DIR
    else process.env.RECOVERY_KB_DIR = prevEnv
    resetUgcCatalogCache()
    resetAnalysisCatalogCache()
    resetKbSyncLockForTest()
    rmSync(tmpDir, { recursive: true, force: true })
  }
})

test('deployKbFromMain verifies SHA-256, atomically hot-reloads both engines, rejects tampering, and rolls back cleanly', async () => {
  resetKbSyncLockForTest()
  const tmpDir = mkdtempSync(join(tmpdir(), 'kb-sync-deploy-'))
  const prevEnv = process.env.RECOVERY_KB_DIR

  const shaV1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
  const shaV2 = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
  const filesV1 = buildSignedRepoFiles('2026-12-28')
  const filesV2 = buildSignedRepoFiles('2026-12-30')

  let activeSha = shaV1
  let activeFiles = filesV1
  let tamperCatalog = false

  const mockFetch = async (url) => {
    if (url.endsWith('/commits/main')) {
      return makeMockResponse(200, { sha: activeSha })
    }
    if (url.includes('/pulls?')) {
      return makeMockResponse(200, [
        { number: 3, title: 'kb-sync: +2 cases', state: 'closed', merged_at: '2026-12-29T10:00:00Z', html_url: 'https://github.com/xidongyuandong/account-bans-kb/pull/3', updated_at: '2026-12-29T10:00:00Z', head: { ref: 'kb-sync/1' } },
      ])
    }
    const m = url.match(/\/contents\/(.+)\?ref=([0-9a-f]{40})$/)
    if (m) {
      const rel = m[1]
      let buf = activeFiles[rel]
      if (!buf) return makeMockResponse(404, { message: 'not found' })
      if (tamperCatalog && rel === 'dist/recovery-ugc-catalog.json') {
        buf = Buffer.from(buf.toString('utf8') + ' ', 'utf8')
      }
      return makeMockResponse(200, { content: buf.toString('base64') })
    }
    throw new Error(`unexpected_fetch:${url}`)
  }

  const policy = {
    base: {
      kbSync: {
        repo: 'xidongyuandong/account-bans-kb',
        branch: 'main',
        dataDir: tmpDir,
        githubToken: 'mock_pat_token',
      },
    },
  }

  try {
    // 1. Deploy v1 -> hot-reloads both 4D catalog & analysis-contract catalog
    const d1 = await deployKbFromMain(policy, { fetchFn: mockFetch, now: Date.parse('2026-12-29T10:00:00Z') })
    assert.equal(d1.ok, true)
    assert.equal(d1.shortSha, shaV1.slice(0, 12))
    assert.equal(getActiveUgcCatalog(Date.now() + 10000).meta.checkedAt, '2026-12-28')
    assert.equal(getActiveCatalogSnapshot(Date.now() + 10000).checkedAt, '2026-12-28')

    // 2. Deploy v2 with tampered SHA-256 -> fails closed and keeps v1 intact
    activeSha = shaV2
    activeFiles = filesV2
    tamperCatalog = true
    await assert.rejects(
      () => deployKbFromMain(policy, { fetchFn: mockFetch, now: Date.parse('2026-12-29T11:00:00Z') }),
      /sha256_mismatch:dist\/recovery-ugc-catalog\.json/,
    )
    assert.equal(getActiveUgcCatalog(Date.now() + 20000).meta.checkedAt, '2026-12-28')

    // 3. Deploy valid v2 -> hot-reloads to 2026-12-30
    tamperCatalog = false
    const d2 = await deployKbFromMain(policy, { fetchFn: mockFetch, now: Date.parse('2026-12-29T11:05:00Z') })
    assert.equal(d2.ok, true)
    assert.equal(d2.shortSha, shaV2.slice(0, 12))
    assert.equal(getActiveUgcCatalog(Date.now() + 30000).meta.checkedAt, '2026-12-30')
    assert.equal(getActiveCatalogSnapshot(Date.now() + 30000).checkedAt, '2026-12-30')

    // 4. Status reflects current v2 + 2 history entries + PR list
    const status = await getKbSyncStatus(policy, { fetchFn: mockFetch })
    assert.equal(status.ok, true)
    assert.equal(status.current.shortSha, shaV2.slice(0, 12))
    assert.equal(status.history.length, 2)
    assert.equal(status.recentPrs.length, 1)
    assert.equal(status.recentPrs[0].state, 'merged')

    // 5. Reject path-traversal rollback target
    const badRb = rollbackKbVersion(policy, '../etc/passwd')
    assert.equal(badRb.ok, false)

    // 6. Roll back to previous version (v1) cleanly
    const rb = rollbackKbVersion(policy, undefined, { now: Date.parse('2026-12-29T11:10:00Z') })
    assert.equal(rb.ok, true)
    assert.equal(rb.shortSha, shaV1.slice(0, 12))
    assert.equal(getActiveUgcCatalog(Date.now() + 40000).meta.checkedAt, '2026-12-28')
    assert.equal(getActiveCatalogSnapshot(Date.now() + 40000).checkedAt, '2026-12-28')
  } finally {
    if (prevEnv === undefined) delete process.env.RECOVERY_KB_DIR
    else process.env.RECOVERY_KB_DIR = prevEnv
    resetUgcCatalogCache()
    resetAnalysisCatalogCache()
    resetKbSyncLockForTest()
    rmSync(tmpDir, { recursive: true, force: true })
  }
})
