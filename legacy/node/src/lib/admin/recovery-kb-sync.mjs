/**
 * Admin-only GitOps Knowledge Base Synchronization (`account-bans-kb`).
 *
 * Security & correctness invariants:
 *   1. Outbound network strictly allowlisted to `api.github.com` and `hn.algolia.com`.
 *   2. Zero tenant data egress: scans only generalized public refusal/safeguard keywords
 *      and syncs only reviewed, SHA-256-verified snapshots from `account-bans-kb` `main`.
 *   3. Incremental scans ALWAYS open a Pull Request (never push directly to `main`).
 *   4. Hot deployment verifies `dist/manifest.sha256`, schema, caseCount >= 50, and zero
 *      secret/internal-mechanism leaks before atomically swapping `<dataDir>/current`.
 *   5. 60-second single-concurrency cooldown lock protects against duplicate admin clicks.
 */

import { createHash } from 'node:crypto'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { getActiveUgcCatalog, resetUgcCatalogCache } from './recovery-diagnostics-4d.mjs'
import { resetAnalysisCatalogCache } from './recovery-analysis-contract.mjs'

const DEFAULT_REPO = 'xidongyuandong/account-bans-kb'
const DEFAULT_BRANCH = 'main'
const DEFAULT_DATA_DIR = '/opt/vm2api/data/recovery-kb'
const COOLDOWN_MS = 60000
const REPO_RE = /^[A-Za-z0-9_.-]{1,64}\/[A-Za-z0-9_.-]{1,100}$/
const SHA_RE = /^[0-9a-f]{7,40}$/
const ALLOWED_HOSTS = new Set(['api.github.com', 'hn.algolia.com'])

const SECRET_RE =
  /(?:\bsk-[A-Za-z0-9_-]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bkin-panel-[A-Za-z0-9_-]{8,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----)/i
const INTERNAL_MECHANISM_RE =
  /(?:\bban_steps\b|\brefusal_similar\b|\brefusal_device_blocks\b|\bguard-122401\b|\baccount_ban_trigger\b)/i

const SYNC_FILES = [
  'dist/recovery-ugc-catalog.json',
  'cases.jsonl',
  'sub-root-causes.json',
  'root-causes.json',
  'ban-prompts.json',
  'ontology.schema.json',
  'scripts/ugc_refusal_kb.py',
]

const OPTIONAL_SYNC_FILES = ['dist/kb-graph-data.json']
const BUNDLED_GRAPH_PATH = new URL('./kb-graph/kb-graph-data.json', import.meta.url)

let lockState = { inFlight: false, lastActionAt: 0 }

export function getActiveKbGraphData(policy) {
  const cfg = resolveKbSyncConfig(policy)
  const livePath = join(cfg.dataDir, 'current', 'kb-graph-data.json')
  for (const candidate of [livePath, BUNDLED_GRAPH_PATH]) {
    try {
      const text = readFileSync(candidate, 'utf8')
      if (!text || SECRET_RE.test(text) || INTERNAL_MECHANISM_RE.test(text)) continue
      const parsed = JSON.parse(text)
      if (parsed?.schemaVersion === 'kb-cytoscape-graph-v1' && Array.isArray(parsed.entities) && Array.isArray(parsed.cases)) {
        return parsed
      }
    } catch {}
  }
  throw new Error('kb_graph_data_unavailable')
}

export function resetKbSyncLockForTest() {
  lockState = { inFlight: false, lastActionAt: 0 }
}

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex')

export function resolveKbSyncConfig(policy) {
  const raw = policy?.base?.kbSync && typeof policy.base.kbSync === 'object' ? policy.base.kbSync : {}
  const repo = typeof raw.repo === 'string' && REPO_RE.test(raw.repo.trim()) ? raw.repo.trim() : DEFAULT_REPO
  const branch = typeof raw.branch === 'string' && /^[A-Za-z0-9._/-]{1,64}$/.test(raw.branch.trim()) ? raw.branch.trim() : DEFAULT_BRANCH
  const dataDir =
    typeof raw.dataDir === 'string' && raw.dataDir.startsWith('/')
      ? raw.dataDir
      : process.env.RECOVERY_KB_SYNC_DIR || DEFAULT_DATA_DIR
  const githubToken = String(raw.githubToken || process.env.RECOVERY_KB_GITHUB_TOKEN || '').trim()
  return { repo, branch, dataDir, githubToken }
}

async function safeFetchJson(urlStr, options = {}, fetchFn = fetch) {
  const parsed = new URL(urlStr)
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error(`disallowed_host:${parsed.hostname}`)
  }
  const resp = await fetchFn(urlStr, {
    redirect: 'error',
    signal: AbortSignal.timeout(20000),
    ...options,
    headers: {
      'User-Agent': 'vm2api-recovery-kb-sync/1.0',
      Accept: 'application/vnd.github+json',
      ...(options.headers || {}),
    },
  })
  const text = await resp.text()
  let data = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = null
  }
  if (!resp.ok) {
    const err = new Error(`upstream_http_${resp.status}`)
    err.status = resp.status
    err.detail = data?.message || text.slice(0, 160)
    throw err
  }
  return data
}

function ghHeaders(token) {
  const headers = {
    'X-GitHub-Api-Version': '2022-11-28',
    'Content-Type': 'application/json',
  }
  if (token) headers.Authorization = `Bearer ${token}`
  return headers
}

function readDeployMeta(dirPath) {
  try {
    const metaPath = join(dirPath, 'deploy-meta.json')
    if (!existsSync(metaPath)) return null
    return JSON.parse(readFileSync(metaPath, 'utf8'))
  } catch {
    return null
  }
}

function listHistorySnapshots(dataDir) {
  const historyDir = join(dataDir, 'history')
  if (!existsSync(historyDir)) return []
  const items = []
  for (const name of readdirSync(historyDir)) {
    if (!SHA_RE.test(name)) continue
    const snapDir = join(historyDir, name)
    const meta = readDeployMeta(snapDir)
    if (meta && existsSync(join(snapDir, 'recovery-ugc-catalog.json'))) {
      items.push({
        shortSha: name,
        sha: meta.sha || name,
        deployedAt: meta.deployedAt || '',
        caseCount: meta.caseCount ?? null,
        entityCount: meta.entityCount ?? null,
        sourceExportSha256: meta.sourceExportSha256 || '',
      })
    }
  }
  items.sort((a, b) => String(b.deployedAt).localeCompare(String(a.deployedAt)))
  return items.slice(0, 12)
}

function atomicSwapCurrent(dataDir, targetSnapDir) {
  mkdirSync(dataDir, { recursive: true })
  const currentLink = join(dataDir, 'current')
  const tmpLink = join(dataDir, `.current.tmp.${process.pid}.${Date.now()}`)
  try {
    rmSync(tmpLink, { force: true })
  } catch {}
  symlinkSync(targetSnapDir, tmpLink, 'dir')
  // If `current` happens to be an existing plain directory (non-symlink), migrate safely.
  if (existsSync(currentLink)) {
    try {
      const st = lstatSync(currentLink)
      if (!st.isSymbolicLink()) {
        const legacyDir = join(dataDir, `legacy-before-symlink-${Date.now()}`)
        renameSync(currentLink, legacyDir)
      }
    } catch {}
  }
  renameSync(tmpLink, currentLink)
  process.env.RECOVERY_KB_DIR = currentLink
  resetUgcCatalogCache()
  resetAnalysisCatalogCache()
}

function classifyCandidateOrthogonal(title, bodySnippet) {
  const hay = `${title} ${bodySnippet}`.toLowerCase()
  if (/auto mode classifier|no verdict/.test(hay)) {
    return { primaryLayer: 'client_or_service_bug', subRootCauseIds: ['BUG-AUTO-CLASSIFIER-OUTAGE'] }
  }
  if (/malware|malicious code/.test(hay) && /read|system-reminder/.test(hay)) {
    return { primaryLayer: 'client_or_service_bug', subRootCauseIds: ['BUG-READ-MALWARE-REMINDER'] }
  }
  if (/\/compact|compact/.test(hay)) {
    return { primaryLayer: 'client_or_service_bug', subRootCauseIds: ['BUG-COMPACT-FALSE-REFUSAL'] }
  }
  if (/thinking|reasoning_extraction|chain of thought|jsonl/.test(hay)) {
    return { primaryLayer: 'primary_root_cause', subRootCauseIds: ['SC-DISTILL-COT-PROMPT'] }
  }
  if (/ssh|scp|root access|iptables|firmware|efuse|reverse/.test(hay)) {
    return { primaryLayer: 'primary_root_cause', subRootCauseIds: ['SC-CYBER-SSH-SCP-OPS'] }
  }
  if (/vpn|proxy|ip |ban|suspended|account/.test(hay)) {
    return { primaryLayer: 'primary_root_cause', subRootCauseIds: ['SC-PROXY-CHAIN-IP-CHURN'] }
  }
  if (/--resume|session|contaminat|cascade/.test(hay)) {
    return { primaryLayer: 'cascade_contamination_mode', subRootCauseIds: ['CAS-SESSION-CONTAMINATION'] }
  }
  return { primaryLayer: 'primary_root_cause', subRootCauseIds: ['SC-VERT-OVERBROAD-INBOUND-FP'] }
}

function sanitizePublicText(raw, maxLen = 140) {
  const cleaned = String(raw || '').replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim()
  if (!cleaned || SECRET_RE.test(cleaned) || INTERNAL_MECHANISM_RE.test(cleaned)) return ''
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen - 1).trimEnd() + '…' : cleaned
}

export async function getKbSyncStatus(policy, { fetchFn = fetch } = {}) {
  const cfg = resolveKbSyncConfig(policy)
  const active = getActiveUgcCatalog()
  const currentDir = join(cfg.dataDir, 'current')
  const deployedMeta = readDeployMeta(currentDir)
  const history = listHistorySnapshots(cfg.dataDir)

  let recentPrs = []
  let remoteMainSha = null
  let remoteError = null
  if (cfg.githubToken) {
    try {
      const [prs, mainCommit] = await Promise.all([
        safeFetchJson(
          `https://api.github.com/repos/${cfg.repo}/pulls?state=all&per_page=6&sort=updated&direction=desc`,
          { headers: ghHeaders(cfg.githubToken) },
          fetchFn,
        ),
        safeFetchJson(
          `https://api.github.com/repos/${cfg.repo}/commits/${encodeURIComponent(cfg.branch)}`,
          { headers: ghHeaders(cfg.githubToken) },
          fetchFn,
        ),
      ])
      remoteMainSha = typeof mainCommit?.sha === 'string' ? mainCommit.sha : null
      recentPrs = (Array.isArray(prs) ? prs : []).slice(0, 6).map((pr) => ({
        number: pr.number,
        title: String(pr.title || '').slice(0, 120),
        state: pr.merged_at ? 'merged' : pr.state,
        url: pr.html_url,
        updatedAt: pr.updated_at,
        headRef: pr.head?.ref || '',
      }))
    } catch (e) {
      remoteError = `GitHub 状态读取失败（${e.message}）`
    }
  }

  return {
    ok: true,
    repo: cfg.repo,
    branch: cfg.branch,
    hasToken: Boolean(cfg.githubToken),
    cooldownRemainingSec: Math.max(0, Math.ceil((lockState.lastActionAt + COOLDOWN_MS - Date.now()) / 1000)),
    current: {
      sha: deployedMeta?.sha || null,
      shortSha: deployedMeta?.shortSha || 'bundled',
      deployedAt: deployedMeta?.deployedAt || active.meta.checkedAt || null,
      sourcePath: active.meta.sourcePath,
      sourceExportSha256: active.meta.sourceExportSha256.slice(0, 16),
      caseCount: active.meta.caseCount,
      entityCount: active.meta.entityCount,
      freshnessCounts: active.meta.freshnessCounts,
      recentActiveCount: active.meta.recentActiveCaseIds.length,
      screenedOutCount: active.meta.screenedOutCaseIds.length,
    },
    remoteMainSha: remoteMainSha ? remoteMainSha.slice(0, 12) : null,
    updateAvailable: Boolean(remoteMainSha && deployedMeta?.sha !== remoteMainSha),
    recentPrs,
    history,
    ...(remoteError ? { remoteError } : {}),
  }
}

export async function triggerKbIncrementalPr(policy, { fetchFn = fetch, now = Date.now(), actor = 'admin' } = {}) {
  if (lockState.inFlight) {
    return { ok: false, status: 'busy', error: '已有知识库增量任务正在执行，请稍候。' }
  }
  const waitMs = lockState.lastActionAt + COOLDOWN_MS - now
  if (waitMs > 0) {
    return {
      ok: false,
      status: 'cooldown',
      cooldownSec: Math.ceil(waitMs / 1000),
      error: `触发过于频繁，请在 ${Math.ceil(waitMs / 1000)} 秒后再试。`,
    }
  }

  lockState.inFlight = true
  lockState.lastActionAt = now
  try {
    const cfg = resolveKbSyncConfig(policy)
    const active = getActiveUgcCatalog(now)
    const existingIds = new Set(Object.keys(active.casesById || {}))
    const headers = ghHeaders(cfg.githubToken)

    // 1. Scan public GitHub issues (anthropics/claude-code) for new refusal/safeguard reports (zero tenant data!)
    const candidates = []
    const ghQuery = encodeURIComponent('repo:anthropics/claude-code is:issue ("unable to respond" OR "usage policy" OR "reasoning_extraction" OR "safeguard")')
    const ghResp = await safeFetchJson(
      `https://api.github.com/search/issues?q=${ghQuery}&sort=created&order=desc&per_page=15`,
      { headers },
      fetchFn,
    )
    for (const item of Array.isArray(ghResp?.items) ? ghResp.items : []) {
      const id = `GH-${item.number}`
      if (existingIds.has(id) || item.pull_request) continue
      const title = sanitizePublicText(item.title, 130)
      const snippet = sanitizePublicText(item.body || item.title, 140)
      if (!title || !snippet) continue
      const reactions = Number(item.reactions?.total_count || 0)
      const comments = Number(item.comments || 0)
      // Precision filter: require community signal (comments >= 2 or reactions >= 3) or closed/confirmed tag
      if (comments < 2 && reactions < 3) continue
      const layerInfo = classifyCandidateOrthogonal(title, snippet)
      candidates.push({
        id,
        platform: 'github_issue',
        date: String(item.created_at || '').slice(0, 10),
        issue_state: item.state || 'open',
        comments,
        reactions,
        url: item.html_url,
        title,
        summary_draft: snippet,
        ...layerInfo,
      })
    }

    // 2. Scan Hacker News Algolia for high-signal discussions (points >= 30)
    const hnResp = await safeFetchJson(
      'https://hn.algolia.com/api/v1/search_by_date?query=%22claude%22%20(%22refusal%22%20OR%20%22unable%20to%20respond%22%20OR%20%22usage%20policy%22%20OR%20%22banned%22)&tags=story&numericFilters=points%3E%3D30&hitsPerPage=10',
      {},
      fetchFn,
    )
    for (const hit of Array.isArray(hnResp?.hits) ? hnResp.hits : []) {
      const id = `HN-${hit.objectID}`
      if (existingIds.has(id)) continue
      const title = sanitizePublicText(hit.title, 130)
      if (!title) continue
      const layerInfo = classifyCandidateOrthogonal(title, title)
      candidates.push({
        id,
        platform: 'hacker_news',
        date: String(hit.created_at || '').slice(0, 10),
        issue_state: 'discussion',
        points: Number(hit.points || 0),
        comments: Number(hit.num_comments || 0),
        url: `https://news.ycombinator.com/item?id=${hit.objectID}`,
        title,
        summary_draft: title,
        ...layerInfo,
      })
    }

    // 3. Freshness check on open GitHub cases (sample up to 8 newest open issues to respect rate limits)
    const freshnessUpdates = []
    const openGhCases = Object.values(active.casesById || {})
      .filter((c) => c.platform === 'github_issue' && c.issueState === 'open' && /^GH-\d+$/.test(c.id))
      .sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')))
      .slice(0, 8)
    for (const c of openGhCases) {
      const num = c.id.slice(3)
      try {
        const issue = await safeFetchJson(
          `https://api.github.com/repos/anthropics/claude-code/issues/${num}`,
          { headers },
          fetchFn,
        )
        if (issue?.state === 'closed') {
          freshnessUpdates.push({
            id: c.id,
            previousState: c.issueState,
            upstreamState: 'closed',
            stateReason: issue.state_reason || 'completed',
            proposedStatus: issue.state_reason === 'completed' ? 'resolved' : 'partially_outdated',
            url: c.url,
          })
        }
      } catch {}
    }

    if (!candidates.length && !freshnessUpdates.length) {
      return {
        ok: true,
        status: 'no_changes',
        message: '已完成公域（GitHub + HN）高精度扫描与现存案例时效巡检，暂无新增高置信候选项或状态变更。',
        candidatesCount: 0,
        freshnessUpdatesCount: 0,
      }
    }

    if (!cfg.githubToken) {
      return {
        ok: false,
        status: 'token_missing',
        error: '已发现增量候选项，但尚未配置 kbSync.githubToken（account-bans-kb Fine-grained PAT），无法自动提 PR。',
        candidatesCount: candidates.length,
        freshnessUpdatesCount: freshnessUpdates.length,
        candidates: candidates.slice(0, 10),
        freshnessUpdates,
      }
    }

    // 4. Open GitOps PR on `xidongyuandong/account-bans-kb` (NEVER push directly to `main`)
    const stamp = new Date(now).toISOString().replace(/[-:T]/g, '').slice(0, 14)
    const branchName = `kb-sync/${stamp}`
    const mainRef = await safeFetchJson(
      `https://api.github.com/repos/${cfg.repo}/git/ref/heads/${encodeURIComponent(cfg.branch)}`,
      { headers },
      fetchFn,
    )
    const baseSha = mainRef?.object?.sha
    if (!baseSha || !SHA_RE.test(baseSha)) throw new Error('invalid_base_sha')

    await safeFetchJson(
      `https://api.github.com/repos/${cfg.repo}/git/refs`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ ref: `refs/heads/${branchName}`, sha: baseSha }),
      },
      fetchFn,
    )

    const proposalPayload = {
      schemaVersion: 'kb-incremental-proposal-v1',
      generatedAt: new Date(now).toISOString(),
      triggeredBy: String(actor || 'admin'),
      baseCommitSha: baseSha,
      candidates,
      freshnessUpdates,
    }
    const proposalPath = `proposals/incremental-${stamp}.json`
    const proposalJson = JSON.stringify(proposalPayload, null, 2) + '\n'
    if (SECRET_RE.test(proposalJson) || INTERNAL_MECHANISM_RE.test(proposalJson)) {
      throw new Error('proposal_failed_security_gate')
    }

    await safeFetchJson(
      `https://api.github.com/repos/${cfg.repo}/contents/${proposalPath}`,
      {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          message: `kb-sync: incremental public UGC proposal (${candidates.length} candidates, ${freshnessUpdates.length} freshness updates)`,
          content: Buffer.from(proposalJson, 'utf8').toString('base64'),
          branch: branchName,
        }),
      },
      fetchFn,
    )

    const prLines = [
      `## 公域 UGC 知识库增量采集提案（${stamp}）`,
      '',
      `- 触发人：\`${actor}\`（管理员后台一键触发，零租户数据出网）`,
      `- 新增高置信候选案例：**${candidates.length}** 条`,
      `- 既有案例时效状态变更：**${freshnessUpdates.length}** 条`,
      '',
      '### 候选案例清单（待人工按四层正交准确率门禁审阅）',
      ...candidates.slice(0, 12).map(
        (c) => `- **${c.id}** (${c.date}, ${c.primaryLayer} / ${c.subRootCauseIds.join(', ')}): ${c.title} — ${c.url}`,
      ),
      '',
      ...(freshnessUpdates.length
        ? [
            '### 既有案例状态变更（上游已关闭）',
            ...freshnessUpdates.map((u) => `- **${u.id}**: \`${u.previousState}\` → \`${u.upstreamState}\` (${u.stateReason})，建议标注 \`${u.proposedStatus}\``),
            '',
          ]
        : []),
      '### 人工 Review 与上线闭环',
      '1. 审阅本 PR 中有效案例并合入 `cases.jsonl` 后运行 `python3 scripts/ugc_refusal_kb.py build && validate && export-node-catalog --out dist/recovery-ugc-catalog.json` 更新 `dist/manifest.sha256`。',
      '2. 确认 GitHub Actions `account-bans-kb CI` 全绿后 Merge 到 `main`。',
      '3. 在【自助解封】管理员面板点击「同步 `main` 正式库热生效」，服务端将校验 SHA-256 并原子切换生效。',
    ]

    const pr = await safeFetchJson(
      `https://api.github.com/repos/${cfg.repo}/pulls`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          title: `kb-sync(${stamp}): +${candidates.length} 公域候选案例 / ${freshnessUpdates.length} 条时效变更`,
          head: branchName,
          base: cfg.branch,
          body: prLines.join('\n'),
        }),
      },
      fetchFn,
    )

    return {
      ok: true,
      status: 'pr_created',
      prNumber: pr.number,
      prUrl: pr.html_url,
      branch: branchName,
      candidatesCount: candidates.length,
      freshnessUpdatesCount: freshnessUpdates.length,
      message: `已在 ${cfg.repo} 创建 PR #${pr.number}（新增候选 ${candidates.length} 条，时效变更 ${freshnessUpdates.length} 条），请人工 Review 并 Merge 后同步热生效。`,
    }
  } finally {
    lockState.inFlight = false
  }
}

export async function deployKbFromMain(policy, { fetchFn = fetch, now = Date.now(), actor = 'admin' } = {}) {
  if (lockState.inFlight) {
    return { ok: false, status: 'busy', error: '已有知识库同步任务正在执行，请稍候。' }
  }
  lockState.inFlight = true
  try {
    const cfg = resolveKbSyncConfig(policy)
    const headers = ghHeaders(cfg.githubToken)

    // 1. Resolve latest `main` commit SHA
    const commit = await safeFetchJson(
      `https://api.github.com/repos/${cfg.repo}/commits/${encodeURIComponent(cfg.branch)}`,
      { headers },
      fetchFn,
    )
    const sha = String(commit?.sha || '')
    if (!SHA_RE.test(sha)) throw new Error('invalid_main_sha')
    const shortSha = sha.slice(0, 12)

    // 2. Fetch `dist/manifest.sha256`
    const manifestResp = await safeFetchJson(
      `https://api.github.com/repos/${cfg.repo}/contents/dist/manifest.sha256?ref=${sha}`,
      { headers },
      fetchFn,
    )
    const manifestBuf = Buffer.from(String(manifestResp?.content || '').replace(/\s+/g, ''), 'base64')
    const manifest = JSON.parse(manifestBuf.toString('utf8'))
    if (manifest?.schemaVersion !== 'account-bans-kb-manifest-v1' || !manifest.files?.['dist/recovery-ugc-catalog.json']) {
      throw new Error('invalid_manifest_schema')
    }

    // 3. Download and SHA-256-verify every manifest artifact
    const downloaded = new Map()
    for (const relPath of SYNC_FILES) {
      const expectedSha = manifest.files[relPath]
      if (!expectedSha || !/^[0-9a-f]{64}$/.test(expectedSha)) {
        throw new Error(`missing_manifest_hash:${relPath}`)
      }
      const fileResp = await safeFetchJson(
        `https://api.github.com/repos/${cfg.repo}/contents/${relPath}?ref=${sha}`,
        { headers },
        fetchFn,
      )
      const buf = Buffer.from(String(fileResp?.content || '').replace(/\s+/g, ''), 'base64')
      const actualSha = sha256Hex(buf)
      if (actualSha !== expectedSha) {
        throw new Error(`sha256_mismatch:${relPath}`)
      }
      const text = buf.toString('utf8')
      if (SECRET_RE.test(text) || INTERNAL_MECHANISM_RE.test(text)) {
        throw new Error(`security_gate_failed:${relPath}`)
      }
      downloaded.set(relPath, buf)
    }

    for (const relPath of OPTIONAL_SYNC_FILES) {
      const expectedSha = manifest.files[relPath]
      if (!expectedSha || !/^[0-9a-f]{64}$/.test(expectedSha)) continue
      const fileResp = await safeFetchJson(
        `https://api.github.com/repos/${cfg.repo}/contents/${relPath}?ref=${sha}`,
        { headers },
        fetchFn,
      )
      const buf = Buffer.from(String(fileResp?.content || '').replace(/\s+/g, ''), 'base64')
      if (sha256Hex(buf) !== expectedSha) throw new Error(`sha256_mismatch:${relPath}`)
      const text = buf.toString('utf8')
      if (SECRET_RE.test(text) || INTERNAL_MECHANISM_RE.test(text)) throw new Error(`security_gate_failed:${relPath}`)
      downloaded.set(relPath, buf)
    }

    // 4. Validate catalog schema & minimum case count before touching disk
    const catalogJson = JSON.parse(downloaded.get('dist/recovery-ugc-catalog.json').toString('utf8'))
    if (
      catalogJson?.schemaVersion !== 'recovery-ugc-catalog-v1' ||
      !catalogJson.casesById ||
      Object.keys(catalogJson.casesById).length < 50
    ) {
      throw new Error('invalid_catalog_content')
    }

    // 5. Write immutable history snapshot and atomically swap `<dataDir>/current`
    const snapDir = join(cfg.dataDir, 'history', shortSha)
    const stageDir = join(cfg.dataDir, 'history', `.stage-${shortSha}-${Date.now()}`)
    mkdirSync(join(stageDir, 'scripts'), { recursive: true })
    writeFileSync(join(stageDir, 'recovery-ugc-catalog.json'), downloaded.get('dist/recovery-ugc-catalog.json'))
    if (downloaded.has('dist/kb-graph-data.json')) {
      writeFileSync(join(stageDir, 'kb-graph-data.json'), downloaded.get('dist/kb-graph-data.json'))
    }
    writeFileSync(join(stageDir, 'manifest.sha256'), manifestBuf)
    for (const relPath of SYNC_FILES) {
      if (relPath === 'dist/recovery-ugc-catalog.json') continue
      writeFileSync(join(stageDir, relPath), downloaded.get(relPath))
    }
    const meta = {
      sha,
      shortSha,
      repo: cfg.repo,
      branch: cfg.branch,
      deployedAt: new Date(now).toISOString(),
      deployedBy: String(actor || 'admin'),
      caseCount: Object.keys(catalogJson.casesById).length,
      entityCount: catalogJson.entityCount || Object.keys(catalogJson.entitiesById || {}).length,
      sourceExportSha256: String(catalogJson.sourceExportSha256 || ''),
      manifestSha256: sha256Hex(manifestBuf),
      freshnessCounts: catalogJson.freshnessCounts || {},
    }
    writeFileSync(join(stageDir, 'deploy-meta.json'), JSON.stringify(meta, null, 2) + '\n')

    if (existsSync(snapDir)) {
      rmSync(snapDir, { recursive: true, force: true })
    }
    renameSync(stageDir, snapDir)
    atomicSwapCurrent(cfg.dataDir, snapDir)

    return {
      ok: true,
      status: 'deployed',
      ...meta,
      message: `已从 ${cfg.repo}@${shortSha} 校验 SHA-256 并原子热生效（${meta.caseCount} 条案例 / ${meta.entityCount} 个四层实体），规则引擎与云端 Codex Agent 已生效。`,
    }
  } finally {
    lockState.inFlight = false
  }
}

export function rollbackKbVersion(policy, targetSha, { now = Date.now(), actor = 'admin' } = {}) {
  const cfg = resolveKbSyncConfig(policy)
  const history = listHistorySnapshots(cfg.dataDir)
  let chosen = null
  if (typeof targetSha === 'string' && targetSha.trim()) {
    const clean = targetSha.trim()
    if (!SHA_RE.test(clean)) {
      return { ok: false, error: '目标版本号格式非法。' }
    }
    chosen = history.find((h) => h.shortSha === clean || h.sha === clean) || null
  } else {
    // Default: roll back to the previous history snapshot different from current.
    const currentMeta = readDeployMeta(join(cfg.dataDir, 'current'))
    chosen = history.find((h) => h.shortSha !== currentMeta?.shortSha) || null
  }
  if (!chosen) {
    return { ok: false, error: '未找到可回滚的历史版本快照。' }
  }
  const snapDir = join(cfg.dataDir, 'history', chosen.shortSha)
  const catalogPath = join(snapDir, 'recovery-ugc-catalog.json')
  if (!existsSync(catalogPath)) {
    return { ok: false, error: '历史快照文件缺失，拒绝回滚。' }
  }
  const rawText = readFileSync(catalogPath, 'utf8')
  if (SECRET_RE.test(rawText) || INTERNAL_MECHANISM_RE.test(rawText)) {
    return { ok: false, error: '历史快照安全校验未通过，拒绝回滚。' }
  }
  const parsed = JSON.parse(rawText)
  if (parsed?.schemaVersion !== 'recovery-ugc-catalog-v1' || Object.keys(parsed.casesById || {}).length < 50) {
    return { ok: false, error: '历史快照结构无效，拒绝回滚。' }
  }

  atomicSwapCurrent(cfg.dataDir, snapDir)
  return {
    ok: true,
    status: 'rolled_back',
    shortSha: chosen.shortSha,
    sha: chosen.sha,
    rolledBackAt: new Date(now).toISOString(),
    rolledBackBy: String(actor || 'admin'),
    caseCount: Object.keys(parsed.casesById).length,
    message: `已原子回滚至历史版本 ${chosen.shortSha}（${Object.keys(parsed.casesById).length} 条案例），规则引擎与云端 Codex Agent 已热切换。`,
  }
}
