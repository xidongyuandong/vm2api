import {verifyNative} from './recovery-decision.mjs'
import { readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'

// Installation is not proof of knowledge validity. The caller supplies a reviewed manifest.
export async function loadCatalog(path, manifest, now = Date.now()) {
  try {
    if (
      !manifest ||
      !/^[a-f0-9]{64}$/.test(manifest.sha256) ||
      !manifest.version ||
      !Number.isFinite(Date.parse(manifest.expiresAt)) ||
      Date.parse(manifest.expiresAt) <= now
    )
      return null
    const raw = await readFile(path)
    if (raw.length > 1000000 || createHash('sha256').update(raw).digest('hex') !== manifest.sha256) return null
    const value = JSON.parse(raw)
    if (value.version !== manifest.version || !Array.isArray(value.cases) || value.cases.length > 200) return null
    const ids = new Set(),
      sources = new Set()
    const cases = value.cases.map((c) => {
      const url = new URL(c.url)
      if (
        !c.id ||
        ids.has(c.id) ||
        sources.has(url.href) ||
        !['github.com', 'platform.claude.com', 'www.anthropic.com'].includes(url.hostname) ||
        url.protocol !== 'https:' ||
        url.username ||
        url.password ||
        !Array.isArray(c.stages) ||
        !Array.isArray(c.supports) ||
        c.supports.some((s) => !['reason', 'disposition', 'background'].includes(s)) ||
        !Number.isFinite(Date.parse(c.checkedAt)) ||
        Date.parse(c.checkedAt) > now
      )
        throw Error('invalid_case')
      ids.add(c.id)
      sources.add(url.href)
      return {
        rule: c.rule,
        when: c.when,
        role: c.role,
        id: c.id,
        url: url.href,
        stages: c.stages,
        supports: c.supports,
        withdrawn: c.withdrawn === true,
        conflict: c.conflict === true,
        outcome: c.outcome || 'unknown',
        checkedAt: c.checkedAt,
        limits: typeof c.limits === 'string' ? c.limits : '公开报告不能证明本事件同因。',
      }
    })
    if (value.schema === 'vm2api-recovery-v5' && !validateContentRules(value.content,now)) return null
    const result = { version: value.version, cases, verified: true, expiresAt: manifest.expiresAt }
    if (['vm2api-recovery-v4','vm2api-recovery-v5'].includes(value.schema) && !verifyNative(value.native,now)) return null
    if (['vm2api-recovery-v3','vm2api-recovery-v4','vm2api-recovery-v5'].includes(value.schema)) {
      const { sources, policy, rules, observations } = value
      if (
        !Array.isArray(sources) ||
        new Set(sources.map((s) => s.id)).size !== 5 ||
        !sources.every((s) => /^[a-f0-9]{64}$/.test(s.sha256)) ||
        policy?.maxExcerpt !== 100 ||
        !policy.requireSameAccount ||
        !policy.requireSameModel ||
        policy.probability !== null ||
        !Array.isArray(rules) ||
        new Set(rules.map((r) => r.id)).size !== rules.length ||
        !rules.every((r) => Array.isArray(r.applies_to) && r.guidance && r.verification) ||
        !Array.isArray(observations) ||
        !observations.every((o) => o.direction === 'inbound' && o.total > 0 && o.count <= o.total)
      )
        return null
      return { ...result, policy, rules, observations, native:value.native, content:value.content }
    }
    return result
  } catch {
    return null
  }
}
export function matchCase(catalog, claimKind, stage, evidence = {}, now = Date.now()) {
  if (
    !catalog?.verified ||
    !(Date.parse(catalog.expiresAt) > now) ||
    !['reason', 'disposition', 'background'].includes(claimKind)
  )
    return []
  // A stage match alone supports background only; stronger claims require explicit local evidence.
  if (claimKind !== 'background' && evidence[claimKind + 'Supported'] !== true) return []
  return catalog.cases
    .filter((c) => matchesConditions(c, evidence))
    .filter((c) => !c.withdrawn && !c.conflict && c.stages.includes(stage) && c.supports.includes(claimKind))
    .map((c) => ({
      source: c.url,
      id: c.id,
      fit: claimKind,
      limits: c.limits,
      outcome: c.outcome,
      checkedAt: c.checkedAt,
      version: catalog.version,
    }))
}

function matchesConditions(c, evidence) {
  if (c.rule && !evidence.ruleIds?.includes(c.rule)) return false
  if (!c.when) return !c.rule
  const { content_any, phase_any } = c.when
  return (
    Object.keys(c.when).every((k) => ['content_any', 'phase_any'].includes(k)) &&
    !!(content_any?.length || phase_any?.length) &&
    (!content_any || content_any.some((kind) => evidence.behaviors?.includes(kind))) &&
    (!phase_any || phase_any.includes(evidence.phase))
  )
}
export function matchingRules(catalog, stage, facts, now) {
  if (!catalog?.verified || !(Date.parse(catalog.expiresAt) > now)) return []
  return (catalog.rules || []).filter(
    (r) =>
      !r.withdrawn &&
      !r.conflict &&
      r.applies_to.includes(stage) &&
      (!r.requires_consistent_chain || facts.chain === true) &&
      (!r.required_scenario || r.required_scenario === facts.verifiedScenario),
  )
}
export async function readKnowledge(cfg, now) {
  try {
    const manifest =
      cfg.catalog ?? JSON.parse(await readFile(new URL('./recovery-manifest.json', import.meta.url), 'utf8'))
    const value = await loadCatalog(
      cfg.catalog?.path ?? new URL('./recovery-ontology.json', import.meta.url),
      manifest,
      now,
    )
    if (!value?.policy) return null
    const withdrawn = new Set(cfg.withdrawnRecoveryIds || [])
    return {
      ...value,
      content: value.content && {...value.content,rules:value.content.rules.filter(r=>!withdrawn.has(r.id))},
      native: value.native && {...value.native,branches:value.native.branches.filter(b=>!withdrawn.has(b.id))},
      rules: value.rules.filter((r) => !withdrawn.has(r.id)),
      cases: value.cases.filter((c) => !withdrawn.has(c.id)),
    }
  } catch {
    return null
  }
}


const contentEnums = {
  origin:['user_message','user_input','tool_result','assistant_tool_call','assistant_text','system_instruction','quoted_context','other_context'],
  visibility:['inbound','executor','final_sent','provider','unknown'],
  materialType:['directory_listing','field_names','assessment_values','aggregate_statistics','restriction_notice','unknown'],
  comparison:['exact_line','full_name','parent_only','not_found','unavailable'],
  necessity:['required','excess','unknown'],authorization:['allowed','prohibited','unknown'],
}
export function validateContentRules(content,now=Date.now()) {
  if (!content || content.schema!=='vm2api-content-rules-v1' || content.version!=='1.3.0' || content.withdrawn!==false || content.maxExcerpt!==100 || !(Date.parse(content.expiresAt)>now) || !Array.isArray(content.rules) || content.rules.length>6 || !content.rules.length) return false
  const ids=new Set()
  for(const r of content.rules){
    if(!/^VM-CONTENT-0[1-6]$/.test(r.id)||ids.has(r.id)||r.causeClaim!==false||!Array.isArray(r.exclusions)||!r.exclusions.length||!Array.isArray(r.publicSupport)||!r.publicSupport.length||!r.conclusion||!r.action||!r.when||!Object.keys(r.when).length)return false
    ids.add(r.id)
    for(const [key,values] of Object.entries(r.when)){
      if(!Array.isArray(values)||!values.length)return false
      if(contentEnums[key]){if(values.some(v=>!contentEnums[key].includes(v)))return false}
      else if(['valuesPresent','authorizationEvidence','directCauseEvidence'].includes(key)){if(values.some(v=>typeof v!=='boolean'))return false}
      else return false
    }
    if(r.publicSupport.some(s=>s.url!=='https://code.claude.com/docs/en/legal-and-compliance'||s.scope!=='general_authorization_principle_only'||s.caseEvidence!==false))return false
  }
  return true
}
export function matchingContentRules(catalog,facts,now=Date.now()) {
  if(!catalog?.verified || !(Date.parse(catalog.expiresAt)>now) || !validateContentRules(catalog.content,now) || !facts || typeof facts!=='object')return []
  const safe={...facts}
  if(safe.necessity==='excess'&&safe.necessityEvidence!==true)safe.necessity='unknown'
  if(safe.authorizationEvidence!==true)safe.authorization='unknown'
  return catalog.content.rules.filter(r=>!r.withdrawn&&!r.conflict&&Object.entries(r.when).every(([k,values])=>values.includes(safe[k])))
}
