import { classify } from './recovery-decision.mjs'
import { normalizeGatewayNotice } from './recovery-diagnostics-4d.mjs'

// Only project allowlisted, non-content signals. Never hand the summary, message,
// provider identifier, fingerprint, or the raw intercept object to an API caller.
const object = field => "(CASE WHEN octet_length("+field+")<=65536 AND "+field+" IS JSON OBJECT THEN "+field+"::jsonb END)"
const arch=object('e.summary_json')
const detail=object('u.error_details')
const intercept=object('u.intercept')
const fromArchive=object("(ar.summary->>'error_details')")
const safeTokens=(value)=>"(CASE WHEN "+value+" ~ '^[a-z0-9_:-]{1,64}$' THEN "+value+" END)"
export const nativeFields=`
 u.attempt_count,u.final_state,u.stop_reason,u.error_code,u.status,u.upstream_status,u.via,
 COALESCE(det.fields->>'risk_bucket',ad.fields->>'risk_bucket') risk_bucket,
 det.fields->>'upstream_400_action' AS temp_action,
 det.gate->>'kind' intercept_kind,det.gate->>'by' intercept_by,
 CASE WHEN det.gate->>'keyword' IN ('device','session','similar','exact','tool') THEN det.gate->>'keyword' END AS intercept_keyword,
 lk.reason,ar.summary IS NOT NULL archived,
 COALESCE((ar.summary->>'final_state' <> u.final_state) OR
 (ar.summary->>'stop_reason' <> u.stop_reason) OR
 (ad.fields->>'risk_bucket' <> det.fields->>'risk_bucket'),false) AS conflict,
 (u.attempt_count=0 AND EXISTS(SELECT 1 FROM request_attempts t WHERE t.request_id=u.request_id)) AS attempt_seen,
 CASE WHEN u.attempt_count=1 AND u.stop_reason='refusal' THEN
   COALESCE((SELECT CASE WHEN count(*)>0 THEN count(*)=1 AND bool_and(NULLIF(t.provider_request_id,'') IS NOT NULL) END
     FROM request_attempts t WHERE t.request_id=u.request_id),
    (ar.summary IS NOT NULL AND CASE WHEN octet_length(e.attempts_json)<=65536 AND e.attempts_json IS JSON ARRAY THEN
      jsonb_array_length(e.attempts_json::jsonb)=1 AND
      COALESCE(e.attempts_json::jsonb->0->>'request_id',u.request_id)=u.request_id AND
      NULLIF(e.attempts_json::jsonb->0->>'provider_request_id','') IS NOT NULL END),false)
   ELSE false END AS has_provider`

export const nativeJoins=`
 LEFT JOIN refusal_evidence_logs e ON e.request_id=u.request_id
 LEFT JOIN LATERAL (SELECT ${arch} AS j OFFSET 0) raw ON true
 LEFT JOIN LATERAL (SELECT raw.j AS summary WHERE raw.j->>'user_id'=u.user_id
    AND raw.j->>'api_key_id'=u.api_key_id AND raw.j->>'request_id'=u.request_id
    AND raw.j->>'session_id'=u.session_id AND raw.j->>'inbound_device_id'=u.inbound_device_id
    AND raw.j->>'created_at'=u.created_at OFFSET 0) ar ON true
 LEFT JOIN LATERAL (SELECT ${detail} AS fields, ${intercept} AS gate OFFSET 0) det ON true
 LEFT JOIN LATERAL (SELECT ${fromArchive} AS fields OFFSET 0) ad ON true
 LEFT JOIN LATERAL (SELECT CASE WHEN count(distinct d.reason)=1 THEN min(${safeTokens('d.reason')}) END reason
   FROM refusal_device_blocks d WHERE d.source_request_id=u.request_id AND d.session_id=u.session_id AND u.session_id<>''
   AND ((d.subject_kind='device' AND d.identity_value=u.inbound_device_id) OR
      (d.subject_kind='session' AND d.identity_value=u.session_id))) lk ON true`

// Facts require a live owner/key anchor. When usage_logs has aged out an active/permanent
// lock's source_request_id, fall back safely to refusal_evidence_logs.summary_json.
export async function readFacts(db,cfg,r,ms){
 if(!r.request_id||r.user_id!==cfg.owner||!r.api_key_id)return null
 const nowIso=new Date(ms).toISOString()
 const {rows}=await db.query(`/* ev_fallback_anchor */ WITH anchor AS (
   SELECT u.request_id,u.user_id,u.api_key_id,u.session_id,u.inbound_device_id,u.created_at,
     u.attempt_count,u.final_state,u.stop_reason,u.error_code,u.status,u.upstream_status,u.via,
     u.error_details::text AS error_details,u.intercept::text AS intercept
   FROM usage_logs u
   WHERE u.user_id=$1 AND u.api_key_id=$2 AND u.request_id=$3 AND u.created_at=$4
     AND u.session_id IS NOT DISTINCT FROM $5 AND u.inbound_device_id IS NOT DISTINCT FROM $6
   UNION ALL
   SELECT rel.request_id,
     rel.j->>'user_id' AS user_id,
     rel.j->>'api_key_id' AS api_key_id,
     rel.j->>'session_id' AS session_id,
     rel.j->>'inbound_device_id' AS inbound_device_id,
     COALESCE(rel.j->>'created_at',rel.j->>'ts') AS created_at,
     CASE WHEN (rel.j->>'attempt_count') ~ '^-?[0-9]{1,6}$' THEN (rel.j->>'attempt_count')::int ELSE 1 END AS attempt_count,
     COALESCE(rel.j->>'final_state','rejected') AS final_state,
     rel.j->>'stop_reason' AS stop_reason,
     rel.j->>'error_code' AS error_code,
     CASE WHEN (rel.j->>'status') ~ '^[0-9]{3}$' THEN (rel.j->>'status')::int ELSE 400 END AS status,
     CASE WHEN (rel.j->>'upstream_status') ~ '^[0-9]{3}$' THEN (rel.j->>'upstream_status')::int END AS upstream_status,
     rel.j->>'via' AS via,
     CASE WHEN jsonb_typeof(rel.j->'error_details')='object' THEN (rel.j->'error_details')::text END AS error_details,
     CASE WHEN jsonb_typeof(rel.j->'intercept')='object' THEN (rel.j->'intercept')::text END AS intercept
   FROM (
     SELECT e0.request_id,${object('e0.summary_json')} AS j
     FROM refusal_evidence_logs e0 WHERE e0.request_id=$3
   ) rel
   WHERE NOT EXISTS (SELECT 1 FROM usage_logs u0 WHERE u0.request_id=$3 AND u0.user_id=$1)
     AND rel.j IS NOT NULL
     AND rel.j->>'user_id'=$1 AND rel.j->>'api_key_id'=$2 AND rel.j->>'request_id'=$3
     AND COALESCE(rel.j->>'created_at',rel.j->>'ts')=$4
     AND (rel.j->>'session_id') IS NOT DISTINCT FROM $5
     AND (rel.j->>'inbound_device_id') IS NOT DISTINCT FROM $6
 )
 SELECT ${nativeFields},
   f.device_source, f.scoped_session_source, f.device_expired,f.violations,f.hit_count,
   EXISTS (SELECT 1 FROM refusal_session_blocks v WHERE v.source_request_id=u.request_id AND v.session_id=u.session_id) session_source,
   EXISTS (SELECT 1 FROM refusal_guards g WHERE g.source_request_id=u.request_id) cache_source,
   hits.session_hits,hits.device_hits,hits.session_hits+hits.device_hits local_hits
 FROM anchor u ${nativeJoins}
 LEFT JOIN LATERAL (
   SELECT count(*) FILTER (WHERE b.subject_kind='device')=1 device_source,
     bool_or(b.subject_kind='session') AS scoped_session_source,
     bool_or(b.subject_kind='device' AND b.expires_at IS NOT NULL AND b.expires_at<=$7) device_expired,
     max(b.expires_at) FILTER (WHERE b.subject_kind='device') until_at,
     max(b.violations) FILTER (WHERE b.subject_kind='device')::int violations,
     max(b.hit_count) FILTER (WHERE b.subject_kind='device')::int hit_count
    FROM refusal_device_blocks b WHERE b.source_request_id=u.request_id AND b.session_id=u.session_id AND u.session_id<>''
      AND ((b.subject_kind='device' AND b.identity_value=u.inbound_device_id AND u.inbound_device_id<>'')
       OR (b.subject_kind='session' AND b.identity_value=u.session_id))
 ) f ON true
 LEFT JOIN LATERAL (SELECT count(*) FILTER(WHERE p.final_state='refusal_device')::int device_hits,
   count(*) FILTER(WHERE p.final_state='refusal_session' AND p.session_id=u.session_id)::int session_hits
   FROM usage_logs p WHERE f.device_source AND p.user_id=u.user_id AND p.api_key_id=u.api_key_id
    AND p.inbound_device_id=u.inbound_device_id AND p.created_at>u.created_at AND p.created_at<LEAST($7,coalesce(f.until_at,$7))
    AND p.attempt_count=0 AND p.final_state IN ('refusal_device','refusal_session')) hits ON true
 WHERE EXISTS(SELECT 1 FROM api_keys ak WHERE ak.user_id=u.user_id
     AND ak.status='active' AND ak.deleted_at IS NULL AND (ak.expires_at IS NULL OR ak.expires_at>$7))
 LIMIT 2`,[cfg.owner,r.api_key_id,r.request_id,r.created_at,r.session_id,r.inbound_device_id,nowIso])
 if(rows.length!==1)return null
 const x=rows[0]
 if(r.original&&(!x.device_source||x.reason!==r.reason))x.conflict=true
 const decision=classify(x,[],ms)
 if(!x.conflict&&r.session_id&&r.inbound_device_id&&['device_block','session_block'].includes(decision.stage)){
   const session=decision.stage==='session_block'
   const {rows:parents}=await db.query(`WITH origins AS (
     SELECT source_request_id AS rid FROM refusal_device_blocks b
     WHERE (($6 AND b.subject_kind='session' AND b.identity_value=$4 AND b.session_id=$4)
        OR (NOT $6 AND b.subject_kind='device' AND b.identity_value=$3))
       AND b.first_seen_at<$5 AND (b.expires_at IS NULL OR b.expires_at>$5)
     UNION SELECT source_request_id FROM refusal_session_blocks WHERE $6 AND session_id=$4
   ) SELECT DISTINCT u.request_id,u.created_at FROM origins o JOIN usage_logs u ON u.request_id=o.rid
     WHERE u.user_id=$1 AND u.inbound_device_id=$3 AND u.created_at<$5
       AND (NOT $6 OR u.session_id=$4) AND u.request_id<>'' AND u.request_id<>$7
       AND NOT EXISTS(SELECT 1 FROM risk_device_aliases a JOIN refusal_device_blocks d ON d.device_id=a.device_key WHERE d.identity_value=$3)
       AND NOT EXISTS(SELECT 1 FROM usage_logs p WHERE p.inbound_device_id=$3 AND
         p.user_id IS DISTINCT FROM $1) LIMIT 2`,
     [cfg.owner,r.api_key_id,r.inbound_device_id,r.session_id,r.created_at,session,r.request_id])
   if(parents.length===1)x.source=parents[0]
 }
 return x
}

// These are public status signals. A gateway message is never a verbatim provider statement.
export function responseFacts(row,entry,attempts=[]) {
 const lines=[]
 const n=row.attempt_count
 if(Number.isSafeInteger(n)&&n>=0)lines.push(n===0?'本次未出站。':'记录出站 '+n+' 次。')
 for(const t of attempts){
   if(t.request_id!==row.request_id||!Number.isSafeInteger(t.attempt_no)||t.attempt_no<1||t.attempt_no>n)continue
   const status=Number.isInteger(t.upstream_status)&&t.upstream_status>=100&&t.upstream_status<=599?' · HTTP '+t.upstream_status:''
   lines.push('第 '+t.attempt_no+' 次尝试'+status)
 }
 if(['tool_use','end_turn','refusal','max_tokens','stop_sequence'].includes(row.stop_reason))
   lines.push('记录的停止状态 · '+row.stop_reason)
 if(!row.conflict && n===1 && attempts.length<=1 && attempts.every(t=>t.request_id===row.request_id&&t.attempt_no===1)){
   const allowed=new Set(['Unable to Respond','Unable to respond','I am unable to respond to this request.','I cannot respond to this request.'])
   const normalizedNotice=normalizeGatewayNotice(entry?.notice,row)
   if(normalizedNotice)lines.push('网关记录的提示 · '+normalizedNotice)
   if(entry?.responseAttempt===1 && allowed.has(entry?.reply))lines.push('本次可见响应 · '+entry.reply)
 }
 if(!lines.some(s=>s.startsWith('本次可见响应')))lines.push('没有可核实的可见响应原句。')
 if(row.has_provider&&row.stop_reason==='refusal'&&n===1&&!row.conflict)lines.push('提供方记录有拒答停止信号，未指向具体行。')
 return lines
}
