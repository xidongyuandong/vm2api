/**
 * Pure query-term normalization and IP/keyword filtering for `GET /api/panel/proxies`.
 * Credentials are never present in public proxy snapshots and are stripped if pasted in a query.
 */

const VALID_PORT = (s) => /^\d+$/.test(s) && +s >= 1 && +s <= 65535

export function normalizeProxyQueryTerms(raw) {
  const q = String(raw || '').trim().toLowerCase()
  if (!q) return []
  const scheme = q.match(/^[a-z][a-z0-9+.-]*:\/\/(.*)$/)
  const authority = scheme ? scheme[1].split(/[/?#]/, 1)[0] : q
  const candidate = authority.slice(authority.lastIndexOf('@') + 1)

  const bracket = candidate.match(/^\[([^\]]+)\](?::(\d+)(?::.*)?)?$/)
  if (bracket) {
    const [, host, port] = bracket
    if (!port) return [host]
    if (VALID_PORT(port)) return [`[${host}]:${Number(port)}`]
    return [`[${host}]:${port}`]
  }

  // Match parse_socks5_line: exclude bare IPv6 first, then prefer host:port:user:pass and user:pass:host:port.
  const parts = candidate.split(':')
  const n = parts.length
  if (n >= 3 && !URL.canParse(`http://[${candidate}]/`)) {
    const isHost = (s) => !!s && !/^\d+$/.test(s)
    if (isHost(parts[0]) && VALID_PORT(parts[1])) {
      return [`${parts[0]}:${Number(parts[1])}`]
    }
    if (n >= 4 && isHost(parts[n - 2]) && VALID_PORT(parts[n - 1])) {
      return [`${parts[n - 2]}:${Number(parts[n - 1])}`]
    }
  }
  return [candidate]
}

function proxyHostEndpoint(prx) {
  const host = String(prx?.host || '').trim()
  if (!host) return ''
  const formatted = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
  return prx?.port != null && String(prx.port).trim() !== '' ? `${formatted}:${prx.port}` : formatted
}

function matchesAnyProxyTerm(haystack, terms) {
  if (!terms.length) return true
  return haystack.some((val) => {
    if (val == null || val === '') return false
    const lower = String(val).toLowerCase()
    return terms.some((term) =>
      term.startsWith('[') && term.includes(']:') ? lower === term : lower.includes(term),
    )
  })
}

export function filterPanelProxies(proxies, { ip = '', q = '' } = {}) {
  const list = Array.isArray(proxies) ? proxies : []
  const ipTerms = normalizeProxyQueryTerms(ip)
  const qTerms = normalizeProxyQueryTerms(q)
  if (!ipTerms.length && !qTerms.length) return list

  return list.filter((prx) => {
    if (ipTerms.length) {
      const ipHay = [prx?.host, proxyHostEndpoint(prx), prx?.geo?.ip, prx?.geo_v6?.ip]
      if (!matchesAnyProxyTerm(ipHay, ipTerms)) return false
    }
    if (qTerms.length) {
      const boundIds = Array.isArray(prx?.bound_vm_ids)
        ? prx.bound_vm_ids
        : prx?.bound_vm_id
          ? [prx.bound_vm_id]
          : []
      const qHay = [
        prx?.id,
        prx?.host,
        proxyHostEndpoint(prx),
        prx?.label,
        prx?.node_name,
        prx?.node_id,
        ...boundIds,
        prx?.geo?.ip,
        prx?.geo?.country,
        prx?.geo?.country_code,
        prx?.geo?.city,
        prx?.geo?.region,
        prx?.geo?.timezone,
        prx?.geo?.isp,
        prx?.geo_v6?.ip,
        prx?.geo_v6?.country,
        prx?.geo_v6?.country_code,
        prx?.geo_v6?.city,
        prx?.geo_v6?.region,
        prx?.geo_v6?.timezone,
        prx?.geo_v6?.isp,
      ]
      if (!matchesAnyProxyTerm(qHay, qTerms)) return false
    }
    return true
  })
}
