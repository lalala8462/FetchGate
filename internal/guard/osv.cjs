'use strict'

const incomplete = 'osv-evidence-incomplete'
const certificate = 'public-certificate-verification-failed'
// OSV 的更新时间为 UTC 时间戳。日期或版本证据不完整时不得按无风险处理。
function timestamp (value) {
  return typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value) ? Date.parse(value) : NaN
}
const levels = ['unknown', 'low', 'moderate', 'high', 'critical']

// CVSS 3.0/3.1 基础分。可选指标只校验格式，不覆盖基础分。
const metrics = {
  AV: 'NALP', AC: 'LH', PR: 'NLH', UI: 'NR', S: 'UC', C: 'NLH', I: 'NLH', A: 'NLH',
  E: 'XHFPU', RL: 'XUWTO', RC: 'XCRU', CR: 'XHML', IR: 'XHML', AR: 'XHML',
  MAV: 'XNALP', MAC: 'XLH', MPR: 'XNLH', MUI: 'XNR', MS: 'XUC', MC: 'XNLH', MI: 'XNLH', MA: 'XNLH'
}

function cvss (vector) {
  const [version, ...parts] = String(vector).split('/')
  if (!/^CVSS:3\.[01]$/.test(version)) return
  const v = Object.create(null)
  for (const part of parts) {
    const [k, val] = part.split(':')
    if (v[k] || val?.length !== 1 || part !== k + ':' + val || !metrics[k]?.includes?.(val)) return
    v[k] = val
  }
  if (['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'].some(k => !v[k])) return
  const changed = v.S === 'C'
  const weight = { N: 0, L: 0.22, H: 0.56 }
  const iss = 1 - (1 - weight[v.C]) * (1 - weight[v.I]) * (1 - weight[v.A])
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss
  if (impact <= 0) return 0
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v.AV]
  const pr = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[v.PR]
  const exploit = 8.22 * av * (v.AC === 'L' ? 0.77 : 0.44) * pr * (v.UI === 'N' ? 0.85 : 0.62)
  return Math.ceil(Math.min(10, (impact + exploit) * (changed ? 1.08 : 1)) * 10 - 1e-9) / 10
}

function severity (ratings) {
  const ranks = []
  for (const item of ratings) {
    for (const source of [item.database_specific, item.ecosystem_specific]) {
      if (source && Object.hasOwn(source, 'severity')) {
        const level = String(source.severity).toLowerCase().trim()
        ranks.push(level === 'medium' ? 2 : levels.indexOf(level))
      }
    }
    for (const vector of item.severity || []) {
      const s = vector?.type === 'CVSS_V3' ? cvss(vector.score) : undefined
      ranks.push(s == null ? 0 : s >= 9 ? 4 : s >= 7 ? 3 : s >= 4 ? 2 : 1)
    }
  }
  const rank = ranks.reduce((max, n) => Math.max(max, n), 0)
  return rank < 3 && ranks.some(n => n <= 0) ? 0 : rank
}

// 选取不晚于本版本的最后一个 OSV 事件，预发布、构建标识和数值顺序交给 npm。
function applies (compare, version, events) {
  let last, hit, introduced
  let withinLimit
  for (const event of events) {
    const [[type, bound]] = Object.entries(event)
    if (Object.keys(event).length !== 1 || typeof bound !== 'string') throw Error(incomplete)
    if (type === 'introduced') introduced = true
    if (type === 'introduced' && bound === '0') {
      if (!last) hit = true
      continue
    }
    const n = compare(version, bound)
    if (type === 'limit') withinLimit = withinLimit === true || n < 0
    else if (!['introduced', 'fixed', 'last_affected'].includes(type)) throw Error(incomplete)
    else if ((n > 0 || n === 0 && type !== 'last_affected') && (!last || compare(bound, last) > 0)) {
      last = bound
      hit = type === 'introduced'
    }
  }
  if (!introduced) throw Error(incomplete)
  return !!hit && withinLimit !== false
}

// 只认公告自身及匹配条目的结构化恶意标记，关联公告和正文不参与判定。
function malicious (doc, affected) {
  if (doc.id.startsWith('MAL-')) return true
  if (Array.isArray(doc.aliases) && doc.aliases.some(id => typeof id === 'string' && /^MAL-\d{4}-\d+$/.test(id))) return true
  return doc.id.startsWith('GHSA-') && [doc, ...affected].some(item => {
    const ids = item.database_specific?.cwe_ids
    return Array.isArray(ids) && ids.includes('CWE-506')
  })
}

function evaluate (compare, { name, version, refs, failure }, details) {
  const result = { component: 'npm:' + name + '@' + version, rule: 'osv-checked', exitCode: 0 }
  const malware = [], high = [], warnings = []
  const grades = Object.create(null)
  let highest = 0
  for (const id of [...refs.keys()].sort()) {
    const { doc, rule } = details.get(id)
    if (rule === certificate) failure = certificate
    try {
      if (rule || doc?.id !== id || !(timestamp(doc.modified) >= refs.get(id))) throw Error(incomplete)
      if (doc.withdrawn != null) {
        if (timestamp(doc.withdrawn) <= Date.now()) continue
        throw Error(incomplete)
      }
      const affected = doc.affected.filter(a => a.package?.name === name && a.package.ecosystem === 'npm' &&
        (Array.isArray(a.versions) && a.versions.includes(version) || a.ranges?.some(r =>
          ['SEMVER', 'ECOSYSTEM'].includes(r.type) && applies(compare, version, r.events))))
      if (!affected.length) throw Error('osv-advisory-identity-conflict')
      if (malicious(doc, affected)) {
        malware.push(id)
        continue
      }
      const rank = severity([doc, ...affected])
      grades[id] = levels[rank]
      highest = Math.max(highest, rank)
      if (rank >= 3) high.push(id)
      else warnings.push(id)
    } catch (err) {
      if (!failure) failure = err.message === 'osv-advisory-identity-conflict' ? err.message : incomplete
    }
  }
  if (!refs.size && !failure) return result
  result.advisorySeverities = grades
  // 部分详情缺失时仍保留已经确认的恶意公告和其他线索。
  if (malware.length) return { ...result, rule: 'osv-malicious', exitCode: 10, evidence: malware, additionalAdvisories: high.concat(warnings) }
  if (failure) return { ...result, rule: failure, exitCode: failure === certificate ? 10 : 11, evidence: high.concat(warnings) }
  if (high.length) return { ...result, rule: 'osv-active-advisory', exitCode: 11, severity: levels[highest], evidence: high, additionalAdvisories: warnings }
  if (warnings.length) return { ...result, rule: Object.values(grades).includes('unknown') ? 'osv-unrated' : 'osv-low-or-moderate', evidence: warnings }
  return result
}

function nextPage (p, page) {
  if (!page || typeof page !== 'object' || Array.isArray(page) ||
      Object.keys(page).some(k => k !== 'vulns' && k !== 'next_page_token')) return false
  const { vulns = [], next_page_token: token = '' } = page
  if (!Array.isArray(vulns) || typeof token !== 'string') return false
  let valid = true
  for (const ref of vulns) {
    const { id, modified } = ref || {}
    const date = timestamp(modified)
    if (typeof id !== 'string' || !/^[a-zA-Z0-9][\w.-]{0,127}$/.test(id) || !Number.isFinite(date) ||
        p.refs.size >= 4096 || (p.refs.has(id) && p.refs.get(id) !== date)) valid = false
    else p.refs.set(id, date)
  }
  if (!token || !valid || token.length > 4096 || p.pages.has(token)) {
    if (!token && valid) p.failure = ''
    return false
  }
  p.pages.add(token)
  p.query.page_token = token
  return true
}

// 仅在本次 npm 进程共享公告详情，分页或详情缺失禁止断网重试放行。
function lookup (compare, send, limit) {
  const cache = new Map()
  const detail = limit(8, id => send('osv', { id }))
  const batch = limit(3, async packages => {
    const all = packages.map(({ name, version }) => ({
      name, version, refs: new Map(), pages: new Set(), failure: incomplete,
      query: { package: { name, ecosystem: 'npm' }, version }
    }))
    let pending = all
    for (let page = 0; pending.length && page < 32; page++) {
      const { doc, rule } = await send('osv', { queries: pending.map(p => p.query) })
      if (!Array.isArray(doc?.results) || doc.results.length !== pending.length || Object.keys(doc).length !== 1) {
        if (rule === certificate || !page && rule) for (const p of pending) p.failure = rule
        break
      }
      pending = pending.filter((p, i) => nextPage(p, doc.results[i]))
    }
    const ids = new Set(all.flatMap(p => [...p.refs.keys()]))
    const docs = new Map(await Promise.all([...ids].map(async id => {
      if (!cache.has(id)) cache.set(id, detail(id))
      return [id, await cache.get(id)]
    })))
    return all.map(p => evaluate(compare, p, docs))
  })
  return async packages => {
    const batches = []
    for (let i = 0; i < packages.length; i += 100) batches.push(batch(packages.slice(i, i + 100)))
    return (await Promise.all(batches)).flat()
  }
}

module.exports = { lookup, applies, cvss, severity }
