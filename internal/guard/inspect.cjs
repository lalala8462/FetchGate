'use strict'

const { lookup } = require('./osv.cjs')

const parseJSON = data => JSON.parse(String(data).replace(/^\uFEFF/, ''))

function limit (n, fn) {
  const waiting = []
  return async function (...args) {
    if (n) n--
    else await new Promise(resolve => waiting.push(resolve))
    try {
      return await fn.apply(this, args)
    } finally {
      if (waiting.length) waiting.shift()()
      else n++
    }
  }
}

function check (ok, rule) {
  if (!ok) throw Object.assign(new Error(rule), { rule })
}

// 锁文件和实际请求必须落在同一个受信仓库路径。保留原始转义，拒绝凭据、参数和路径归一化歧义。
function address (raw) {
  check(typeof raw === 'string' && URL.canParse(raw), 'unsupported-or-unbound-request')
  const url = new URL(raw)
  const path = raw.slice(raw.indexOf('/', raw.indexOf('://') + 3))
  check(!url.username && !url.password && url.pathname === path && !path.includes('//') &&
    /^\/(?:[a-z0-9@._~+/-]|%2f|%40|%2b)*$/i.test(path), 'unsupported-or-unbound-request')
  return url.href
}

// npm-package-arg 按旧包规则解析依赖。真实坐标沿用策略允许的字符，保留原始大小写。
const validName = name => typeof name === 'string' && name.length <= 214 && /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i.test(name)

function inspector (policy, replace, semver, send) {
  const registry = address(policy.registry)
  const scopes = new Map(Object.entries(policy.scopeRegistries || {}).map(([k, v]) => [k, address(v)]))
  const routes = [...new Set([registry, ...scopes.values()])].sort((a, b) => b.length - a.length)
  const route = name => scopes.get(name.split('/')[0]) || registry
  const skip = new Set(policy.skipPackages)
  const denied = new Map()
  for (const r of policy.denyRules || []) {
    if (r.name) denied.set(r.name + '@' + r.version, r.id)
    if (r.sha512) denied.set(r.sha512, r.id)
  }
  const bindings = new Map()
  // 按坐标去重并记录首条可展示路径。null 表示已检查，但路径尚不可确定或需要脱敏。
  const checked = new Map()
  const query = lookup(semver.compare, send, limit)

  function bind ({ name, version, resolved, integrity }) {
    let url = address(resolved)
    if (['npmjs', 'registry.npmjs.org', 'always'].includes(replace) && url.startsWith('https://registry.npmjs.org/')) {
      const pathname = new URL(url).pathname
      url = registry + (pathname.startsWith(new URL(registry).pathname) ? pathname.slice(new URL(registry).pathname.length) : pathname.slice(1))
    }
    const base = routes.find(r => url.startsWith(r))
    const key = decodeURIComponent(url)
    const path = name + '/-/' + name.split('/').pop() + '-' + version + '.tgz'
    check(base === route(name) && decodeURIComponent(url.slice(base.length)) === path &&
      /^sha512-[a-zA-Z0-9+/]{85}[AQgw]==$/.test(integrity) &&
      (!bindings.has(key) || bindings.get(key) === integrity), 'unbound-lock-url-or-digest')
    bindings.set(key, integrity)
  }

  function chain (component) {
    const labels = []
    for (let p = checked.get(component); p; p = p.parent) labels.push(p.label)
    return labels.reverse()
  }

  // 计划、复用目录、构树阶段的提前下载和随包依赖只走一次判断。异步复核按批串行去重。
  const inspect = limit(1, async nodes => {
    const pending = [], skipped = [], blocked = []
    let disabled = false
    for (const node of nodes) {
      const { name, version, parent, integrity, workspace, detached } = node
      const key = validName(name) && typeof version === 'string' ? name + '@' + version : ''
      check(!parent || parent.step, 'invalid-npm-plan')
      const step = node.step = { label: 'npm:<redacted>', parent: parent?.step }
      const id = denied.get(key) || (!workspace && denied.get(integrity))
      if (id) {
        blocked.push({ component: step.label, exitCode: 10, rule: denied.has(key) ? 'operator-deny-coordinate' : 'operator-deny-digest', evidence: [id] })
        continue
      }
      if (workspace) continue
      check(key && version.length <= 128 && semver.valid(version), 'unknown-coordinate')
      if (node.resolved) bind(node)
      const privatePackage = skip.has(key) || skip.has(name) || name.startsWith('@') && skip.has(name.split('/')[0] + '/*')
      const publish = !privatePackage && policy.onlinePublic
      const component = 'npm:' + key
      if (publish) step.label = component
      const prior = checked.get(component)
      if (!prior) checked.set(component, publish && !detached ? step : null)
      if (prior !== undefined) continue
      if (!privatePackage && !policy.onlinePublic) disabled = true
      if (publish) pending.push({ name, version })
      else skipped.push(component)
    }
    if (blocked.length) return send('results', { results: blocked })
    if (!pending.length && !skipped.length) return
    const results = disabled ? [{ component: 'npm:<redacted>', exitCode: 11, rule: 'public-query-not-enabled' }] : await query(pending)
    for (const f of results) if (f.rule !== 'osv-checked') f.path = chain(f.component)
    await send('results', { results, skipped })
  })

  async function request (raw, headers, integrity) {
    const url = address(raw)
    const base = routes.find(r => url.startsWith(r))
    check(base, 'unsupported-or-unbound-request')
    const [name, file] = decodeURIComponent(url.slice(base.length)).split('/-/')
    check(validName(name), 'unknown-coordinate')
    check(base === route(name), 'scope-registry-conflict')
    // 按摘要命中缓存时没有 HTTP 请求头，只允许核对包体。
    const type = headers ? headers['pacote-req-type'] : 'tarball'
    if (file === undefined) {
      check(type === 'packument' && headers['pacote-pkg-id'] === 'registry:' + name, 'unknown-request-identity')
      return
    }
    check(type === 'tarball' && integrity, 'invalid-request-digest')
    const pkg = { name, version: file.slice(name.split('/').pop().length + 1, -4) }
    await inspect([{ ...pkg, resolved: raw, integrity: String(integrity), detached: true }])
    return pkg
  }

  async function bundled (pkg, packages) {
    const nodes = [pkg]
    for (const loc of Object.keys(packages).sort()) {
      const i = loc.lastIndexOf('/node_modules/')
      packages[loc].parent = i < 0 ? pkg : packages[loc.slice(0, i)] || pkg
      nodes.push(packages[loc])
    }
    if (nodes.length > 1) await inspect(nodes)
  }

  return { inspect, request, bundled, chain }
}

module.exports = { inspector, limit, check, parseJSON }
