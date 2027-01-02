'use strict'

// 仅由本次启动的 npm 加载，所有模块均来自该 CLI 自己的安装目录。
const http = require('node:http')
const { once } = require('node:events')
const { json } = require('node:stream/consumers')
const path = require('node:path')
const fs = require('node:fs')
const { createRequire } = require('node:module')
const fromNpm = createRequire(process.argv[1])
const task = JSON.parse(process.env.FETCHGATE_TASK)
delete process.env.FETCHGATE_TASK
const blocked = new Error('FetchGate 已停止本次安装')
const cwd = process.cwd()
const planned = new Map()

const { inspector, limit, parseJSON } = require('./inspect.cjs')
const metrics = { registryRequests: 0, metadataRequests: 0, tarballRequests: 0, verifiedDeliveries: 0, verifiedBytes: 0 }
let guard, options, ca, currentTree, halted = false
let diskSnapshot, originalLock, checkScriptDisk = true
async function decide (phase, data) {
  if (halted) throw blocked
  try {
    const req = http.request({
      hostname: '127.0.0.1', port: task.port, path: '/plan', method: 'POST', agent: false,
      headers: { 'x-fetchgate': task.token }
    })
    req.end(JSON.stringify({ phase, metrics, ...data }))
    const [res] = await once(req, 'response')
    if (res.statusCode === 200) return await json(res)
    res.resume()
    if (res.statusCode === 204) return
  } catch {}
  halted = true
  throw blocked
}

function stop (rule, code = 11) {
  return decide('stop', { rule, code })
}

// 在加载 npm 前接入它自己的 pacote 请求栈。保留 npm 的认证和选版，不替换系统网络设置。
function wrap (id, fn) {
  const original = require(id)
  require.cache[id].exports = Object.assign(fn(original), original)
}

const fromArb = createRequire(fromNpm.resolve('@npmcli/arborist'))
const fromPacote = createRequire(fromArb.resolve('pacote'))
const registryFetch = fromPacote.resolve('npm-registry-fetch')
if (require.cache[registryFetch]) throw blocked
const fromRegistry = createRequire(registryFetch)
const inspect = require('./archive.cjs')
const { Minipass } = fromPacote('minipass')
const tar = fromPacote('tar')
const cacache = fromPacote('cacache')
const authenticated = new Set()

async function readBody (stream, max, rule, code) {
  const parts = []
  let size = 0
  for await (const chunk of stream) {
    size += chunk.length
    if (size > max) return stop(rule, code)
    parts.push(chunk)
  }
  return parts.length === 1 ? parts[0] : Buffer.concat(parts, size)
}

function verificationFailure ({ code }) {
  if (code === 'EINTEGRITY') return 'digest-mismatch'
  if (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER/.test(code)) return 'upstream-certificate-verification-failed'
}

// Vary 可能让 HTTP 缓存记下认证头。认证请求保留离线只读模式，联网只缓存已核验包体。
wrap(fromRegistry.resolve('make-fetch-happen'), fetch => limit(4, async (uri, opts) => {
  if (halted) throw blocked
  if (!guard || opts.method !== 'GET') return stop('unsupported-or-unbound-request')
  const { headers, integrity, cachePath } = opts
  const { accept = '*/*', authorization } = headers
  const cache = authorization && opts.cache !== 'only-if-cached' ? 'no-store' : opts.cache
  metrics.registryRequests++
  try {
    const pkg = await guard.request(uri, headers, integrity)
    if (pkg) metrics.tarballRequests++
    else metrics.metadataRequests++
    const res = await fetch(uri, {
      headers: authorization ? { accept, authorization } : { accept }, ca, strictSSL: true,
      cache, cachePath, integrity, redirect: 'manual', retry: opts.retry, timeout: 90000,
      // 沿用 npm 的网络重试，摘要和证书不符时立即拒绝。
      onRetry (err) { if (verificationFailure(err)) throw err }
    })
    if (res.status === 404 || res.status >= 500 && res.status < 600) return res
    if (res.status !== 200) {
      res.body.resume()
      return stop('upstream-status-or-redirect')
    }
    if (pkg) {
      if (authorization && cache === 'no-store') authenticated.add(String(integrity))
      return res
    }
    const raw = await readBody(res.body, 32 << 20, 'metadata-limit-or-read-error', 12)
    return new fetch.Response(new Minipass().end(raw), { url: uri, status: 200, headers: res.headers })
  } catch (err) {
    if (err === blocked || err.code === 'ENOTCACHED') throw err
    if (err.rule) return stop(err.rule)
    const rule = verificationFailure(err)
    if (rule) return stop(rule, 10)
    return stop('upstream-unavailable', 12)
  }
}))

// npm 会为不存在的生命周期也调用 run-script。仅在确有脚本且安装计划不能代表磁盘时补查。
wrap(fromNpm.resolve('@npmcli/run-script'), run => async opts => {
  if (halted) throw blocked
  if (checkScriptDisk) {
    const file = path.join(opts.path, 'package.json')
    const pkg = opts.pkg || (fs.existsSync(file) ? readJSON(file) : {})
    if (opts.cmd || pkg.scripts?.[opts.event] || (opts.event === 'install' && !pkg.scripts?.preinstall &&
      pkg.gypfile !== false && fs.existsSync(path.join(opts.path, 'binding.gyp')))) {
      await inspectExisting(opts.path)
    }
  }
  return run(opts)
})

// npm 在执行命令前就会导出脚本环境并创建缓存目录。只使用用户、CI 或 npm 默认的缓存。
const Config = fromNpm('@npmcli/config')
const { setEnvs } = Config.prototype
Config.prototype.setEnvs = function () {
  if (this.find('cache') === 'project') this.delete('cache', 'project')
  return setEnvs.call(this)
}

const Npm = fromNpm('../lib/npm.js')
const Arborist = fromNpm('@npmcli/arborist')
const npa = fromNpm('npm-package-arg')
const { checkEngine, checkPlatform } = fromNpm('npm-install-checks')
const { RegistryFetcher } = fromArb('pacote')

// npm 12 在读取实际树或构建理想树时加载扩展。沿用 npm 的发现规则和忽略选项。
if (Arborist.NpmExtension) {
  const proto = Arborist.NpmExtension.prototype
  const { load } = proto
  proto.load = async function () {
    if (this.present && !path.relative(cwd, this.root)) await inspectExisting(cwd)
    return load.call(this)
  }
}

// 缓存读取与下载都经此处。先限并发再打开流，让 pacote 自行处理缓存缺失和损坏。
const fetcher = Object.getPrototypeOf(RegistryFetcher.prototype)
const { tarballStream, extract } = fetcher
if (typeof tarballStream !== 'function' || typeof extract !== 'function') throw blocked
// pacote 在读取包体前创建实际解包目录。用它判断文件名大小写，不能用临时目录代替。
const destinations = new WeakMap()
fetcher.extract = function (dir) {
  destinations.set(this, dir)
  return extract.call(this, dir)
}
fetcher.tarballStream = limit(4, async function (deliver) {
  if (halted) throw blocked
  try {
    return await tarballStream.call(this, async stream => {
      const integrity = this.integrity?.toString()
      const raw = await readBody(stream, 100 << 20, 'package-size-limit', 10)
      try {
        const pkg = await guard.request(this.resolved, null, integrity)
        const bundled = await inspect(tar, raw, pkg, integrity, destinations.get(this))
        await guard.bundled(pkg, bundled)
      } catch (err) {
        // npm 可能忽略可选依赖失败。检测未通过时必须停止整个任务。
        if (err === blocked) throw err
        return stop(err.rule || 'invalid-archive', 10)
      }
      if (authenticated.delete(integrity)) {
        await cacache.put(this.cache, 'pacote:tarball:' + integrity, raw, { integrity })
      }
      if (halted) throw blocked
      metrics.verifiedDeliveries++
      metrics.verifiedBytes += raw.length
      return deliver(new Minipass().end(raw))
    })
  } catch (err) {
    if (err.code === 'EINTEGRITY') return stop('digest-mismatch', 10)
    throw err
  }
})

const { manifest } = RegistryFetcher.prototype
RegistryFetcher.prototype.manifest = async function (...args) {
  const pkg = await manifest.apply(this, args)
  if (pkg.name !== this.spec.name) return stop('unknown-coordinate')
  if (!registryDeps(pkg)) return stop('manifest-source-unsupported')
  return pkg
}

// 命令位置参数由 npm 切分，依赖说明统一交给它的 npm-package-arg 判断来源。
function registryTarget (value, name) {
  try {
    const spec = name === undefined ? npa(value) : npa.resolve(name, value)
    return spec.registry && spec.name && typeof value === 'string' && (name !== undefined || !value.endsWith('@'))
  } catch {
    return false
  }
}

function registryDeps (pkg, root = false) {
  const keys = ['dependencies', 'optionalDependencies', 'peerDependencies']
  if (root) keys.push('devDependencies')
  return keys.every(k => Object.entries(pkg[k] || {}).every(([name, spec]) => registryTarget(spec, name)))
}

function registryOverrides (rules) {
  if (typeof rules === 'string') return rules.startsWith('$') || registryTarget(rules, 'override')
  return rules && typeof rules === 'object' && Object.values(rules).every(registryOverrides)
}

function readJSON (file, limit = 1 << 20) {
  if (fs.statSync(file).size > limit) throw new Error('清单过大')
  return parseJSON(fs.readFileSync(file, 'utf8'))
}

// 这里只确认输入属于支持的来源，所有选版和工作区匹配均交给本次 npm。
async function projectError () {
  if (['yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'].some(file => fs.existsSync(file))) {
    return 'unsupported-or-conflicting-package-manager-lock'
  }
  const pkg = fs.existsSync('package.json') ? readJSON('package.json') : {}
  const managers = [].concat(pkg.devEngines?.packageManager || [])
  if ((pkg.packageManager && pkg.packageManager.split('@')[0] !== 'npm') ||
      (managers.length && managers.every(m => m?.name && m.name !== 'npm'))) {
    return 'unsupported-or-conflicting-package-manager-lock'
  }
  if (!registryDeps(pkg, true) || !registryOverrides(pkg.overrides || {})) return 'manifest-source-unsupported'
  const patterns = pkg.workspaces?.packages || pkg.workspaces || []
  if (patterns.some(p => path.isAbsolute(p) || /[\\:]|(^|\/)\.\.(\/|$)/.test(p))) return 'workspace-directory-unverified'
  const workspaces = new Map()
  for (const [name, dir] of await fromArb('@npmcli/map-workspaces')({ cwd, pkg })) {
    const loc = path.relative(cwd, dir).split(path.sep).join('/')
    if (path.relative(fs.realpathSync(dir), dir) || loc.startsWith('../')) return 'workspace-directory-unverified'
    if (!registryDeps(readJSON(path.join(dir, 'package.json')), true)) return 'workspace-source-unsupported'
    workspaces.set(loc, name)
  }
  const file = ['npm-shrinkwrap.json', 'package-lock.json'].find(file => fs.existsSync(file))
  if (!file) return task.command === 'ci' ? 'lock-missing' : ''
  const lock = readJSON(file, 32 << 20)
  if (![2, 3].includes(lock.lockfileVersion) || !lock.packages) return 'unsupported-lock-format'
  for (const [loc, item] of Object.entries(lock.packages)) {
    if (!loc || workspaces.has(loc)) continue
    const [base, ...names] = ('/' + loc).split('/node_modules/')
    if (!names.length || (base && !workspaces.has(base.slice(1))) ||
        !names.every(n => /^(?:@[\w.-]+\/)?[\w-][\w.-]*$/.test(n))) return 'unsupported-lock-entry'
    if (item.link) {
      if (workspaces.get(item.resolved) !== names.at(-1)) return 'workspace-link-unverified'
    } else if ((item.resolved && !/^https?:\/\//.test(item.resolved)) || !registryDeps(item)) {
      return 'lock-source-unsupported'
    }
  }
}

// 新版 Arborist 已对整个可选分支标记 inert。仅在没有标记时补做 npm 10 的交付前检查。
function installable (node, opts) {
  if (node.inert !== undefined || !node.optional) return !node.inert
  const { npmVersion, nodeVersion, cpu, os, libc } = opts
  try {
    checkEngine(node.package, npmVersion, nodeVersion, false)
    checkPlatform(node.package, false, { cpu, os, libc })
    return true
  } catch (err) {
    if (err.code !== 'EBADENGINE' && err.code !== 'EBADPLATFORM') throw err
    return task.command !== 'ci' && fs.existsSync(path.join(node.path, 'package.json'))
  }
}

const readHiddenLock = () => Arborist.Shrinkwrap.load({ path: cwd, hiddenLockfile: true })
const planOnly = opts => opts.dryRun || opts.packageLockOnly

// 摘要不能跨包名或版本借用。主锁可能已升级，隐藏锁只能为实际读到的同一目录提供摘要。
function installedIntegrity (node, hidden) {
  if (!hidden) return
  for (const lock of [hidden, node.root.meta]) {
    const pkg = lock?.data.packages[node.location]
    if (pkg?.integrity && pkg.version === node.version && (pkg.name || node.name) === node.package.name) return pkg.integrity
  }
  return node.package._integrity
}

// 早期 npm 10 在 reify 内联判断 omit，尚未提供 Node.shouldOmit。
function shouldOmit (node, omit) {
  if (!omit.size) return false
  if (typeof node.shouldOmit === 'function') return node.shouldOmit(omit)
  if (!node.top.isProjectRoot && !node.top.isWorkspace) return false
  return (node.peer && omit.has('peer')) || (node.dev && omit.has('dev')) ||
    (node.optional && omit.has('optional')) || (node.devOptional && omit.has('dev') && omit.has('optional'))
}

// Map 同时作为广度优先队列和去重表，保留实际的第一条引入路径。
// 工作区是本地节点，别名使用目标包的真实名称。忽略 npm 标记为不安装的分支。
function collect (arb, tree, existing, hidden) {
  const { workspaces, workspacesEnabled, includeWorkspaceRoot, omit } = arb.options
  const omitted = new Set(omit)
  const selected = new Set(workspaces)
  // npm 未选择工作区时可能省略 workspaces。脚本补查与依赖遍历共用同一选择结果。
  const fullProject = workspacesEnabled && !selected.size
  if (!existing) checkScriptDisk = planOnly(arb.options) || !fullProject
  const nodes = new Map([[tree.target, null]])
  function add (target, parent) {
    const node = target?.target
    if (!node || nodes.has(node)) return
    if (!existing && (shouldOmit(node, omitted) || !installable(node, arb.options))) return
    const workspace = node.isWorkspace
    if (target.isLink && !workspace) throw new Error('FetchGate 不支持非工作区的本地链接')
    const item = { name: node.package.name, version: node.version, workspace, parent, detached: parent === undefined }
    if (!workspace && !existing) {
      item.resolved = node.resolved
      item.integrity = node.integrity
    } else if (!workspace) item.integrity = installedIntegrity(node, hidden)
    nodes.set(node, item)
    if (!existing) planned.set(node.location, item)
  }
  for (const [node, parent] of nodes) {
    for (const edge of node.edgesOut.values()) {
      if (!existing && node === tree.target) {
        if (edge.type === 'workspace') {
          if (!workspacesEnabled || (selected.size && !selected.has(edge.name))) continue
        } else if (selected.size && !includeWorkspaceRoot) continue
      }
      add(edge.to, parent)
    }
  }
  // 依赖边可以跨工作区。只有补查无引入边的旧包时，才限定根目录和脚本所属工作区。
  if (existing || task.command === 'ci' && fullProject) {
    for (const node of tree.inventory.values()) {
      if (!existing || node.top === tree.target || node.top === existing) add(node)
    }
  }
  nodes.delete(tree.target)
  return nodes.values()
}

// 同一阶段只读一次目录。禁止预检自己加载扩展，避免提前执行项目代码。
async function readDisk () {
  const arb = new Arborist({ ...options, path: cwd, ignoreExtension: true })
  const tree = await arb.loadActual()
  // 安装后补查脚本目录时，不能把安装前的摘要套到刚替换的包上。
  const hidden = originalLock && currentTree && !planOnly(options) ? await readHiddenLock() : originalLock
  return { arb, tree, hidden, checks: new Map() }
}

async function inspectExisting (dir) {
  if (!fs.existsSync('node_modules') && !fs.existsSync(path.join(dir, 'node_modules'))) return
  const { arb, tree, hidden, checks } = await (diskSnapshot ??= readDisk())
  const loc = path.relative(cwd, dir).split(path.sep).join('/')
  const scope = tree.inventory.get(loc)?.target.top || tree.target
  if (!checks.has(scope)) checks.set(scope, guard.inspect(collect(arb, tree, scope, hidden)))
  await checks.get(scope)
}

const { exec } = Npm.prototype
Npm.prototype.exec = async function (command, args = this.argv) {
  try {
    if ((task.add && !args.length) || (command === 'ci' && args.length) || !args.every(arg => registryTarget(arg))) {
      return await stop('unsupported-command-or-override')
    }
    const rule = await projectError().catch(() => 'manifest-source-unsupported')
    if (rule) return await stop(rule)
    const get = key => this.config.get(key)
    if (command !== task.command || path.relative(cwd, this.localPrefix) || this.global ||
        this.flatOptions.ca || get('cafile') || get('script-shell') || this.config.find('cache') === 'cli' ||
        get('allow-git') !== 'none' || get('audit') && this.config.find('audit') !== 'default' ||
        get('proxy') && get('proxy') !== process.env.HTTP_PROXY ||
        get('https-proxy') && get('https-proxy') !== process.env.HTTPS_PROXY) {
      return await stop('effective-config-conflict')
    }
    this.config.set('audit', false)
    const keys = ['registry', 'strict-ssl', 'node-options', ...Object.keys(this.flatOptions).filter(k => k.endsWith(':registry'))]
    const config = Object.fromEntries(keys.map(key => [key, get(key)]))
    const policy = await decide('config', { config })
    for (const [scope, address] of Object.entries(policy.scopeRegistries || {})) {
      if (!get(scope + ':registry')) this.config.set(scope + ':registry', address)
    }
    if (policy.registryCAFile) ca = [...require('node:tls').rootCertificates, fs.readFileSync(policy.registryCAFile, 'utf8')]
    options = this.flatOptions
    // npm 可能在运行脚本前改写隐藏锁。只有配置了摘要拒绝规则时才保留原始记录。
    if (policy.denyRules?.some(rule => rule.sha512)) originalLock = await readHiddenLock()
    guard = inspector(policy, options.replaceRegistryHost, fromNpm('semver'), decide)
    return await exec.call(this, command, args)
  } catch (error) {
    if (error.rule) await stop(error.rule).catch(() => {})
    else if (error !== blocked) throw error
    process.exitCode = 1
  }
}

const { buildIdealTree, loadActual, reify, rebuild } = Arborist.prototype

// 不信任可能过时的隐藏锁，复用目录的版本以本次读取的清单为准。
Arborist.prototype.loadActual = function (options) {
  return loadActual.call(this, { ...options, forceActual: true })
}

Arborist.prototype.buildIdealTree = async function (options) {
  const tree = await buildIdealTree.call(this, options)
  if (!path.relative(cwd, this.path) && tree !== currentTree) {
    planned.clear()
    await guard.inspect(collect(this, tree))
    currentTree = tree
  }
  return tree
}

// npm reify 自己调用 buildIdealTree，ci 还会在清空目录前调用它。不要重复构树。
Arborist.prototype.reify = async function (options) {
  if (path.relative(cwd, this.path)) throw new Error('FetchGate 无法确认 npm 安装位置')
  const result = await reify.call(this, options)
  await verifyRetained(this)
  await decide('ready')
  return result
}

// npm 确认保留的目录，即使包名版本相同，也可能只有安装前的隐藏锁记录了摘要。
async function verifyRetained ({ diff, options }) {
  if (!currentTree || halted) throw blocked
  if (!planOnly(options)) diskSnapshot = undefined
  if (!diff || options.dryRun || !planned.size) return
  const extra = []
  for (const node of diff.unchanged) {
    if (node.isLink || node.isWorkspace) continue
    const item = planned.get(node.location)
    if (!item && !node.inBundle) continue
    const actual = diff.actual.inventory.get(node.location) || node
    const name = actual.package.name, version = actual.version
    const integrity = installedIntegrity(actual, originalLock)
    if (!item || item.name !== name || item.version !== version || (integrity && integrity !== item.integrity)) {
      extra.push({ name, version, integrity, parent: item?.parent, detached: !item || item.detached })
    }
  }
  planned.clear()
  if (extra.length) await guard.inspect(extra)
}

// npm 可能忽略可选依赖下载失败。依赖脚本和根脚本开始前均需确认包体检查通过。
Arborist.prototype.rebuild = async function (options) {
  if (!path.relative(cwd, this.path)) await verifyRetained(this)
  return rebuild.call(this, options)
}
