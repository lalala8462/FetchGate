#!/usr/bin/env node
'use strict';

// 验收只执行已安装的 FetchGate 和本机 Node。合成锁只查计划，Hook 输出只检查不执行。
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');

const windows = process.platform === 'win32';
const filename = windows ? 'fetchgate.exe' : 'fetchgate';
const sample = '5.6.1';
const advisory = 'MAL-2025-46969';
const hash = (bytes, alg = 'sha256', encoding = 'hex') =>
  createHash(alg).update(bytes).digest(encoding);

class CheckError extends Error {}
function ensure(condition, message) {
  if (!condition) throw new CheckError(message);
}

function options(args) {
  let root = windows ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'FetchGate') : '/opt/fetchgate';
  let cliOnly = false, mode, policy;
  const usage = '用法 node verify-install.cjs [--root 安装目录绝对路径] [--cli-only [--policy 策略绝对路径]] [--online|--offline]';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--cli-only') cliOnly = true;
    else if (args[i] === '--online' || args[i] === '--offline') {
      ensure(!mode || mode === args[i], usage);
      mode = args[i];
    }
    else if (args[i] === '--root') root = args[++i];
    else if (args[i] === '--policy') policy = args[++i] || '';
    else throw new CheckError(usage);
  }
  ensure(root && path.isAbsolute(root) && (policy === undefined || (cliOnly && path.isAbsolute(policy))), usage);
  return {root: path.normalize(root), cliOnly, online: mode !== '--offline', policy: policy && path.normalize(policy)};
}

function fileBytes(file, label) {
  const info = fs.lstatSync(file, {throwIfNoEntry: false});
  ensure(info?.isFile(), '未找到普通文件 ' + label + '，请核对安装目录和权限。');
  return fs.readFileSync(file);
}

// 先核对命令解析位置，决不执行 PATH 中抢先出现的其他程序。
function firstCommand(name) {
  const extensions = windows
    ? ['.ps1', ...(process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)]
    : [''];
  for (const entry of (process.env.PATH || '').split(path.delimiter)) {
    const dir = windows ? entry.replace(/^"|"$/g, '') : entry;
    if (windows && !dir) continue;
    for (const suffix of extensions) {
      const candidate = path.resolve(dir, name + suffix);
      if (!fs.statSync(candidate, {throwIfNoEntry: false})?.isFile()) continue;
      try { fs.accessSync(candidate, fs.constants.X_OK); } catch { continue; }
      return candidate;
    }
  }
}

function invoke(exe, args, cwd, input) {
  const env = {...process.env};
  // 启动验收脚本时禁止预加载代码。原终端的 Node 环境只交给 FetchGate 检查。
  for (const key of ['NODE_OPTIONS', 'NODE_PATH']) {
    if (args.includes('install') && env['FETCHGATE_VERIFY_' + key]) env[key] = env['FETCHGATE_VERIFY_' + key];
    delete env['FETCHGATE_VERIFY_' + key];
    if (exe === process.execPath) delete env[key];
  }
  delete env.FETCHGATE_MACHINE_CHECK;
  if (args.includes('ci')) {
    // 公告验收的报告和重试记录只保存在临时目录。
    env.LOCALAPPDATA = env.XDG_CACHE_HOME = path.dirname(cwd);
  }
  const result = spawnSync(exe, args, {
    cwd, env, input, encoding: 'utf8', windowsHide: true, timeout: 35000, maxBuffer: 1024 * 1024
  });
  ensure(!result.error && Number.isInteger(result.status), '程序启动失败或超时，请检查权限和网络。');
  return result;
}

function npmVersion(result, expected) {
  const version = result.stdout.trim();
  ensure(result.status === 0 && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version),
    'npm 入口失败，请检查本地策略、Node.js 和 npm 版本文件。');
  ensure(version === expected, 'FetchGate 与原生 npm 版本不一致，请检查 PATH 和 npm 安装前缀。');
  return version;
}

// npm 日志可能包含令牌、内网 URL 和本机路径。只提取错误码，用固定文字说明原因。
function npmFailure(result, version) {
  const log = result.stderr.replace(/\x1b\[[0-9;]*m/g, '');
  const code = /^npm (?:error|ERR!) code ([A-Z][A-Z0-9_]{0,63})\s*$/m.exec(log)?.[1];
  const prefix = 'FetchGate 退出码 ' + result.status + '。' + (code ? 'npm 错误码 ' + code + '。' : '');
  if (version && /^npm (?:error|ERR!) (?:TypeError: )?Cannot read properties of undefined \(reading 'length'\)\s*$/m.test(log))
    return prefix + 'npm ' + version + ' 空项目安装读取 length 失败。可能是旧版 FetchGate 未处理缺省的 workspaces 列表。请升级 FetchGate 并使用同一安装包中的验收脚本重试。';
  if (/^npm (?:error|ERR!) (?:TypeError: )?node\.shouldOmit is not a function\s*$/m.test(log))
    return prefix + '当前 npm 缺少旧版 FetchGate 调用的依赖筛选方法 shouldOmit。请升级 FetchGate 后重新验收，并核对 node -v 和 npm -v。';
  if (code === 'ENOWORKSPACES' || /^npm (?:error|ERR!) No workspaces found/im.test(log))
    return prefix + 'No workspaces found：验收项目没有工作区。请检查 .npmrc 和 npm_config_workspace、npm_config_workspaces，取消全局工作区选择。';
  if (/^npm (?:error|ERR!) (?:Tracker "idealTree" already exists|Exit handler never called)/im.test(log))
    return prefix + 'npm 内部安装流程异常。请核对 node -v、npm -v，检查是否混用了不同版本的 npm，重开终端后重试。';
  switch (code) {
    case 'EACCES': case 'EPERM': case 'EROFS':
      return prefix + '文件访问被拒绝。请核对当前账号对临时目录和 npm 缓存的读写权限，以及文件是否被占用。';
    case 'ENOENT': case 'ENOTDIR':
      return prefix + '文件或目录不存在。请核对 Node.js、npm 安装路径和临时目录、缓存路径。';
    case 'ENOSPC': return prefix + '磁盘空间不足。请检查临时目录和 npm 缓存所在磁盘的剩余空间。';
    case 'EJSONPARSE': return prefix + 'JSON 解析失败。请检查 npm 报错所指文件的 JSON 格式和编码。';
    case 'EBADENGINE': return prefix + '运行时版本不兼容。请核对 node -v 和 npm -v，使用与 npm 匹配的 Node.js 版本。';
    case 'EINTEGRITY': return prefix + '包体摘要不匹配。请核对仓库镜像和缓存，运行 npm cache verify 检查缓存。';
    case 'ENOTCACHED': return prefix + '离线缓存缺失。请检查 npm 的 offline 设置和当前账号使用的缓存目录。';
    case 'E404': return prefix + '仓库未找到请求的资源。请核对 registry 地址、镜像同步状态和访问权限。';
    case 'E401': case 'E403':
      return prefix + '仓库拒绝访问。请检查 npm 登录状态、令牌有效期和仓库读取权限。';
    case 'ENOTFOUND': case 'EAI_AGAIN':
      return prefix + '无法解析主机名。请核对 npm 仓库地址、DNS 和公司网络连接。';
    case 'ECONNREFUSED': case 'ECONNRESET': case 'ETIMEDOUT': case 'FETCH_ERROR':
      return prefix + '网络连接失败。请核对仓库可达性和代理配置。';
    case 'UNABLE_TO_VERIFY_LEAF_SIGNATURE': case 'SELF_SIGNED_CERT_IN_CHAIN':
    case 'DEPTH_ZERO_SELF_SIGNED_CERT': case 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY': case 'CERT_HAS_EXPIRED':
      return prefix + 'TLS 证书校验失败。请检查证书有效期、证书链和受信 CA，保持 strict-ssl=true。';
    case 'MODULE_NOT_FOUND': case 'ERR_MODULE_NOT_FOUND':
      return prefix + '找不到所需模块。请检查 Node.js 和 npm 安装是否完整，确认依赖已在项目中声明。';
    default:
      return prefix + (code ? '请按上述错误码排查。' : '未识别到 npm 错误码。') +
        '请在独立空项目中运行 npm install --ignore-scripts --offline --no-audit --no-fund 查看原始错误。';
  }
}

function npmEnd(result, requireSuccess = true, version) {
  // npm 可能同时打印警告。只读任务事件，不回显原生日志中的路径或配置。
  const events = [];
  for (const line of result.stderr.split(/\r?\n/)) {
    if (!line.startsWith('{')) continue;
    try {
      const event = JSON.parse(line);
      if (event.event === 'task_start' || event.event === 'task_end') events.push(event);
    } catch { /* 忽略 npm 输出的非事件文本 */ }
  }
  const [start, end] = events;
  ensure(events.length === 2 && start.event === 'task_start' && start.taskId &&
    start.taskId === end.taskId && end.event === 'task_end' && end.manager === 'npm' &&
    end.exitCode === result.status, 'npm 未返回有效的 FetchGate 事件。');
  if (requireSuccess && (end.exitCode !== 0 || end.decision !== 'allow')) {
    const rules = Array.isArray(end.rules) ? end.rules.filter(rule => /^[a-z0-9-]{1,90}$/.test(rule)) : [];
    const tips = {
      'effective-config-conflict': '请核对 npm 生效仓库、缓存和证书设置。',
      'npm-plan-not-confirmed': '请核对 npm 版本及安装计划检查结果。',
      'node-environment-override': 'NODE_OPTIONS 含未允许的启动参数，可能在检测前加载代码。请仅在当前安装终端移除该参数，或将它移到开发、调试命令中。',
      'node-tls-verification-disabled': 'NODE_TLS_REJECT_UNAUTHORIZED=0 会关闭 TLS 证书校验。请在当前安装终端取消该变量或设为 1，内网证书请配置信任的 CA。',
      'npm-node-options-override': 'npm 的 node-options 可能让安装脚本额外加载代码。请检查 .npmrc 和 npm_config_node_options，将未允许的参数移到开发命令中。'
    };
    const advice = tips[rules.find(rule => Object.hasOwn(tips, rule))] || npmFailure(result, version);
    throw new CheckError('npm 验证失败。' + advice + (rules.length ? ' 规则 ' + rules.join(', ') : ''));
  }
  const m = end.metrics;
  ensure(m?.registryRequests === 0 && m.tarballRequests === 0 && m.verifiedDeliveries === 0,
    '空项目或合成锁验收出现意外的仓库请求或包体交付。');
  return end;
}

function verifyEmptyInstall(result, version) {
  ensure(npmEnd(result, true, version).metrics.publicEvidenceRequests === 0, '空项目验收出现意外的外查。');
}

// 按原生入口选取 CLI，只读取 npm 版本文件，不执行 PATH 上的 npm 脚本。
function nativeNpmVersion(cwd) {
  const bundled = path.join(path.dirname(process.execPath), 'node_modules', 'npm');
  let selected = bundled;
  const helper = path.join(bundled, 'bin', 'npm-prefix.js');
  if (windows && fs.existsSync(helper)) {
    const result = invoke(process.execPath, [helper], cwd);
    const prefix = result.stdout.trim();
    ensure(result.status === 0 && path.isAbsolute(prefix), '无法核对原生 npm 的安装前缀。');
    const user = path.join(prefix, 'node_modules', 'npm');
    if (fs.existsSync(path.join(user, 'bin', 'npm-cli.js'))) selected = user;
  } else if (!windows && !fs.existsSync(path.join(bundled, 'bin', 'npm-cli.js'))) {
    const file = firstCommand('npm');
    const cli = file && fs.realpathSync(file);
    ensure(cli && path.basename(cli) === 'npm-cli.js', '无法定位原生 npm，请检查 Node.js 和 PATH。');
    selected = path.resolve(path.dirname(cli), '..');
  }
  const pkg = JSON.parse(fileBytes(path.join(selected, 'package.json'), 'npm 版本文件').toString('utf8'));
  ensure(pkg.name === 'npm' && typeof pkg.version === 'string' && pkg.version, '原生 npm 版本文件无效。');
  return pkg.version;
}

function verifyRewrite(result, exe, policy, args, enabled) {
  const decision = JSON.parse(result.stdout).hookSpecificOutput;
  ensure(result.status === 0 && decision?.hookEventName === 'PreToolUse', '未收到有效的 Hook 响应。');
  if (!enabled) {
    ensure(decision.permissionDecision === 'deny' && !decision.updatedInput, 'Hook 未遵循禁用改写的策略。');
    return;
  }
  const expected = (windows ? '& ' : '') + [exe, '--policy', policy, ...args].map(s => "'" + s + "'").join(' ');
  ensure(decision.permissionDecision === 'allow' && decision.updatedInput?.command === expected,
    args[0] + ' 未改写为当前 FetchGate 与策略的显式命令。');
}

function verifyCLI(root, tmp, config = options([])) {
  const exe = path.join(root, filename);
  const policy = config.policy || path.join(root, 'trusted-policy.json');
  const flags = config.policy ? ['--policy', policy] : [];
  const exeHash = hash(fileBytes(exe, filename));
  const raw = fileBytes(policy, '受信策略');
  const installed = JSON.parse(raw.toString('utf8'));
  if (!config.cliOnly) {
    const first = firstCommand('fetchgate');
    ensure(first && !path.relative(first, exe), 'fetchgate 未在当前 PATH 中优先命中安装目录，请重新打开终端。');
  }
  let limitation = '';
  const dir = path.join(tmp, 'empty');
  fs.mkdirSync(dir, {mode: 0o700});
  writeJSON(path.join(dir, 'package.json'), {name: 'fetchgate-empty-check', version: '1.0.0', private: true});
  const run = args => invoke(exe, [...flags, ...args], dir);
  const version = npmVersion(run(['setup-npm-version']), nativeNpmVersion(dir));
  verifyEmptyInstall(run(['--events', 'install', '--ignore-scripts']), version);
  console.log('[通过] FetchGate 选用的 npm ' + version + ' 与原生版本一致，空项目安装通过，未请求依赖或公告。');

  const enabled = installed.hookRewrite !== false;
  for (const args of [['install', '--ignore-scripts'], ['add', '-D', 'fixture'], ['update'], ['ci']]) {
    const input = {hook_event_name: 'PreToolUse', tool_name: 'Bash', cwd: dir, tool_input: {command: 'npm ' + args.join(' ')}};
    verifyRewrite(invoke(exe, [...flags, 'hook'], dir, JSON.stringify(input)), exe, policy, args, enabled);
  }
  if (enabled) console.log('[通过] 四种 npm 操作的模拟 Hook 改写正确，未调用 AI 宿主。');
  else limitation = '当前策略显式禁用了 Hook 改写，已确认拒绝。';
  limitation += verifyPlan(exe, policy, installed, tmp, config.online);
  ensure(hash(fileBytes(policy, '受信策略')) === hash(raw) && hash(fileBytes(exe, filename)) === exeHash,
    '验收期间程序或策略发生变化，请重新验收。');
  if (limitation) {
    console.log('[部分通过] ' + limitation);
    return 2;
  }
  console.log(config.online ? '[PASS] 验收通过。' : '[PASS] 离线验收通过，未验证 OSV 联网拦截。');
  return 0;
}

function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data), {flag: 'wx', mode: 0o600});
}

// 同一份合成锁分别验证本地拒绝和真实公告查询。正式策略只读。
function verifyPlan(exe, policy, installed, tmp, online) {
  const dir = path.join(tmp, 'plan');
  const local = path.join(tmp, 'local.json');
  const version = sample;
  const integrity = 'sha512-' + hash('FetchGate synthetic fixture ' + version, 'sha512', 'base64');
  fs.mkdirSync(dir, {mode: 0o700});
  const manifest = {name: 'fetchgate-acceptance', version: '1.0.0', dependencies: {chalk: version}};
  writeJSON(path.join(dir, 'package.json'), manifest);
  writeJSON(path.join(dir, 'package-lock.json'), {lockfileVersion: 3, packages: {
    '': manifest, 'node_modules/chalk': {
      version, integrity, resolved: installed.registry + 'chalk/-/chalk-' + version + '.tgz'
    }
  }});
  writeJSON(local, {version: 'probe', registry: installed.registry, scopeRegistries: installed.scopeRegistries,
    denyRules: [{id: 'probe', name: 'chalk', version}]});
  verifyLocalDeny(check(exe, dir, local));
  console.log('[通过] 合成依赖命中本地拒绝规则，未下载包体或查询公网。');
  if (!online) return '';

  console.log('[联网] 用当前策略核对公开样本 chalk@' + sample + ' 的恶意公告，不下载包体。');
  const current = check(exe, dir, policy);
  const limitation = deployedResult(current);
  if (!limitation) console.log('[通过] 确认 OSV ' + advisory + '。' + summary(current));
  return limitation;
}

function check(exe, dir, policy) {
  const result = invoke(exe, ['--policy', policy, '--timeout', '30s', '--events', 'ci', '--dry-run', '--offline', '--ignore-scripts'], dir);
  const r = npmEnd(result, false);
  if (r.decision === 'child-failure') throw new CheckError('合成锁验收失败。' + npmFailure(result));
  ensure(r.operation === 'ci' && Number.isInteger(r.metrics?.publicEvidenceRequests) &&
    r.metrics.publicEvidenceRequests >= 0, '公告验收未取得有效安装计划。');
  ensure(!fs.existsSync(path.join(dir, 'node_modules', 'chalk')), '发现意外的安装痕迹。');
  r.rules = r.rules || [];
  if (r.rules.includes('osv-malicious')) {
    const root = path.join(path.dirname(dir), 'FetchGate', 'reports');
    const file = fs.readdirSync(root).find(name => name.endsWith('-' + r.taskId + '.txt'));
    ensure(file, '未生成本次恶意公告的风险报告。');
    r.report = fileBytes(path.join(root, file), '风险报告').toString('utf8');
  }
  return r;
}

function verifyLocalDeny(r) {
  ensure(r.exitCode === 10 && r.decision === 'deny' && r.metrics.publicEvidenceRequests === 0 &&
    r.rules.includes('operator-deny-coordinate'), '合成依赖未按本地规则拦截，请检查 npm 版本与安装计划。');
}

function remoteDeny(r) {
  return r.exitCode === 10 && r.decision === 'deny' && r.metrics.publicEvidenceRequests >= 2 &&
    r.metrics.osvPackagesChecked === 1 && r.rules.includes('osv-malicious') &&
    r.report?.includes('chalk@' + sample + '  /  强制拦截  /  osv-malicious') &&
    r.report.split(/\s+/).includes('https://osv.dev/vulnerability/' + advisory);
}

// 直接核对受检程序的结果，不在此重复实现白名单和公告策略。
function deployedResult(r) {
  if (remoteDeny(r)) return '';
  if (r.rules.includes('osv-network-unavailable') || r.rules.includes('osv-query-timeout'))
    throw new CheckError('OSV 联网验收失败。请检查网络、代理和 api.osv.dev 的访问权限后重试。' + summary(r));
  if (r.rules.includes('public-certificate-verification-failed'))
    throw new CheckError('OSV 证书校验失败。请检查系统时间、代理和受信任的 CA 证书。' + summary(r));
  if (r.metrics.publicEvidenceRequests === 0) {
    if ((r.exitCode === 0 && r.decision === 'allow') ||
        (r.exitCode === 11 && r.decision === 'review' &&
         r.rules.includes('public-query-not-enabled')))
      return '当前策略未外查测试样本，未验证远程拦截。';
    if (r.exitCode === 10 && r.decision === 'deny' &&
        r.rules.some(rule => ['operator-deny-coordinate', 'operator-deny-digest'].includes(rule)))
      return '本地规则已拒绝测试样本，未验证远程拦截。';
  }
  throw new CheckError('未确认指定恶意公告，请核对策略、网络和公告变化。' + summary(r));
}

function summary(r) {
  const rules = r.rules.filter(s => /^[a-z0-9-]{1,90}$/.test(s));
  return '退出码 ' + r.exitCode + '，规则 ' + rules.join(', ') + '，公共查询 ' +
    r.metrics.publicEvidenceRequests + ' 次，包体请求 0 次';
}

function main(args) {
  const config = options(args);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fg-verify-'));
  try {
    return verifyCLI(config.root, tmp, config);
  } finally {
    fs.rmSync(tmp, {recursive: true, force: true});
  }
}

module.exports = { remoteDeny, deployedResult, npmVersion, verifyEmptyInstall, verifyLocalDeny, verifyRewrite, verifyCLI, main };

if (require.main === module) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error('[FAIL] ' + (error instanceof CheckError ? error.message :
      '请检查文件权限、策略格式与程序输出。' + (error.code || '')));
    process.exitCode = 1;
  }
}
