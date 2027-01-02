'use strict';

// 这些对照只验证验收脚本的判定，测试本身不访问 OSV。
const test = require('node:test');
const assert = require('node:assert/strict');
const { remoteDeny, deployedResult, npmVersion, verifyEmptyInstall, verifyLocalDeny, verifyRewrite, main } = require('../scripts/verify-install.cjs');

test('安装器检查所选 npm 的版本与原生入口一致', () => {
  const result = stdout => ({status: 0, stdout});
  for (const version of ['11.11.0', '12.0.0-rc.1', '12.0.0+build.7']) {
    assert.equal(npmVersion(result(version + '\r\n'), version), version);
  }
  assert.throws(() => npmVersion(result('11.11.0 unexpected'), '11.11.0'), /版本文件/);
  assert.throws(() => npmVersion(result('11.11.0'), '12.0.0'), /不一致/);
  assert.throws(() => npmVersion({...result('11.11.0'), status: 1}, '11.11.0'), /入口失败/);
});

test('Hook 必须使用验收中的程序和策略，保持原参数，尊重禁用改写的策略', () => {
  const run = (command, enabled = true) => {
    const hookSpecificOutput = {hookEventName: 'PreToolUse', permissionDecision: command ? 'allow' : 'deny'};
    if (command) hookSpecificOutput.updatedInput = {command};
    const result = {status: 0, stdout: JSON.stringify({hookSpecificOutput})};
    verifyRewrite(result, '/tools/Fetch Gate', '/tools/p.json', ['install', '--ignore-scripts'], enabled);
  };
  const expected = (process.platform === 'win32' ? '& ' : '') +
    "'/tools/Fetch Gate' '--policy' '/tools/p.json' 'install' '--ignore-scripts'";
  run(expected);
  run(null, false);
  for (const invalid of [null, 'npm install', expected.replace('p.json', 'other.json'),
    expected.replace('Fetch Gate', 'other'), expected + ' && yarn install']) {
    assert.throws(() => run(invalid), /改写/);
  }
  assert.throws(() => run(expected, false), /禁用/);
});

test('空项目必须通过实际安装检查，不能混入包体、外查或其他任务的结果', () => {
  const metrics = {registryRequests: 0, tarballRequests: 0, verifiedDeliveries: 0, publicEvidenceRequests: 0};
  const result = (change = {}) => ({
    status: change.exitCode ?? 0,
    stderr: [
      JSON.stringify({event: 'task_start', taskId: 'test'}),
      'npm warn example',
      JSON.stringify({event: 'task_end', taskId: 'test', manager: 'npm', exitCode: 0, decision: 'allow', metrics, ...change})
    ].join('\n')
  });
  verifyEmptyInstall(result());
  assert.throws(() => verifyEmptyInstall(result({taskId: 'other'})), /事件/);
  const failed = (line, rules = [], version) => {
    const r = result({decision: 'child-failure', exitCode: 13, rules});
    r.stderr = 'npm warn code E401\r\n' + line + '\r\n' + r.stderr;
    return () => verifyEmptyInstall(r, version);
  };
  const missing = "npm ERR! Cannot read properties of undefined (reading 'length')";
  assert.throws(failed(missing, [], '10.2.4'), /10\.2\.4.*workspaces.*升级 FetchGate/);
  assert.throws(failed(missing, [], '10.9.7'), /10\.9\.7.*可能.*workspaces/);
  assert.throws(failed('npm ERR! node.shouldOmit is not a function'), /依赖筛选.*shouldOmit.*升级 FetchGate/);
  assert.throws(failed(missing.replace('length', 'name'), [], '10.2.4'), /未识别到 npm 错误码/);
  for (const [line, hint] of [
    ['npm error code EPERM', /EPERM.*权限/],
    ['npm ERR! code EACCES', /EACCES.*缓存/],
    ['npm error code SELF_SIGNED_CERT_IN_CHAIN', /证书校验.*CA/],
    ['npm error code ENOTFOUND', /解析主机名.*DNS/],
    ['npm error No workspaces found!', /工作区.*npm_config_workspaces/],
    ['npm error code EUNKNOWN', /EUNKNOWN.*原始错误/],
    ['', /未识别到 npm 错误码.*原始错误/]
  ]) {
    assert.throws(failed(line + '\nnpm error https://user:secret@repo.invalid/secret'), err =>
      hint.test(err.message) && err.message.includes('退出码 13') && !/secret|repo\.invalid|E401/.test(err.message));
  }
  assert.throws(failed('npm error code EPERM', ['node-environment-override']), /NODE_OPTIONS/);
  for (const [rule, hint] of [
    ['npm-plan-not-confirmed', /安装计划.*npm-plan-not-confirmed/],
    ['effective-config-conflict', /生效仓库.*effective-config-conflict/],
    ['node-environment-override', /NODE_OPTIONS.*加载代码.*移除.*node-environment-override/],
    ['node-tls-verification-disabled', /NODE_TLS_REJECT_UNAUTHORIZED=0.*证书校验.*设为 1.*node-tls-verification-disabled/],
    ['npm-node-options-override', /node-options.*安装脚本.*\.npmrc.*npm_config_node_options/]
  ]) {
    assert.throws(() => verifyEmptyInstall(result({decision: 'review', exitCode: 11, rules: [rule]})), hint);
  }
  for (const key of Object.keys(metrics)) {
    assert.throws(() => verifyEmptyInstall(result({metrics: {...metrics, [key]: 1}})), /空项目/);
  }
});

test('非空计划必须命中指定本地规则，不能依赖公网或其他原因的拒绝', () => {
  const r = {exitCode: 10, decision: 'deny', rules: ['operator-deny-coordinate'], metrics: {publicEvidenceRequests: 0}};
  verifyLocalDeny(r);
  for (const change of [{exitCode: 0}, {decision: 'allow'}, {rules: ['operator-deny-digest']}, {metrics: {publicEvidenceRequests: 1}}]) {
    assert.throws(() => verifyLocalDeny({...r, ...change}), /合成依赖/);
  }
});

function denial() {
  return {
    decision: 'deny', exitCode: 10, metrics: {publicEvidenceRequests: 2, osvPackagesChecked: 1},
    rules: ['osv-malicious'],
    report: 'chalk@5.6.1  /  强制拦截  /  osv-malicious\n   https://osv.dev/vulnerability/MAL-2025-46969\n'
  };
}

test('只有匹配的远程公告和真实查询记录才表示正式策略验收通过', () => {
  assert.equal(deployedResult(denial()), '');
  assert.equal(deployedResult({...denial(), report: denial().report.replace('https:', '恶意  https:')}), '');
  for (const change of [
    {rules: ['operator-deny-digest']}, {rules: ['operator-deny-coordinate']}, {exitCode: 11},
    {rules: ['public-certificate-verification-failed']}, {report: denial().report.replace('5.6.1', '5.6.2')},
    {report: denial().report.replace('MAL-2025-46969', 'MAL-OTHER')},
    {report: denial().report.replace('46969', '469690')}, {report: ''}
  ]) {
    const r = {...denial(), ...change};
    assert.equal(remoteDeny(r), false);
    assert.throws(() => deployedResult(r));
  }
  for (const count of [0, 1]) {
    const r = denial();
    r.metrics.publicEvidenceRequests = count;
    assert.equal(remoteDeny(r), false);
  }
});

test('联网失败时给出对应的排查建议', () => {
  const failed = rule => () => deployedResult({...denial(), exitCode: 11, decision: 'review', rules: [rule]});
  assert.throws(failed('osv-network-unavailable'), /代理.*api\.osv\.dev/);
  assert.throws(failed('osv-query-timeout'), /联网验收失败/);
  assert.throws(failed('public-certificate-verification-failed'), /证书校验失败.*CA/);
});

test('没有外查、样本已被本地规则拒绝时不能宣称远程拦截通过', () => {
  const r = {decision: 'allow', exitCode: 0, metrics: {publicEvidenceRequests: 0}, rules: []};
  assert.match(deployedResult(r), /未外查/);
  const blocked = denial();
  blocked.metrics.publicEvidenceRequests = 0;
  blocked.rules[0] = 'operator-deny-coordinate';
  assert.match(deployedResult(blocked), /本地/);
  assert.match(deployedResult({...r, decision: 'review', exitCode: 11,
    rules: ['public-query-not-enabled']}), /未外查/);
  assert.throws(() => deployedResult({...r, decision: 'review', exitCode: 11}));
});

test('不允许用其他策略冒充安装目录中的正式策略，安装位置必须为绝对路径', () => {
  assert.throws(() => main(['--policy', __filename]), /用法/);
  assert.throws(() => main(['--root', '.']), /用法/);
  assert.throws(() => main(['--skip-osv']), /用法/);
  assert.throws(() => main(['--online', '--offline']), /用法/);
});
