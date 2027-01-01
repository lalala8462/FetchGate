'use strict'
const { policy, url, input, mode } = JSON.parse(require('node:fs').readFileSync(0))
const semver = require('node:module').createRequire(process.argv[1])('semver')
const assert = require('node:assert/strict')
const { inspector, limit } = require('./inspect.cjs')
const { lookup, applies, cvss, severity } = require('./osv.cjs')

async function send (phase, data) {
  const res = await fetch(url, {
    method: 'POST', headers: { 'x-fetchgate': 'test' }, body: JSON.stringify({ phase, ...data })
  })
  if (phase === 'osv') {
    assert.equal(res.status, 200)
    return res.json()
  }
  assert.ok([204, 403].includes(res.status))
}

function versions () {
  const hit = (version, events) => applies(semver.compare, version, events)
  const events = [{ fixed: '2.0.0' }, { introduced: '0' }, { limit: '4.0.0' }, { introduced: '3.0.0-beta' }]
  for (const v of ['0.0.0-alpha', '3.0.0-beta', '3.0.0+build']) assert.ok(hit(v, events))
  for (const v of ['2.0.0', '3.0.0-alpha', '4.0.0']) assert.ok(!hit(v, events))
  for (const pre of ['alpha', 'beta.2', 'beta.10']) assert.ok(hit('1.2.3-' + pre, [{ introduced: '1.2.3-alpha' }, { fixed: '1.2.3' }]))
  assert.ok(hit('1.2.3-beta.10', [{ introduced: '1.2.3-beta.2' }]))
  const last = [{ introduced: '0' }, { last_affected: '1.0.0' }]
  assert.ok(hit('1.0.0', last) && !hit('1.0.1', last))
  assert.throws(() => hit('1.0.0', [{ introduced: 'invalid' }]))
}

function ratings () {
  const base = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
  const optional = '/E:F/RL:O/RC:C/CR:H/IR:M/AR:L/MAV:P/MAC:H/MPR:L/MUI:R/MS:C/MC:L/MI:N/MA:H'
  for (const vector of [base, base + '/E:X', base + optional, base.replace('3.1', '3.0') + optional,
    'CVSS:3.1/S:U/AV:N/E:F/AC:L/PR:N/UI:N/C:H/I:H/RL:X/A:H']) assert.equal(cvss(vector), 9.8)
  for (const suffix of ['/AV:N', '/RC:X/RC:U', '/MAV:X/MAV:X', '/E:', '/RL:Q', '/RC:CR', '/MUI:H', '/OTHER:X', '/', '/MA']) {
    assert.equal(cvss(base + suffix), undefined)
  }
  for (const bad of [base.replace('/C:H', '/E:X'), base.replace('/S:U', '/S:X'), base.replace('3.1', '4.0')]) assert.equal(cvss(bad), undefined)
  const score = v => ({ type: 'CVSS_V3', score: v })
  const critical = score(base + '/E:X')
  const high = score('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')
  const medium = score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N')
  const bad = score('CVSS:3.1/AV:N')
  const unknown = { type: 'CVSS_V4', score: 'CVSS:4.0/AV:N' }
  for (const [db, eco, vectors, rank] of [
    [null, null, [], 0], [null, null, [bad], 0], [null, null, [unknown], 0],
    ['low', null, [], 1], [null, 'moderate', [], 2], ['low', 'mEdIuM', [critical, high], 4],
    [' HIGH ', 'low', [bad], 3], [null, 'Critical', [unknown], 4], ['high', 42, [], 3],
    [null, null, [unknown, high], 3], [null, null, [high, unknown], 3],
    [null, null, [bad, critical], 4], [null, null, [critical, bad], 4],
    ['low', null, [medium], 2], ['low', 'unknown', [], 0], [null, 42, [medium], 0],
    ['moderate', null, [unknown], 0], [null, null, [bad, medium], 0]
  ]) {
    assert.equal(severity([{ database_specific: db && { severity: db }, ecosystem_specific: eco && { severity: eco }, severity: vectors }]), rank)
  }
}

async function main () {
  if (mode === 'unit') {
    versions()
    ratings()
    await routes()
    await paths()
    return
  }
  if (mode === 'query') {
    const results = await lookup(semver.compare, send, limit)(input)
    console.log(JSON.stringify(results))
    return
  }
  try {
    for (const item of input) item.parent = input[item.parent - 1]
    await inspector(policy, 'npmjs', semver, send).inspect(input)
  } catch (err) {
    if (!err.rule) throw err
    await send('stop', { rule: err.rule, code: 11 })
  }
}
main().catch(err => { console.error(err); process.exitCode = 1 })

async function routes () {
  const registry = 'http://repo.example.invalid:8081/repository/npm/'
  const skipPackages = ['@a/*', 'pkg']
  const config = { registry, skipPackages }
  const integrity = 'sha512-' + Buffer.alloc(64).toString('base64')
  const meta = { 'pacote-req-type': 'packument', 'pacote-pkg-id': 'registry:@a/b' }
  const tar = { 'pacote-req-type': 'tarball' }
  const empty = async (phase, { results }) => {
    assert.equal(phase, 'results')
    assert.deepEqual(results, [])
  }
  const make = (replace, custom = config, emit = empty) => inspector(custom, replace, semver, emit)
  const gate = make('npmjs')
  await gate.request(registry + '@a%2Fb', meta)
  for (const url of [registry.replace('http:', 'https:') + '@a/b', registry.replace(':8081', ':8082') + '@a/b',
    registry.replace('npm/', 'npm-other/') + '@a/b', registry + '../@a/b', registry.replace('y/npm', 'y%2Fnpm') + '@a/b',
    'invalid://[', registry + '@a/b/-/', registry + '@a/b?token=fake', registry.replace('://', '://fake@') + '@a/b', registry + '%252e%252e/@a/b']) {
    await assert.rejects(gate.request(url, meta))
  }
  for (const name of ['pkg', '@a/b']) {
    const path = name + '/-/' + name.split('/').pop() + '-1.0.0.tgz'
    const spec = { name, version: '1.0.0', integrity }
    const locked = { ...spec, resolved: 'https://registry.npmjs.org/' + path }
    for (const mode of ['npmjs', 'registry.npmjs.org', 'always']) {
      const g = make(mode)
      await g.inspect([locked])
      await g.request(registry + path, tar, integrity)
      await assert.rejects(g.request(registry + path, tar, integrity.replace('-A', '-B')))
      for (const url of [locked.resolved, 'https://other.invalid/' + path, 'http://repo.example.invalid:8081/' + path]) {
        await assert.rejects(g.request(url, tar, integrity))
      }
    }
    await assert.rejects(make('never').inspect([locked]))
    await assert.rejects(gate.request(registry + path, tar, ''), /invalid-request-digest/)
    await assert.rejects(gate.inspect([{ ...spec, resolved: registry + 'custom.tgz' }]))
    for (const [rule, want] of [[{ name, version: spec.version }, 'operator-deny-coordinate'], [{ sha512: integrity }, 'operator-deny-digest']]) {
      const cfg = { ...config, denyRules: [{ ...rule, id: 'block' }] }
      let calls = 0
      const g = make('npmjs', cfg, async (phase, { results }) => {
        calls++
        assert.equal(phase, 'results')
        assert.deepEqual(results, [{ component: 'npm:<redacted>', rule: want, exitCode: 10, evidence: ['block'] }])
      })
      await g.inspect([spec])
      assert.equal(calls, 1)
    }
  }
  await assert.rejects(gate.inspect([{ name: 'pkg', version: '1.0.0', parent: 1 }]), /invalid-npm-plan/)
  for (const bad of [{}, { name: 123 }, { name: ['pkg'] }, { name: 'pkg', version: 1 }, { name: 'pkg', version: ['1.0.0'] }]) {
    await assert.rejects(gate.inspect([{ version: '1.0.0', ...bad }]), { rule: 'unknown-coordinate' })
  }
}

async function paths () {
  const calls = new Set()
  const config = { ...policy, skipPackages: ['@company/*', 'internal-only'] }
  const g = inspector(config, 'npmjs', semver, async (phase, { queries, results }) => {
    if (phase === 'results') {
      assert.ok(results.every(r => !r.exitCode))
      return
    }
    for (const q of queries) {
      const key = q.package.name + '@' + q.version
      assert.ok(!calls.has(key))
      calls.add(key)
    }
    return { doc: { results: queries.map(() => ({})) } }
  })
  const node = (name, parent, version = '1.0.0') => ({ name, version, parent })
  const entry = node('entry'), shared = node('shared'), api = node('@company/api')
  const nested = node('shared', entry), hidden = node('internal-only', api)
  await g.inspect([entry, shared, api, nested, node('@public/nested', shared),
    hidden, node('@public/nested', nested, '2.3.0'), node('leaf', hidden)])
  assert.equal(calls.size, 5)
  for (const [k, expected] of [
    ['npm:entry@1.0.0', ['npm:entry@1.0.0']],
    ['npm:shared@1.0.0', ['npm:shared@1.0.0']],
    ['npm:@public/nested@1.0.0', ['npm:shared@1.0.0', 'npm:@public/nested@1.0.0']],
    ['npm:@public/nested@2.3.0', ['npm:entry@1.0.0', 'npm:shared@1.0.0', 'npm:@public/nested@2.3.0']],
    ['npm:leaf@1.0.0', ['npm:<redacted>', 'npm:<redacted>', 'npm:leaf@1.0.0']],
    ['npm:alias@1.0.0', []], ['npm:internal-only@1.0.0', []], ['npm:@company/api@1.0.0', []],
    ['npm:unreachable@1.0.0', []], ['npm:missing@1.0.0', []]
  ]) {
    assert.deepEqual(g.chain(k), expected)
    g.chain(k).pop()
    assert.deepEqual(g.chain(k), expected)
  }
  await g.bundled(node('entry'), {
    'node_modules/@company/private': node('@company/private'),
    'node_modules/@company/private/node_modules/lib': node('lib')
  })
  assert.deepEqual(g.chain('npm:lib@1.0.0'), ['npm:entry@1.0.0', 'npm:<redacted>', 'npm:lib@1.0.0'])
  await Promise.all(Array.from({ length: 48 }, (_, i) => g.inspect([node('good-' + (i % 16))])))
  assert.equal(calls.size, 22)
  await g.inspect([{ ...node('later'), detached: true }])
  assert.deepEqual(g.chain('npm:later@1.0.0'), [])
  await g.inspect([node('later', entry)])
  assert.deepEqual(g.chain('npm:later@1.0.0'), ['npm:entry@1.0.0', 'npm:later@1.0.0'])
  assert.equal(calls.size, 23)
}
