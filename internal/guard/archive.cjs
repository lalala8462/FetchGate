'use strict'

const { createGunzip } = require('node:zlib')
const { createHash } = require('node:crypto')
const { statSync } = require('node:fs')
const path = require('node:path')

const { check, parseJSON } = require('./inspect.cjs')

// Linux 也可能挂载不区分大小写的卷。只读检查 npm 创建的目录，不写入探测文件。
function distinguishesCase (dir) {
  if (!dir || process.platform !== 'linux') return false
  const parent = path.dirname(dir), name = path.basename(dir)
  const other = name === name.toUpperCase() ? name.toLowerCase() : name.toUpperCase()
  return statSync(dir).dev === statSync(parent).dev && !statSync(path.join(parent, other), { throwIfNoEntry: false })
}

// 使用当前 npm 自带的 tar 解析 PAX、文件名和正文。只读取实际安装位置的清单。
module.exports = async function inspect (tar, bytes, pkg, integrity, dir, count = 20000, limit = 512 << 20) {
  check('sha512-' + createHash('sha512').update(bytes).digest('base64') === integrity, 'digest-mismatch')
  const parser = tar.t({ strict: true, noResume: true })
  const seen = new Set()
  const packages = new Map()
  let root, eof, ended, invalid, caseSensitive
  parser.on('ignoredEntry', () => { invalid = true })
  parser.on('error', () => { invalid = true })
  parser.on('eof', () => { eof = true })
  parser.on('end', () => { ended = true })
  parser.on('entry', entry => {
    check(!entry.header.path.includes('\\'), 'unsafe-archive-path')
    const parts = entry.path.replace(/\/$/, '').split('/')
    check(parts[0] !== '.' && !parts.some(p => !p || p === '..' ||
      /[\\:<>"|?*\0\r\n]|^(?:CON|NUL|AUX|PRN|COM[1-9]|LPT[1-9])(?:\.|$)| $/i.test(p) ||
      (p !== '.' && p.endsWith('.'))), 'unsafe-archive-path')
    const top = parts.shift()
    root ??= top
    check(root === top, 'unsafe-archive-path')
    const name = parts.filter(p => p !== '.').join('/')
    const lower = name.toLowerCase()
    const key = name !== lower && (caseSensitive ??= distinguishesCase(dir)) ? name : lower
    check(!seen.has(key) && seen.size < count, 'unsafe-archive-path')
    seen.add(key)
    if (entry.type === 'Directory') check(!entry.size, 'invalid-archive')
    else {
      check(name && (entry.type === 'File' || entry.type === 'OldFile'), 'unsupported-archive-entry')
      if (/^(?:node_modules\/(?:@[\w.-]+\/)?[\w.-]+\/)*package\.json$/.test(name)) {
        const chunks = []
        if (entry.size <= (1 << 20)) entry.on('data', b => chunks.push(b))
        entry.on('end', () => {
          let data
          try { data = parseJSON(Buffer.concat(chunks)) } catch {}
          packages.set(name.slice(0, -13), data)
        })
      }
    }
    entry.resume()
  })
  // 完整消费 gzip 以核验各段 CRC，tar 结束后只接受零填充。
  const stream = createGunzip()
  stream.end(bytes)
  let rest = Buffer.alloc(0)
  for await (const chunk of stream) {
    limit -= chunk.length
    check(limit >= 0, 'archive-expanded-limit-or-crc')
    const data = rest.length ? Buffer.concat([rest, chunk]) : chunk
    let i = 0
    for (; !eof && i + 512 <= data.length; i += 512) parser.write(data.subarray(i, i + 512))
    rest = data.subarray(i)
    if (eof) {
      check(!rest.some(Boolean), 'archive-trailing-content')
      rest = Buffer.alloc(0)
    }
  }
  parser.end()
  check(ended && !invalid && !rest.length && !bytes.subarray(stream.bytesWritten).some(Boolean), 'invalid-archive')
  const main = packages.get('')
  check(main && main.name === pkg.name && main.version === pkg.version, 'archive-identity-mismatch')
  packages.delete('')
  for (const list of [main.bundleDependencies, main.bundledDependencies]) {
    for (const dep of list === true ? Object.keys(main.dependencies || {}) : Array.isArray(list) ? list : []) {
      const loc = 'node_modules/' + dep
      if (packages.has(loc)) {
        const child = packages.get(loc)
        check(child?.name && child.version, 'invalid-bundled-package-manifest')
      }
    }
  }
  return Object.fromEntries([...packages].filter(([, p]) => p?.name && p.version).map(([path, { name, version }]) => [path, { name, version }]))
}
