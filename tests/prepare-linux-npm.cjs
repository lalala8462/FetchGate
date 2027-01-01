'use strict';

// 仅为 Linux 隔离回放创建新副本，不修改原 npm。
const fs = require('node:fs');
const path = require('node:path');

function prepare(npm, dest) {
  const cli = fs.realpathSync(npm);
  const source = path.dirname(path.dirname(cli));
  if (cli !== path.join(source, 'bin', 'npm-cli.js')) throw new Error('npm 需指向 npm-cli.js');
  const pkg = JSON.parse(fs.readFileSync(path.join(source, 'package.json'), 'utf8'));
  if (pkg.name !== 'npm' || typeof pkg.version !== 'string' ||
      !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(pkg.version)) {
    throw new Error('npm 版本文件无效');
  }
  // 同时检查配套的 npx 在安装前后仍指向原生客户端。
  const tools = ['npm', 'npx'];
  for (const name of tools) {
    const file = path.join(source, 'bin', name + '-cli.js');
    if (!fs.lstatSync(file).isFile()) throw new Error(name + ' 入口必须是普通文件');
  }

  // 独占新目录，复制时保留内部链接，不跟随它们写回源目录。
  fs.mkdirSync(dest, {mode: 0o700});
  const copy = path.join(dest, 'npm');
  fs.cpSync(source, copy, {recursive: true, verbatimSymlinks: true});
  fs.mkdirSync(path.join(dest, 'bin'), {mode: 0o700});
  for (const name of tools) {
    const file = path.join(copy, 'bin', name + '-cli.js');
    const data = fs.readFileSync(file);
    const lf = data.indexOf(10);
    if (lf < 2 || !data.subarray(0, 2).equals(Buffer.from('#!'))) throw new Error(name + ' 缺少启动行');
    fs.chmodSync(file, 0o700);
    if (data[lf - 1] === 13) {
      // 只去掉启动行末尾的 CR，保留 JS 正文的所有原始字节。
      fs.writeFileSync(file, Buffer.concat([data.subarray(0, lf - 1), data.subarray(lf)]));
      console.error('[准备] 已将隔离副本 ' + name + ' 的启动行转换为 LF。');
    }
    fs.symlinkSync('../npm/bin/' + name + '-cli.js', path.join(dest, 'bin', name));
  }
  console.log(pkg.version);
}

try {
  if (process.platform !== 'linux' || process.argv.length !== 4) {
    throw new Error('用法 node tests/prepare-linux-npm.cjs 原生npm入口 新的隔离目录');
  }
  prepare(process.argv[2], process.argv[3]);
} catch (error) {
  console.error('[FAIL] 准备隔离 npm 失败。' + (error.code || error.message));
  process.exitCode = 1;
}
