"""用真实 npm 和本地模拟仓库验证显式命令、Hook 和 Jenkins。"""

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

PREFIX = '/repository/fixture/'


def sri(blob):
    return 'sha512-' + base64.b64encode(hashlib.sha512(blob).digest()).decode('ascii')


def jsonbytes(value):
    return json.dumps(value, separators=(',', ':')).encode()


def archive(manifest):
    stream = io.BytesIO()
    contents = {
        'package/package.json': jsonbytes(manifest),
        'package/install-marker.js': b"require('node:fs').writeFileSync(process.env.FETCHGATE_FIXTURE_INSTALL_MARKER,'synthetic');",
    }
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for name, data in contents.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o644
            tar.addfile(entry, io.BytesIO(data))
    return gzip.compress(stream.getvalue(), mtime=0)


def replay(binary):
    graph = {'fixture-tool': ['file-entry-cache'], 'file-entry-cache': ['fixture-cache'],
             'fixture-cache': ['fixture-store'], 'fixture-store': ['@fixture/memory', '@fixture/utils'],
             '@fixture/memory': ['@fixture/utils'], '@fixture/utils': []}
    version = '1.0.0'
    hits, responses, tarpaths = [], {}, {}

    class Registry(BaseHTTPRequestHandler):
        def do_GET(self):
            path = unquote(urlsplit(self.path).path)
            hits.append(path)
            if path not in responses:
                self.send_error(404)
                return
            data = responses[path]
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream' if path.endswith('.tgz') else 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(('127.0.0.1', 0), Registry) as server:
        registry = f'http://127.0.0.1:{server.server_port}{PREFIX}'
        for name, deps in graph.items():
            manifest = {'name': name, 'version': version, 'dependencies': dict.fromkeys(deps, version),
                        'scripts': {'postinstall': 'node install-marker.js'}}
            blob = archive(manifest)
            rel = f"{name}/-/{name.split('/')[-1]}-{version}.tgz"
            tarpaths[name] = PREFIX + rel
            responses[PREFIX + rel] = blob
            dist = {'tarball': registry + rel, 'integrity': sri(blob)}
            responses[PREFIX + name] = jsonbytes({'name': name, 'dist-tags': {'latest': version},
                                                  'versions': {version: {**manifest, 'dist': dist}}})
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix='fetchgate-fixture-') as base:
                replay_commands(binary, pathlib.Path(base).resolve(), registry, tarpaths, hits, 'fixture-tool', version)
        finally:
            server.shutdown()


def replay_commands(binary, base, registry, tarpaths, hits, tool, version):
    # 使用独立的日常策略和 npm 配置，项目、缓存及脚本标记都在临时目录里。
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'COMSPEC'}}
    for key in ('TEMP', 'TMP', 'TMPDIR', 'APPDATA', 'LOCALAPPDATA'):
        env[key] = str(base)
    for name in ('userconfig', 'globalconfig'):
        config = base / (name + '.npmrc')
        config.write_bytes(b'')
        env['npm_config_' + name] = str(config)
    env['npm_config_registry'] = registry
    env['npm_config_cache'] = str(base / 'npm-cache')
    policy = base / 'trusted-policy.json'
    # npm 的 HTTP 客户端也可能读取 HTTPS_PROXY，回环仓库始终直连。
    child = dict(env, HOME=str(base), USERPROFILE=str(base), XDG_CACHE_HOME=str(base / 'cache'), NO_PROXY='127.0.0.1')
    cfg = {'version': 'fixture', 'registry': registry,
           'skipPackages': [tool + '@' + version, 'file-entry-cache', 'fixture-cache',
                            'fixture-store', '@fixture/*']}
    manifest = {'name': 'fixture-project', 'version': '1.0.0', 'private': True,
                # 仅让合成测试包执行标记脚本，保持 npm 12 自身的授权规则。
                'allowScripts': {tool: True},
                'dependencies': {tool: version},
                'scripts': {name: 'node fixture-script.js' for name in ('postinstall', 'dev', 'build', 'test')}}

    def project(name):
        cwd = base / name
        cwd.mkdir()
        (cwd / 'package.json').write_bytes(jsonbytes(manifest))
        (cwd / 'fixture-script.js').write_bytes(
            b"require('node:fs').appendFileSync('events.txt', process.env.npm_lifecycle_event + '\\n');\n")
        return cwd

    def invoke(cwd, command, expected=0, offline=False):
        hits.clear()
        child['FETCHGATE_FIXTURE_INSTALL_MARKER'] = str(cwd / 'dependency-postinstall.txt')
        proc = subprocess.run([str(binary), '--policy', str(policy), '--events', *command.split()], cwd=cwd, env=child, capture_output=True, timeout=75)
        lines = proc.stderr.splitlines()
        start = json.loads(lines[0])
        end = next(json.loads(line) for line in reversed(lines) if line.startswith(b'{') and b'task_end' in line)
        metrics = end.get('metrics') or {}
        summary = {'scenario': cwd.name, 'command': command, 'exitCode': proc.returncode,
                   'rules': end.get('rules') or [], 'deliveries': metrics.get('verifiedDeliveries')}
        assert start['event'] == 'task_start' and start['taskId'] == end['taskId'], summary
        assert end['event'] == 'task_end' and end['manager'] == 'npm', summary
        assert end['exitCode'] == proc.returncode == expected, summary
        if offline:
            assert metrics.get('publicEvidenceRequests') == 2, summary
            assert metrics.get('osvPackagesQueried') == len(tarpaths) and not metrics.get('osvPackagesChecked'), summary
            rule = 'osv-network-unavailable' if expected else 'osv-network-continued'
            assert rule in summary['rules'], summary
            reports = list(base.rglob('*-' + end['taskId'] + '.txt'))
            assert len(reports) == 1 and rule in reports[0].read_text(encoding='utf8'), summary
        else:
            assert metrics.get('publicEvidenceRequests') == 0, summary
        if expected and not offline:
            assert 'operator-deny-coordinate' in summary['rules'], summary
        print(json.dumps(summary), flush=True)
        return summary['deliveries']

    tarballs = set(tarpaths.values())
    for mode in ('local', 'jenkins'):
        if mode == 'jenkins':
            child.update(CI='true', JENKINS_URL='http://jenkins.invalid/', BUILD_NUMBER='17')
        policy.write_bytes(jsonbytes(cfg))
        cwd = project(mode)
        assert invoke(cwd, 'install') == len(tarpaths)
        # 两个全新项目共用 npm 缓存。第二次无需下载，仍要核验全部包体。
        assert tarballs.intersection(hits) == (tarballs if mode == 'local' else set())
        assert (cwd / 'dependency-postinstall.txt').read_bytes() == b'synthetic'
        events = cwd / 'events.txt'
        assert events.read_text(encoding='utf8').splitlines() == ['postinstall']
        lock = (cwd / 'package-lock.json').read_bytes()
        assert invoke(cwd, 'install') == 0
        assert tarballs.isdisjoint(hits)
        assert (cwd / 'package-lock.json').read_bytes() == lock
        # 项目脚本直接交给原生 npm。旧的 FetchGate 调用必须在脚本执行前返回。
        npm = shutil.which('npm.cmd' if os.name == 'nt' else 'npm', path=child['PATH'])
        assert npm
        for command in ('npm run dev', 'npm --silent run build', 'npm --silent test'):
            args = command.split()
            old = subprocess.run([str(binary), '--policy', str(policy), *args], cwd=cwd,
                                 env=child, capture_output=True, timeout=30)
            assert old.returncode == 11 and not old.stdout
            subprocess.run([npm, *args[1:]], cwd=cwd, env=child, capture_output=True, timeout=30, check=True)
        assert events.read_text(encoding='utf8').splitlines() == ['postinstall', 'postinstall', 'dev', 'build', 'test']

        # 使用空目录验证显式忽略脚本，避免已安装的依赖产生假阳性。
        quiet = project(mode + '-ignore')
        assert invoke(quiet, 'install --ignore-scripts') == len(tarpaths)
        assert (quiet / 'node_modules' / tool / 'package.json').is_file()
        assert not (quiet / 'dependency-postinstall.txt').exists() and not (quiet / 'events.txt').exists()

        # 脚本默认启用时，仍应在传递依赖的包体交付前执行拒绝规则。
        denial = {'id': 'fixture-deny', 'name': 'fixture-cache', 'version': version}
        policy.write_bytes(jsonbytes({**cfg, 'denyRules': [denial]}))
        blocked = project(mode + '-blocked')
        invoke(blocked, 'install', 10)
        assert tarpaths['fixture-cache'] not in hits
        assert not (blocked / 'dependency-postinstall.txt').exists() and not (blocked / 'events.txt').exists()
        # 只让本次回放的 OSV 连接不可用，合成仓库仍由回环 HTTP 提供。
        offline = project(mode + '-offline')
        (offline / 'package-lock.json').write_bytes(lock)
        policy.write_bytes(jsonbytes({'version': 'offline-test', 'registry': registry,
                                      'onlinePublic': True}))
        child['HTTPS_PROXY'] = 'http://127.0.0.1:0'
        assert invoke(offline, 'ci', 11, offline=True) == 0
        assert not hits and not (offline / 'node_modules').exists()
        assert invoke(offline, 'ci', offline=True) == len(tarpaths)
        assert not hits
        assert (offline / 'dependency-postinstall.txt').read_bytes() == b'synthetic'
        del child['HTTPS_PROXY']
    print('PASS: local and Jenkins explicit commands, scripts, offline retry, explicit ignore and denial', flush=True)


def hook_smoke(binary):
    with tempfile.TemporaryDirectory(prefix='fetchgate-hook-fixture-') as root:
        base = pathlib.Path(root).resolve()
        trusted, cwd = base / 'trusted program', base / 'project folder'
        trusted.mkdir()
        cwd.mkdir()
        exe = trusted / ('fetchgate.exe' if os.name == 'nt' else 'fetchgate')
        shutil.copy2(binary, exe)
        policy = trusted / 'trusted-policy.json'
        cfg = {'version': 'fixture', 'registry': 'http://repo.example.invalid/repo/'}
        policy.write_bytes(jsonbytes(cfg))

        def hook(command, claude=False):
            payload = {'hook_event_name': 'PreToolUse', 'tool_name': 'Bash', 'cwd': str(cwd),
                       'tool_input': {'command': command, 'description': 'test'}}
            proc = subprocess.run([str(exe), 'hook'] + (['--claude'] if claude else []), cwd=cwd,
                                  input=jsonbytes(payload), capture_output=True, timeout=10, check=True)
            return json.loads(proc.stdout).get('hookSpecificOutput', {})

        for command in ('git status', 'curl https://example.invalid', 'npx --yes eslint', 'echo npm install'):
            assert not hook(command), command
        for command in ('npm ci > output', 'npm install && npm run build', 'npm $cmd'):
            assert hook(command)['permissionDecision'] == 'deny', command

        for claude in (False, True):
            for command in ('npm run dev', 'npm --silent run build', 'npm --prefix app run build', 'npm --workspaces test', 'npm test', 'yarn build', 'yarn run check'):
                assert not hook(command, claude), command
            assert hook('npm test && npm add axios', claude)['permissionDecision'] == 'deny'
            for command in ('npm ci', 'npm.cmd install --ignore-scripts', 'npm add -D axios@^1.0.0', 'npm update axios'):
                result = hook(command, claude)
                assert result['hookEventName'] == 'PreToolUse'
                if claude:
                    assert 'permissionDecision' not in result
                else:
                    assert result['permissionDecision'] == 'allow'
                updated = result['updatedInput']
                assert updated['description'] == 'test' and len(updated) == 2
                rewritten = updated['command']
                prefix = '& ' if os.name == 'nt' and not claude else ''
                words = command.split()[1:]
                assert rewritten == prefix + ' '.join(f"'{w}'" for w in [exe, '--policy', policy, *words]), rewritten
                assert not hook(rewritten, claude)
                assert hook(rewritten.replace(str(policy), str(cwd / 'other.json')), claude)['permissionDecision'] == 'deny'

        # 模拟宿主执行改写后的空项目安装。应完全不访问仓库。
        assert not hook('npm --version')
        check = hook('npm install --ignore-scripts')['updatedInput']['command']
        shell = ['powershell.exe', '-NoProfile', '-Command'] if os.name == 'nt' else ['sh', '-c']
        (cwd / 'package.json').write_bytes(jsonbytes({'name': 'empty-project', 'version': '1.0.0'}))
        env = {k: v for k, v in os.environ.items() if k.upper() in {'PATH','SYSTEMROOT','WINDIR','PATHEXT','COMSPEC'}}
        for key in ('TEMP','TMP','TMPDIR','USERPROFILE','HOME','APPDATA','LOCALAPPDATA'):
            env[key] = str(base)
        env['npm_config_registry'] = cfg['registry']
        subprocess.run([*shell, check], cwd=cwd, env=env, capture_output=True, timeout=30, check=True)
        assert (cwd / 'package-lock.json').is_file()
        policy.write_bytes(jsonbytes({**cfg, 'hookRewrite': False}))
        assert hook('npm ci')['permissionDecision'] == 'deny' and not hook(check)
        policy.write_bytes(b'{')
        assert hook('npm install')['permissionDecision'] == 'deny' and not hook('git status') and not hook('yarn install')
        print('PASS: Codex and Claude hooks, explicit install commands and invalid policy')


def main():
    if not __debug__:
        raise SystemExit('回放需要开启断言')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=pathlib.Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--hook', action='store_true')
    group.add_argument('--install', action='store_true')
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if not args.install:
        hook_smoke(binary)
    if not args.hook:
        replay(binary)


if __name__ == '__main__':
    main()
