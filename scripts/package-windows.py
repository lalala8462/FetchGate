"""从源码构建 Windows x64 安装包，可同时构建 Linux x64 发行包。"""

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
STEM = "fetchgate-windows-amd64"
LINUX = "fetchgate-linux-amd64"


def manifest(files):
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                   for name, data in files.items()).encode("utf-8")


def windows_text(path, encoding):
    return (ROOT / path).read_text("utf-8-sig").replace("\n", "\r\n").encode(encoding)


def build(exe, target):
    env = dict(os.environ, GOOS=target, GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0")
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-o", str(exe), "./cmd/fetchgate"],
                   cwd=ROOT, env=env, check=True)


def linux_archive(exe, licenses):
    # 两端使用同一份验收逻辑。Linux 保留 LF，避免破坏脚本的解释器指令。
    files = {
        "操作说明.txt": (ROOT / "docs/linux-quickstart.txt").read_text("utf-8-sig").encode("utf-8"),
        "hooks.example.json": (ROOT / "examples/hooks.example.json").read_bytes(),
        "fetchgate": exe.read_bytes(),
        **{name: (ROOT / "scripts" / name).read_text("utf-8-sig").encode("utf-8")
           for name in ("install.sh", "verify-install.sh", "disable.sh", "verify-install.cjs")},
        **licenses,
    }
    files["SHA256SUMS.txt"] = manifest(files)
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode="w") as package:
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                entry.mode = 0o755 if name == "fetchgate" or name.endswith((".sh", ".cjs")) else 0o644
                package.addfile(entry, io.BytesIO(data))
    buffer.seek(0)
    with tarfile.open(fileobj=buffer, mode="r:gz") as package:
        if package.getnames() != list(files) or any(package.extractfile(n).read() != b for n, b in files.items()):
            raise ValueError("Linux 发行包内容复核失败")
    return buffer.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--with-linux", action="store_true", help="同时生成 Linux x64 程序和带安装、验收及 Hook 示例的 tar.gz")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(exist_ok=True, parents=True)
    exe = out / (STEM + ".exe")
    archive = out / (STEM + ".zip")
    targets = [exe, archive]
    if args.with_linux:
        linux_exe, linux_tar = out / LINUX, out / (LINUX + ".tar.gz")
        targets.extend([linux_exe, linux_tar])
    sums = out / "SHA256SUMS.txt"
    go = Path(subprocess.check_output(["go", "env", "GOROOT"], cwd=ROOT, text=True).strip())
    licenses = {"LICENSE": (ROOT / "LICENSE").read_bytes(), "LICENSE-Go": (go / "LICENSE").read_bytes()}
    # 共享目录中的其他制品沿用既有摘要，不能把未核对的改动一起签入新清单。
    old = {}
    if sums.exists():
        for line in sums.read_text("ascii").splitlines():
            expected, name = line.split("  ", 1)
            if not name or Path(name).name != name or name in old:
                raise ValueError("无效或重复的制品名")
            if out / name not in targets:
                data = (out / name).read_bytes()
                if hashlib.sha256(data).hexdigest() != expected:
                    raise ValueError(f"已有制品摘要不符，请先核对 {name}")
            old[name] = line
    for name, data in licenses.items():
        if (out / name).exists() and (out / name).read_bytes() != data:
            raise ValueError(f"共享许可证 {name} 不一致，请核对工具链版本")
    build(exe, "windows")
    if args.with_linux:
        build(linux_exe, "linux")
        linux_tar.write_bytes(linux_archive(linux_exe, licenses))
    files = {
        "操作说明.txt": windows_text("docs/windows-quickstart.txt", "utf-8-sig"),
        "hooks.example.json": windows_text("examples/hooks.example.json", "utf-8"),
        "install.cmd": windows_text("scripts/install.cmd", "ascii"),
        "disable.cmd": windows_text("scripts/disable.cmd", "ascii"),
        "windows-path.ps1": windows_text("scripts/windows-path.ps1", "utf-8-sig"),
        "verify-install.cmd": windows_text("scripts/verify-install.cmd", "ascii"),
        "verify-install.cjs": windows_text("scripts/verify-install.cjs", "utf-8"),
        "fetchgate.exe": exe.read_bytes(),
        **licenses,
    }
    files["SHA256SUMS.txt"] = manifest(files)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as package:
        for name, data in files.items():
            # 固定条目时间，避免仅因打包时刻不同而更改 ZIP 摘要。
            package.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(buffer) as package:
        if package.namelist() != list(files) or any(package.read(n) != b for n, b in files.items()):
            raise ValueError("ZIP 内容复核失败")
    archive.write_bytes(buffer.getvalue())
    for name, data in licenses.items():
        if not (out / name).exists():
            (out / name).write_bytes(data)
    for path in (*targets, *(out / n for n in licenses)):
        old[path.name] = manifest({path.name: path.read_bytes()}).decode("ascii").strip()
    sums.write_bytes(("\n".join(old.values()) + "\n").encode("ascii"))
    print(old[archive.name])
    if args.with_linux:
        print(old[linux_tar.name])


if __name__ == "__main__":
    main()
