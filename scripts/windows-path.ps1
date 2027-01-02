#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Position = 0)]
    [ValidateSet('Status', 'Install', 'Disable')]
    [string]$Action = 'Status',
    [string]$InstallDir = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FetchGate'),
    [ValidateSet('Start', 'Elevated')]
    [string]$Launcher,
    [string]$RegistryData
)

# 只调整系统 Path 中的专用目录。保留其他项的原始拼写、顺序、空项和环境变量引用。
function Get-FetchGatePathPlan {
    param([string]$Original, [string]$Root, [string]$Operation)

    $kept = [Collections.Generic.List[string]]::new()
    $found = 0
    foreach ($part in $Original.Split(';')) {
        $path = [Environment]::ExpandEnvironmentVariables($part.Trim().Trim('"')).Replace('/', '\').TrimEnd('\')
        if ($path -ieq $Root) { $found++ }
        else { $kept.Add($part) }
    }
    $without = $kept -join ';'
    $enabled = if ($without.Length) { "$Root;$without" } else { $Root }
    $next = switch ($Operation) {
        'Install' { $enabled }
        'Disable' { $without }
        'Status'  { $Original }
    }
    [pscustomobject]@{ Value = $next; Count = $found; First = ($Original -ieq $enabled) }
}

function Open-FetchGateEnvironment {
    param([bool]$Writable)
    [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $Writable)
}

function Get-FetchGateMachinePath {
    param($Key)
    $kind = $Key.GetValueKind('Path')
    if ($kind -notin @('String', 'ExpandString')) { throw '系统 Path 的注册表类型不受支持。' }
    $raw = $Key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ([string]::IsNullOrWhiteSpace($raw)) { throw '无法读取系统 Path。' }
    [pscustomobject]@{ Value = $raw; Kind = $kind }
}

function Set-FetchGateMachinePath {
    param($Key, $Before, [string]$Value)
    # 防止检查和部署期间其他安装程序对 Path 的修改被旧快照覆盖。
    $current = Get-FetchGateMachinePath $Key
    if ($current.Kind -ne $Before.Kind -or $current.Value -cne $Before.Value) {
        throw '系统 Path 已被其他程序修改，请重新预览。'
    }
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Length -ge 32767) {
        throw '拒绝写入空白或过长的系统 Path。'
    }
    $Key.SetValue('Path', $Value, $Before.Kind)
    $saved = Get-FetchGateMachinePath $Key
    if ($saved.Value -cne $Value -or $saved.Kind -ne $Before.Kind) {
        throw '系统 Path 写入后的复核失败，请检查系统环境变量。'
    }
}

function Send-FetchGateEnvironmentChange {
    # 通知桌面环境。已运行的终端、IDE 和服务仍需重启。
    try {
        if (-not ('FetchGate.EnvironmentNotice' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace FetchGate {
    public static class EnvironmentNotice {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr SendMessageTimeout(IntPtr window, uint message,
            UIntPtr param, string value, uint flags, uint timeout, out UIntPtr result);
    }
}
'@
        }
        $reply = [UIntPtr]::Zero
        $sent = [FetchGate.EnvironmentNotice]::SendMessageTimeout(
            [IntPtr]0xffff, 0x1a, [UIntPtr]::Zero, 'Environment', 2, 2000, [ref]$reply)
        if ($sent -eq [IntPtr]::Zero) { throw '通知超时' }
    } catch {
        Write-Warning '系统 Path 已保存，未能通知所有应用。请注销后重新登录。'
    }
}

function Assert-FetchGateProtected {
    param([string]$Path, [switch]$Ancestor)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "拒绝链接或重解析点：$Path" }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sid = [Security.Principal.SecurityIdentifier]
    # 系统、管理员组、TrustedInstaller。上级目录还要检查是否能替换下级目录。
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $unsafe = [Security.AccessControl.FileSystemRights]'Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    if (-not $Ancestor) { $unsafe = $unsafe -bor [Security.AccessControl.FileSystemRights]::Write }
    if ($acl.GetOwner($sid).Value -notin $trusted) { throw "目标需由管理员组或系统拥有：$Path" }
    foreach ($ace in $acl.GetAccessRules($true, $true, $sid)) {
        if ($ace.AccessControlType -ne 'Allow' -or $ace.IdentityReference.Value -in $trusted) { continue }
        if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($ace.FileSystemRights -band $unsafe) { throw "普通账号可能改写或替换目标，请先核对权限：$Path" }
    }
}

function New-FetchGateDirectory {
    param([string]$Path, [switch]$Private)
    if (-not [IO.Directory]::Exists($Path)) {
        # 创建时就设置保护权限，避免从 ProgramData 继承普通用户的写权限。
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $sddl = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        if (-not $Private) { $sddl += '(A;OICI;0x1200a9;;;BU)' }
        $acl.SetSecurityDescriptorSddlForm($sddl)
        $dir = [IO.DirectoryInfo]::new($Path)
        if ($PSVersionTable.PSVersion.Major -le 5) { $dir.Create($acl) }
        else { [IO.FileSystemAclExtensions]::Create($dir, $acl) }
    }
    Assert-FetchGateProtected $Path
}

function Invoke-FetchGateProgram {
    param([string]$Exe, [ValidateSet('setup-npm-version','setup-registries','setup-policy')][string]$Command,
          [string]$MachinePath, [string]$InputJSON)
    # 只运行刚核验的程序，参数固定。管理员进程仅通过系统 Path 查找 Node。
    $info = [Diagnostics.ProcessStartInfo]::new($Exe, $Command)
    $info.WorkingDirectory = [Environment]::SystemDirectory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    $info.RedirectStandardInput = $Command -eq 'setup-policy'
    if ($MachinePath) {
        $info.EnvironmentVariables['Path'] = [Environment]::ExpandEnvironmentVariables($MachinePath)
        # 提权阶段不能按用户前缀选择 npm。实际用户在普通终端做完整验收。
        $info.EnvironmentVariables['FETCHGATE_MACHINE_CHECK'] = '1'
    }
    $proc = [Diagnostics.Process]::Start($info)
    try {
        $output = $proc.StandardOutput.ReadToEndAsync()
        $errors = $proc.StandardError.ReadToEndAsync()
        if ($info.RedirectStandardInput) {
            $bytes = [Text.Encoding]::UTF8.GetBytes($InputJSON)
            $stream = $proc.StandardInput.BaseStream
            try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Close() }
        }
        if (-not $proc.WaitForExit(15000)) { $proc.Kill(); throw "FetchGate $Command 验证超时。" }
        return [pscustomobject]@{ Code = $proc.ExitCode; Output = $output.Result.Trim(); Errors = $errors.Result.Trim() }
    } finally { $proc.Dispose() }
}

function Test-FetchGateProgram {
    param([string]$Exe, [string]$MachinePath)
    $result = Invoke-FetchGateProgram $Exe 'setup-npm-version' $MachinePath
    if ($result.Code -ne 0 -or $result.Output -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$') {
        throw 'FetchGate 验证失败。请检查系统 Path 中的 Node.js 和 npm 版本文件，按新版策略示例核对仓库和私有包白名单。'
    }
}

function Get-FetchGateFileHash {
    param([string]$Path)
    # Windows PowerShell 5.1 的 Get-FileHash 会受外层 -WhatIf 影响，预览也必须实际读取文件。
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($Path)
        try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
        finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}

function Get-FetchGatePackageHash {
    # 快捷安装只使用脚本旁的分发文件。包内摘要检查文件是否混用，发布来源仍需独立核对。
    foreach ($name in 'fetchgate.exe', 'SHA256SUMS.txt') {
        $item = Get-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Force -ErrorAction SilentlyContinue
        if (-not $item -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "缺少有效的 $name，请完整解压 Windows 分发包。"
        }
    }
    $entries = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'SHA256SUMS.txt') -Encoding UTF8 |
        Where-Object { $_ -match '^[0-9a-f]{64}  fetchgate\.exe$' })
    if ($entries.Count -ne 1) { throw '包内缺少唯一的 fetchgate.exe 摘要，请重新核对分发包。' }
    $expected = $entries[0].Substring(0, 64)
    if ((Get-FetchGateFileHash (Join-Path $PSScriptRoot 'fetchgate.exe')) -ne $expected) {
        throw 'fetchgate.exe 与包内摘要不一致，已停止。'
    }
    return $expected
}

function Get-FetchGateRegistries {
    param([string]$MachinePath)
    $result = Invoke-FetchGateProgram (Join-Path $PSScriptRoot 'fetchgate.exe') 'setup-registries' $MachinePath
    if ($result.Code -ne 0 -or -not $result.Output) {
        throw '无法识别本机 npm 仓库，请核对 Node.js、npm 配置和本机仓库地址。'
    }
    return $result.Output
}

function Confirm-FetchGatePolicy {
    param([string]$MachinePath, [string]$RegistryData)
    # 提权前采集的内容只作为候选。先由 Go 重新校验，再展示并请求管理员确认。
    $proposal = if ($RegistryData) {
        [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($RegistryData))
    } else { Get-FetchGateRegistries $MachinePath }
    $result = Invoke-FetchGateProgram (Join-Path $PSScriptRoot 'fetchgate.exe') 'setup-policy' $MachinePath $proposal
    if ($result.Code -ne 0 -or -not $result.Output -or -not $result.Errors) { throw '候选仓库校验失败，未安装。' }
    Write-Host '请核对将为本机所有用户批准的 npm 仓库。'
    Write-Host $result.Errors
    Write-Host '日常安装默认向公网 OSV 查询包名和版本，包括公司镜像中的开源包。'
    Write-Host '使用私有依赖前请核对 skipPackages 长期白名单。白名单仍受仓库、SHA-512 和本地拒绝规则约束。'
    Write-Host '默认保留安装脚本，请仅在可信项目中使用。直接运行 npm 或 npx 不会触发 FetchGate。'
    if ((Read-Host '输入 y 确认写入策略并安装，其他输入取消') -ne 'y') { throw '未确认仓库，已取消安装。' }
    return $result.Output
}

function New-FetchGateLocalPolicy {
    param([string]$Path, [string]$JSON)
    # 严格 JSON 要求 UTF-8 无 BOM。以独占方式新建，防止覆盖并发写入的自定义策略。
    $bytes = [Text.Encoding]::UTF8.GetBytes($JSON)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    Assert-FetchGateProtected $Path
    Write-Output "已创建 $Path。使用私有包前请先按需配置 skipPackages。"
}

function Write-FetchGateUpgradeNotice {
    Write-Host '保留已有策略。请核对 skipPackages 中的私有包白名单。'
    Write-Host '升级后请使用 fetchgate install、add、update 或 ci。请先按新版策略示例核对仓库和私有包白名单。'
}

function Get-FetchGateProgramDacl {
    param([switch]$Private)
    # 只给系统和管理员完全控制，正式程序另给本机 Users 读取和执行。
    $dacl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
    if (-not $Private) { $dacl += '(A;;0x1200a9;;;BU)' }
    return $dacl
}

function Set-FetchGateProgramAccess {
    param([string]$Path, [switch]$Private)
    # 同卷移动可能保留暂存目录的私有权限。只更新文件 DACL，保留属主和审计设置。
    $section = [Security.AccessControl.AccessControlSections]::Access
    $expected = Get-FetchGateProgramDacl -Private:$Private
    # Windows 可能保留 AI 历史标记，必须仍含保护位 P 且每条访问规则完全匹配。
    $readDacl = { (Get-Acl -LiteralPath $Path).GetSecurityDescriptorSddlForm($section) -creplace '^D:PAI', 'D:P' }
    if ((& $readDacl) -ceq $expected) { return }
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($expected, $section)
    if ($PSVersionTable.PSVersion.Major -le 5) { [IO.File]::SetAccessControl($Path, $acl) }
    else { [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($Path), $acl) }
    if ((& $readDacl) -cne $expected) {
        throw "程序权限复核失败：$Path"
    }
}

function Set-FetchGateProgramFile {
    param([string]$Source, [string]$Destination, [string]$Backup, [string]$SourceHash, [string]$DestinationHash)
    # 验证进程退出后映像文件可能短暂占用。仅对共享冲突重试，每次都复核文件和备份槽位。
    for ($attempt = 0; ; $attempt++) {
        if ((Test-Path -LiteralPath $Backup) -or (Get-FetchGateFileHash $Source) -ne $SourceHash -or
            (Get-FetchGateFileHash $Destination) -ne $DestinationHash) {
            throw "安装文件被并发修改：$Destination"
        }
        try {
            [IO.File]::Replace($Source, $Destination, $Backup)
            return
        } catch {
            $cause = $_.Exception.GetBaseException()
            if ($attempt -ge 3 -or $cause -isnot [IO.IOException] -or ($cause.HResult -band 0xffff) -ne 32) { throw }
            Start-Sleep -Milliseconds (100 * ($attempt + 1))
        }
    }
}

function Update-FetchGateProgram {
    param([string]$Root, [string]$Source, [string]$MachinePath, [string]$PackageHash, [string]$ExistingHash)

    # 先用候选程序读取旧策略。仅替换单个程序，旧版目录及原策略保留原位。
    $policy = Join-Path $Root 'trusted-policy.json'
    $dest = Join-Path $Root 'fetchgate.exe'
    $stage = Join-Path $Root ('backup-' + [guid]::NewGuid().ToString('N'))
    $candidate = Join-Path $stage 'fetchgate.exe'
    $backup = Join-Path $stage 'fetchgate.exe.bak'
    New-FetchGateDirectory $stage -Private
    $policyHandle = [IO.File]::OpenRead($policy)
    try {
        $savedPolicy = Join-Path $stage 'trusted-policy.json'
        [IO.File]::Copy($policy, $savedPolicy, $false)
        [IO.File]::Copy($Source, $candidate, $false)
        Assert-FetchGateProtected $savedPolicy
        Assert-FetchGateProtected $candidate
        if ((Get-FetchGateFileHash $policy) -ne (Get-FetchGateFileHash $savedPolicy)) { throw '原策略备份复核失败。' }
        if ((Get-FetchGateFileHash $candidate) -ne $PackageHash) { throw '候选程序摘要不一致。' }
        Test-FetchGateProgram $candidate $MachinePath
        Set-FetchGateProgramFile $candidate $dest $backup $PackageHash $ExistingHash
        Assert-FetchGateProtected $dest
        Set-FetchGateProgramAccess $backup -Private
        Set-FetchGateProgramAccess $dest
        if ((Get-FetchGateFileHash $dest) -ne $PackageHash) { throw "升级文件复核失败：$dest" }
        Test-FetchGateProgram $dest $MachinePath
        Write-Output "FetchGate 已升级，保留原策略和白名单。旧程序备份目录为 $stage。"
    } catch {
        $reason = $_.Exception.Message
        if ([IO.File]::Exists($backup)) {
            try {
                Set-FetchGateProgramFile $backup $dest $candidate $ExistingHash $PackageHash
                Set-FetchGateProgramAccess $dest
                Set-FetchGateProgramAccess $candidate -Private
                if ((Get-FetchGateFileHash $dest) -ne $ExistingHash) { throw '恢复程序摘要不一致。' }
            } catch { throw "升级失败且回滚未完成，请管理员核对 $stage。$reason" }
        }
        throw "升级未完成，保留原程序和策略。请检查文件占用及权限。$reason"
    } finally { $policyHandle.Dispose() }
}

function Install-FetchGateProgram {
    param([string]$Root, [string]$MachinePath, [string]$PackageHash, [string]$PolicyJSON)
    $parent = [IO.Directory]::GetParent($Root)
    while ($null -ne $parent) {
        Assert-FetchGateProtected $parent.FullName -Ancestor
        $parent = $parent.Parent
    }
    $exe = Join-Path $PSScriptRoot 'fetchgate.exe'
    $dest = Join-Path $Root 'fetchgate.exe'
    $policy = Join-Path $Root 'trusted-policy.json'
    New-FetchGateDirectory $Root
    foreach ($file in [IO.Directory]::EnumerateFiles($Root)) {
        if ([IO.Path]::GetFileNameWithoutExtension($file) -in 'npm','npx') {
            throw "安装目录含包管理器同名文件，未加入 Path：$file"
        }
    }
    $existing = $null
    if ([IO.File]::Exists($dest)) {
        Assert-FetchGateProtected $dest
        $existing = Get-FetchGateFileHash $dest
    }
    if ($PolicyJSON) { New-FetchGateLocalPolicy $policy $PolicyJSON }
    Assert-FetchGateProtected $policy
    if ($existing -and $existing -ne $PackageHash) {
        Update-FetchGateProgram $Root $exe $MachinePath $PackageHash $existing
        return
    }
    if (-not $existing) { [IO.File]::Copy($exe, $dest, $false) }
    Assert-FetchGateProtected $dest
    if ((Get-FetchGateFileHash $dest) -ne $PackageHash) { throw "文件复核失败：$dest" }
    Set-FetchGateProgramAccess $dest
    Test-FetchGateProgram $dest $MachinePath
}

function Test-FetchGateAdministrator {
    $identity = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    return $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-FetchGateAdministrator {
    if (-not (Test-FetchGateAdministrator)) {
        throw '请使用管理员 PowerShell 执行，或加 -WhatIf 预览。'
    }
}

function Invoke-FetchGatePath {
    [CmdletBinding(SupportsShouldProcess)]
    param([ValidateSet('Status', 'Install', 'Disable')][string]$Operation, [string]$Root,
          [string]$RegistryData, [switch]$Elevated)

    $ErrorActionPreference = 'Stop'
    if ($env:OS -ne 'Windows_NT') { throw '此脚本仅适用于 Windows。' }
    if ($Root -notmatch '^[A-Za-z]:[\\/]' -or $Root -match '[;"%\r\n]') {
        throw '请提供本地绝对安装路径，不能包含分号、引号、换行或百分号。'
    }
    $Root = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    if ($Root.Length -le 3 -or $Root.Substring(2).Contains(':')) { throw '请使用专用安装目录。' }
    $key = Open-FetchGateEnvironment $false
    try { $before = Get-FetchGateMachinePath $key } finally { $key.Dispose() }
    $plan = Get-FetchGatePathPlan $before.Value $Root $Operation
    if ($Operation -eq 'Status') {
        [pscustomobject]@{
            InstallDir = $Root
            MachinePathEntries = $plan.Count
            First = $plan.First
            FilesPresent = ([IO.File]::Exists((Join-Path $Root 'fetchgate.exe')) -and
                [IO.File]::Exists((Join-Path $Root 'trusted-policy.json')))
        }
        return
    }
    if ($Operation -eq 'Disable' -and $plan.Count -eq 0) { Write-Output '系统 Path 中没有此目录。'; return }
    if ($Operation -eq 'Install') {
        $packageHash = Get-FetchGatePackageHash
        $policy = Join-Path $Root 'trusted-policy.json'
        $createPolicy = -not (Test-Path -LiteralPath $policy -PathType Leaf)
        if ($createPolicy -and ($plan.Count -or (Test-Path -LiteralPath (Join-Path $Root 'fetchgate.exe')))) {
            throw "原安装缺少策略，请先恢复 $policy。不会自动重置。"
        }
        $policyPlan = if ($createPolicy) { '首次确认本机 npm 仓库后创建策略' } else { '保留已有策略' }
        $description = "从 $PSScriptRoot 安装或升级，$policyPlan，仅将 FetchGate 主程序目录加入系统 Path"
    } else { $description = '仅从系统 Path 中移除指定目录，保留全部文件' }
    if (-not $PSCmdlet.ShouldProcess($Root, $description)) { return }
    Assert-FetchGateAdministrator
    if ($Operation -eq 'Install') {
        $policyJSON = if ($createPolicy) {
            if ($Elevated -and -not $RegistryData) { throw '缺少提权前的仓库信息，请重新运行安装程序。' }
            Confirm-FetchGatePolicy $before.Value $RegistryData
        }
        if (-not $createPolicy -and -not $Elevated) { Write-FetchGateUpgradeNotice }
        Install-FetchGateProgram $Root $plan.Value -PackageHash $packageHash -PolicyJSON $policyJSON
    }
    if ($plan.Value -ceq $before.Value) { Write-Output '校验通过，系统 Path 无需更改。'; return }
    $key = Open-FetchGateEnvironment $true
    try { Set-FetchGateMachinePath $key $before $plan.Value } finally { $key.Dispose() }
    Send-FetchGateEnvironmentChange
    Write-Output '系统 Path 已更新。请完全退出并重新打开终端和 IDE，核对 fetchgate 的实际路径。'
}

function Get-FetchGateDefaultRoot {
    Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FetchGate'
}

function Invoke-FetchGateLauncher {
    param([ValidateSet('Install', 'Disable')][string]$Operation, [string]$Stage, [string]$RegistryData)

    $ErrorActionPreference = 'Stop'
    $root = Get-FetchGateDefaultRoot
    if ($Stage -eq 'Start' -and -not (Test-FetchGateAdministrator)) {
        # 提权会启动独立进程，沿用 install.cmd 的进程级设置，保留原文件的下载标记。
        $arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}" {1} -Launcher Elevated' -f $PSCommandPath, $Operation
        if ($Operation -eq 'Install') {
            [void](Get-FetchGatePackageHash)
            if (-not (Test-Path -LiteralPath (Join-Path $root 'trusted-policy.json') -PathType Leaf)) {
                # 以发起安装的账号读取，提权时只传编码后的仓库列表，不传配置路径或 npm 凭据。
                $data = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Get-FetchGateRegistries)))
                $arguments += ' -RegistryData ' + $data
            } else { Write-FetchGateUpgradeNotice }
            Write-Host '即将为本机所有用户安装或升级，仅添加 fetchgate 命令。首次安装请在管理员窗口核对并确认仓库。'
        }
        $shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        $child = Start-Process -FilePath $shell -ArgumentList $arguments -Verb RunAs -WorkingDirectory ([Environment]::SystemDirectory) -Wait -PassThru
        if ($child.ExitCode -ne 0) { throw '管理员操作未完成，请检查上一个窗口中的提示。' }
    } else {
        try {
            Invoke-FetchGatePath -Operation $Operation -Root $root -RegistryData $RegistryData -Elevated:($Stage -eq 'Elevated')
        } catch {
            if ($Stage -eq 'Elevated') {
                Write-Host $_.Exception.Message -ForegroundColor Red
                [void](Read-Host '按回车键关闭管理员窗口')
            }
            throw
        }
    }
    if ($Operation -eq 'Install') {
        Write-Host "FetchGate 已安装。安装目录为 $root。"
        Write-Host '重开终端后运行 fetchgate install、add、update 或 ci。双击 verify-install.cmd 验收，AI 工具可参考 hooks.example.json。'
    } else {
        Write-Host '已移除 FetchGate 的系统 Path 条目，保留程序、策略和单独配置的 AI Hook。请完全退出并重开终端和 IDE。'
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    if ($PSBoundParameters.ContainsKey('RegistryData') -and ($Launcher -ne 'Elevated' -or $Action -ne 'Install')) {
        throw '仓库候选只用于首次安装的提权交接。'
    }
    if ($Launcher) {
        if ($PSBoundParameters.ContainsKey('InstallDir') -or $WhatIfPreference -or
            $PSBoundParameters.ContainsKey('Confirm')) { throw '快捷入口不接受额外参数。预览请运行 .\install.cmd /preview。' }
        Invoke-FetchGateLauncher -Operation $Action -Stage $Launcher -RegistryData $RegistryData
    } else {
        Invoke-FetchGatePath -Operation $Action -Root $InstallDir
    }
}
