#Requires -Version 5.1
param([string]$Binary)

$ErrorActionPreference = 'Stop'
$setup = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..\scripts\windows-path.ps1')).FullName
if ($Binary) {
    $binaryPath = (Get-Item -LiteralPath $Binary).FullName
    $temp = Join-Path ([IO.Path]::GetTempPath()) ("fg path " + [guid]::NewGuid().ToString('N'))
    $source = Join-Path $temp '解压目录 & FetchGate'
    $dest = Join-Path $temp '应用程序 FetchGate'
    [void][IO.Directory]::CreateDirectory($source)
    [IO.File]::Copy($binaryPath, (Join-Path $source 'fetchgate.exe'))
    [IO.File]::Copy($setup, (Join-Path $source 'windows-path.ps1'))
    $cmd = Join-Path $source 'install.cmd'
    $batch = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\scripts\install.cmd') -Raw -Encoding UTF8
    [IO.File]::WriteAllText($cmd, ($batch -replace '\r?\n', "`r`n"), [Text.Encoding]::ASCII)
    $setup = Join-Path $source 'windows-path.ps1'
}
. $setup

function Assert-FetchGateTest {
    param([bool]$Condition, [string]$Reason)
    if (-not $Condition) { throw $Reason }
}

function Assert-FetchGateStop {
    param([scriptblock]$Operation, [string]$Pattern)
    try { & $Operation | Out-Null } catch {
        if ($_.Exception.Message -notmatch $Pattern) { throw }
        return
    }
    throw "应当拒绝：$Pattern"
}

# 只通过内存对象模拟机器环境变量，任何用例都不打开可写注册表。
$original = '%SystemRoot%\System32;D:\Other Programs\bin;;D:\Node\;D:\Node\;'
$fake = [pscustomobject]@{ Raw = $original; Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString; Writes = 0 }
$fake | Add-Member ScriptMethod GetValueKind { param($name) if ($name -ne 'Path') { throw 'unexpected name' }; $this.Kind }
$fake | Add-Member ScriptMethod GetValue {
    param($name, $fallback, $options)
    if ($name -ne 'Path' -or $options -ne 'DoNotExpandEnvironmentNames') { throw 'expected raw Path' }
    $this.Raw
}
$fake | Add-Member ScriptMethod SetValue {
    param($name, $value, $kind)
    if ($name -ne 'Path' -or $kind -ne $this.Kind) { throw 'unexpected type' }
    $this.Writes++
    $this.Raw = $value
}
$fake | Add-Member ScriptMethod Dispose {}
function Open-FetchGateEnvironment { param([bool]$Writable) $fake }
function Send-FetchGateEnvironmentChange {}
function Assert-FetchGateAdministrator {}

$target = 'D:\Trusted Apps\FetchGate'
$inputPath = "$original;D:\Trusted Apps\FetchGate\similar;D:/TRUSTED APPS/FetchGate/;`"$target`""
$expected = "$target;$original;D:\Trusted Apps\FetchGate\similar"
$plan = Get-FetchGatePathPlan $inputPath $target Install
Assert-FetchGateTest ($plan.Count -eq 2 -and $plan.Value -ceq $expected) '重复项、相似项或原始变量处理异常'
$again = Get-FetchGatePathPlan $plan.Value $target Install
Assert-FetchGateTest ($again.First -and $again.Count -eq 1 -and $again.Value -ceq $plan.Value) '重复执行不一致'
$before = Get-FetchGateMachinePath $fake
$fake.Raw += 'D:\NewTool'
Assert-FetchGateStop { Set-FetchGateMachinePath $fake $before $plan.Value } '其他程序修改'
$fake.Raw = $original
Assert-FetchGateStop { Set-FetchGateMachinePath $fake $before ('x' * 32767) } '过长'
Assert-FetchGateTest ($fake.Writes -eq 0) '冲突后仍写入'
foreach ($kind in 'String', 'ExpandString') {
    $fake.Kind = [Microsoft.Win32.RegistryValueKind]$kind
    $snapshot = Get-FetchGateMachinePath $fake
    $enable = Get-FetchGatePathPlan $snapshot.Value $target Install
    Set-FetchGateMachinePath $fake $snapshot $enable.Value
    $disable = Get-FetchGatePathPlan $fake.Raw $target Disable
    Set-FetchGateMachinePath $fake (Get-FetchGateMachinePath $fake) $disable.Value
    Assert-FetchGateTest ($fake.Raw -ceq $original) '关闭后原始 Path 未还原'
}
Write-Output 'PASS: path planning, exact rollback, concurrent modification, registry types'
& {
    # 只验证原生 npm 版本，不依赖任何托管命令事件。
    $probe = [pscustomobject]@{ Code = 0; Output = '' }
    function Invoke-FetchGateProgram { $probe }
    foreach ($version in '9.8.1','10.9.2','11.11.0','12.0.0-rc.1','18.2.0+build.7') {
        $probe.Output = $version
        Test-FetchGateProgram 'fixture' ''
    }
    $probe.Output = '11.11.0 unexpected'
    Assert-FetchGateStop { Test-FetchGateProgram 'fixture' '' } '验证失败'
}
if (-not $Binary) { return }

# 仅在临时目录使用指定的本机程序，替代管理员专属 ACL。其余复制、校验、版本查询逻辑照常执行。
$fake.Raw = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$baseline = $fake.Raw
$fake.Writes = 0
function Assert-FetchGateProtected { param($Path, [switch]$Ancestor) }
$testSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$programDacl = (Get-Command Get-FetchGateProgramDacl).ScriptBlock
Assert-FetchGateTest ((& $programDacl) -ceq 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)' -and
    (& $programDacl -Private) -ceq 'D:P(A;;FA;;;SY)(A;;FA;;;BA)') '程序或备份的访问规则异常'
function Get-FetchGateProgramDacl {
    param([switch]$Private)
    # 测试账号代替管理员，仍使用真实文件 ACL 及本机 Users 组。
    return (& $programDacl -Private:$Private) + "(A;;FA;;;$testSid)"
}
function Assert-FetchGateTestAccess {
    param([string]$Path, [switch]$Private)
    $acl = Get-Acl -LiteralPath $Path
    $users = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq 'S-1-5-32-545' })
    if ($Private) {
        Assert-FetchGateTest ($users.Count -eq 0) "私有备份对普通用户可读：$Path"
    } else {
        Assert-FetchGateTest ($acl.AreAccessRulesProtected -and $users.Count -eq 1 -and
            $users[0].AccessControlType -eq 'Allow' -and [int]$users[0].FileSystemRights -eq 0x1200a9) "Users 需要且仅可读和执行：$Path"
    }
}
function New-FetchGateDirectory {
    param([string]$Path, [switch]$Private)
    if (-not $Path.StartsWith("$temp\")) { throw 'unexpected test directory' }
    [void][IO.Directory]::CreateDirectory($Path)
    if ($Private) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$testSid)", 'Access')
        if ($PSVersionTable.PSVersion.Major -le 5) { [IO.Directory]::SetAccessControl($Path, $acl) }
        else { [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($Path), $acl) }
    }
}
$local = '{"version":"test","registry":"https://registry.example.invalid/"}'
$other = Join-Path $temp '冲突'
[void][IO.Directory]::CreateDirectory($other)
$conflict = Join-Path $other 'fetchgate.exe'
[IO.File]::WriteAllText($conflict, 'conflict')
[IO.File]::WriteAllText((Join-Path $source 'trusted-policy.json'), '{"mode":"jenkins","version":"test","registry":"https://registry.example.invalid/"}')

# 从不同的工作目录运行。解压目录中即便混入同名策略也不能替代管理员的目标策略。
$fresh = Join-Path $temp '一键安装'
$policy = Join-Path $fresh 'trusted-policy.json'
$list = Join-Path $source 'SHA256SUMS.txt'
$hash = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash
Assert-FetchGateStop { Invoke-FetchGatePath Install $fresh } 'SHA256SUMS'
[IO.File]::WriteAllText($list, (('0' * 64) + '  fetchgate.exe'))
Assert-FetchGateStop { Invoke-FetchGatePath Install $fresh } '摘要不一致'
# 直接从 CMD 入口预览，只校验退出码，不依赖 Windows 的显示语言。
$previous = $ErrorActionPreference
try {
    # Windows PowerShell 5.1 会将预期的原生 stderr 提升为终止错误。
    $ErrorActionPreference = 'Continue'
    & $cmd /preview *> $null
    $badPreview = $LASTEXITCODE
} finally { $ErrorActionPreference = $previous }
Assert-FetchGateTest ($badPreview -eq 1) 'CMD 预览未传递摘要校验失败'
[IO.File]::WriteAllText($list, "$hash  fetchgate.exe")
Invoke-FetchGatePath Install $dest -WhatIf
Assert-FetchGateTest (-not (Test-Path -LiteralPath $dest) -and $fake.Writes -eq 0) '预览产生了副作用'
[void][IO.Directory]::CreateDirectory($dest)
[IO.File]::WriteAllText((Join-Path $dest 'trusted-policy.json'), $local)
Invoke-FetchGatePath Install $dest | Out-Null
$state = Invoke-FetchGatePath Status $dest
Assert-FetchGateTest ($state.FilesPresent -and $state.First -and $fake.Writes -eq 1) '首次安装失败'
Invoke-FetchGatePath Install $dest | Out-Null
Assert-FetchGateTest ($fake.Writes -eq 1) '重复安装写入了 Path'
$fake.Raw += ';D:\AddedLater'
Invoke-FetchGatePath Disable $dest -WhatIf
Assert-FetchGateTest ($fake.Writes -eq 1) '关闭预览写入了 Path'
Invoke-FetchGatePath Disable $dest | Out-Null
Invoke-FetchGatePath Disable $dest | Out-Null
Assert-FetchGateTest ($fake.Writes -eq 2 -and $fake.Raw -ceq "$baseline;D:\AddedLater") '改变了其他条目'
$shadow = Join-Path $temp '冲突命令'
[void][IO.Directory]::CreateDirectory($shadow)
[IO.File]::WriteAllText((Join-Path $shadow 'npm.cmd'), 'conflict')
[IO.File]::WriteAllText((Join-Path $shadow 'trusted-policy.json'), $local)
Assert-FetchGateStop { Invoke-FetchGatePath Install $shadow } '同名文件'
Assert-FetchGateTest ($fake.Writes -eq 2) '检查失败后仍写入'
# 模拟资源管理器从浏览器下载的 ZIP 解压后保留的互联网标记。
$zone = "[ZoneTransfer]`r`nZoneId=3"
Set-Content -LiteralPath $setup -Stream Zone.Identifier -Encoding ASCII -Value $zone
& $cmd /preview | Out-Null
Assert-FetchGateTest ($LASTEXITCODE -eq 0) 'CMD 预览无法识别同目录的有效程序和摘要'
& $cmd /status | Out-Null
Assert-FetchGateTest ($LASTEXITCODE -eq 0) 'CMD 状态读取失败'
Invoke-FetchGatePath Install $fresh -WhatIf
Assert-FetchGateTest (-not (Test-Path -LiteralPath $fresh) -and $fake.Writes -eq 2) '摘要错误或预览时写入'
Assert-FetchGateStop { Invoke-FetchGatePath Install $other } '原安装缺少策略'

# 使用临时用户级配置。解压目录和进程里另指定的项目配置均不能成为受信候选。
$userDir = Join-Path $temp '用户目录'
[void][IO.Directory]::CreateDirectory($userDir)
$mirror = 'https://mirror.example.invalid/repository/npm/'
$scope = 'https://scope.example.invalid/npm/'
$userConfig = "registry=$mirror`n@demo:registry=$scope`n//mirror.example.invalid/:_authToken=synthetic`n"
[IO.File]::WriteAllText((Join-Path $userDir '.npmrc'), $userConfig)
[IO.File]::WriteAllText((Join-Path $source '.npmrc'), 'registry=https://project.example.invalid/')
function Invoke-RegistryFixture {
    param([scriptblock]$Run)
    $saved = @($env:USERPROFILE, $env:HOME, $env:npm_config_registry, $env:npm_config_userconfig)
    try {
        $env:USERPROFILE = $userDir
        $env:HOME = $userDir
        $env:npm_config_registry = $null
        $env:npm_config_userconfig = Join-Path $source '.npmrc'
        & $Run
    } finally {
        $env:USERPROFILE, $env:HOME, $env:npm_config_registry, $env:npm_config_userconfig = $saved
    }
}
$promptState = [pscustomobject]@{ Answer = ''; Count = 0 }
function Read-Host {
    param([string]$Prompt)
    if (-not $Prompt.StartsWith('输入 y ')) { throw '意外的交互提示' }
    $promptState.Count++
    return $promptState.Answer
}
Assert-FetchGateStop { Invoke-FetchGatePath Install $fresh -Elevated } '缺少提权前'
$invalidData = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"registry":"https://example.invalid/","scopes":{},"onlinePublic":false}'))
Assert-FetchGateStop { Invoke-FetchGatePath Install $fresh -Elevated -RegistryData $invalidData } '候选仓库校验失败'
Assert-FetchGateTest ($promptState.Count -eq 0) '未通过校验的候选被展示'
Invoke-RegistryFixture { Assert-FetchGateStop { Invoke-FetchGatePath Install $fresh 6>$null } '已取消安装' }
Assert-FetchGateTest ($promptState.Count -eq 1 -and -not (Test-Path -LiteralPath $fresh) -and $fake.Writes -eq 2) '未确认就创建了目录或改动了 Path'
$promptState.Answer = 'y'
$notice = Invoke-RegistryFixture { Invoke-FetchGatePath Install $fresh 6>&1 } | Out-String
Assert-FetchGateTest ($notice.Contains($mirror) -and $notice.Contains($scope) -and $notice.Contains('@demo') -and
    $notice.Contains('skipPackages') -and $notice.Contains('OSV') -and $notice.Contains('公网') -and
    $notice.Contains('保留安装脚本') -and $notice.Contains('不会触发 FetchGate') -and
    $notice -notmatch 'synthetic|project\.example\.invalid') '仓库展示、隐私或执行授权提示异常'
$state = Invoke-FetchGatePath Status $fresh
Assert-FetchGateTest ($state.First -and $state.FilesPresent -and $state.MachinePathEntries -eq 1) '安装后未部署 fetchgate 命令'
$config = Get-Content -LiteralPath $policy -Encoding UTF8 -Raw | ConvertFrom-Json
Assert-FetchGateTest ($config.version -eq 'local-v4' -and $config.registry -ceq $mirror -and
    $config.scopeRegistries.'@demo' -ceq $scope -and
    [IO.File]::ReadAllText($policy) -notmatch 'synthetic|project\.example\.invalid' -and
    $config.onlinePublic -eq $true -and -not $config.autoCheckRegistryPackages -and
    $config.skipPackages -is [array] -and $config.skipPackages.Count -eq 0 -and $config.records.Count -eq 0 -and -not $config.publicCoordinates -and
    -not $config.strictWrappers -and -not $config.trustedProjects -and -not $config.approvedLocalProjects) '初始策略异常'
Assert-FetchGateTest ((Get-FetchGateFileHash (Join-Path $fresh 'fetchgate.exe')) -eq $hash) '主程序摘要不符'
Assert-FetchGateTestAccess (Join-Path $fresh 'fetchgate.exe')
Assert-FetchGateTest (-not (Test-Path -LiteralPath (Join-Path $fresh 'wrappers'))) '首次安装不应部署接管目录'
# 用单独的 Node 进程核对临时安装目录的空项目安装，不改变当前终端和注册表。
$emptyProject = Join-Path $temp '空项目验收'
[void][IO.Directory]::CreateDirectory($emptyProject)
$installProbe = @'
const [, , script, root, tmp, home] = process.argv;
const path = require('node:path');

for (const key of Object.keys(process.env)) {
  if (/^(npm_config_|node_|(?:https?|all|no)_proxy$)/i.test(key)) delete process.env[key];
}
process.env.HOME = process.env.USERPROFILE = home;
process.env.NODE_OPTIONS = '--enable-source-maps --max-old-space-size=4096';
process.env.NODE_PATH = path.join(home, 'extra modules');
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';
process.env.NO_PROXY = '*.unrelated.invalid';
process.env.PATH = root + path.delimiter + process.env.PATH;
process.exitCode = require(script).verifyCLI(root, tmp, {online: false});
'@
$installProbe | & node.exe - (Join-Path $PSScriptRoot '..\scripts\verify-install.cjs') $fresh $emptyProject $userDir
Assert-FetchGateTest ($LASTEXITCODE -eq 0) '实际 npm 空项目安装验证失败'
[IO.File]::WriteAllText($policy, $local)
$promptState.Answer = 'n'
Invoke-RegistryFixture { $env:npm_config_registry = 'invalid'; Invoke-FetchGatePath Install $fresh | Out-Null }
Assert-FetchGateTest ($promptState.Count -eq 2) '重装不应重新探测或确认仓库'
Assert-FetchGateTest ($fake.Writes -eq 3 -and [IO.File]::ReadAllText($policy) -ceq $local) '重装改动了 Path 或已有策略'
Invoke-FetchGatePath Disable $fresh | Out-Null
Invoke-FetchGatePath Disable $fresh | Out-Null
$disabled = Invoke-FetchGatePath Status $fresh
Assert-FetchGateTest ($fake.Writes -eq 4 -and $fake.Raw -ceq "$baseline;D:\AddedLater" -and
    $disabled.MachinePathEntries -eq 0 -and $disabled.FilesPresent -and
    [IO.File]::ReadAllText($policy) -ceq $local) '重复关闭改变了其他路径、安装文件或策略'
[IO.File]::WriteAllText($policy, 'invalid')
Assert-FetchGateStop { Invoke-FetchGatePath Install $fresh } '验证失败'
Assert-FetchGateTest ($fake.Writes -eq 4 -and [IO.File]::ReadAllText($policy) -ceq 'invalid') '损坏策略被重置或启用'
Write-Output 'PASS: package integrity, protected policy initialization, retention and failure handling'

# 首次替换遇到短暂共享冲突，模拟等待时文件占用结束。并发改写时不能再覆盖。
& {
    $candidate = Join-Path $temp 'candidate'
    $current = Join-Path $temp 'current'
    $previous = Join-Path $temp 'previous'
    [IO.File]::WriteAllText($candidate, 'next')
    [IO.File]::WriteAllText($current, 'old')
    $nextHash = Get-FetchGateFileHash $candidate
    $oldHash = Get-FetchGateFileHash $current
    function Start-Sleep {
        param([int]$Milliseconds)
        $handle.Dispose()
        if ($changed) { [IO.File]::WriteAllText($current, 'changed') }
    }
    $handle = [IO.File]::OpenRead($current)
    $changed = $false
    try { Set-FetchGateProgramFile $candidate $current $previous $nextHash $oldHash } finally { $handle.Dispose() }
    Assert-FetchGateTest ((Get-FetchGateFileHash $current) -eq $nextHash -and
        (Get-FetchGateFileHash $previous) -eq $oldHash) '短暂文件占用解除后未正确备份并替换'
    $handle = [IO.File]::OpenRead($current)
    $changed = $true
    try {
        Assert-FetchGateStop { Set-FetchGateProgramFile $previous $current $candidate $oldHash $nextHash } '并发修改'
    } finally { $handle.Dispose() }
    Assert-FetchGateTest ([IO.File]::ReadAllText($current) -eq 'changed') '重试覆盖了其他程序的更改'
}

# 单程序升级、失败回滚与重复安装。
$previousInstall = Join-Path $temp '旧版 FetchGate'
$previousInstallPolicy = Join-Path $previousInstall 'trusted-policy.json'
$preserved = '{"version":"existing","registry":"https://repo.example.invalid/","skipPackages":["@team/*","helper@1.2.3"]}' + "`r`n"
$main = Join-Path $previousInstall 'fetchgate.exe'
[void][IO.Directory]::CreateDirectory($previousInstall)
[IO.File]::Copy($binaryPath, $main)
[IO.File]::AppendAllText($main, 'prior')
$previousInstallHash = Get-FetchGateFileHash $main
$fake.Raw = "$baseline;D:\AddedLater"
[IO.File]::WriteAllText($previousInstallPolicy, 'invalid')
Assert-FetchGateStop { Invoke-FetchGatePath Install $previousInstall } '验证失败'
Assert-FetchGateTest ([IO.File]::ReadAllText($previousInstallPolicy) -ceq 'invalid') '升级前擅自替换了策略'
[IO.File]::WriteAllText($previousInstallPolicy, $preserved)
$policyHash = Get-FetchGateFileHash $previousInstallPolicy
function Assert-FetchGateUpgradeUnchanged {
    Assert-FetchGateTest ((Get-FetchGateFileHash $main) -eq $previousInstallHash) '升级失败后未恢复旧程序'
    Assert-FetchGateTest ($fake.Writes -eq 4 -and $fake.Raw -ceq "$baseline;D:\AddedLater" -and
        (Get-FetchGateFileHash $previousInstallPolicy) -eq $policyHash) '升级失败后丢失策略或残留修改'
}
Invoke-FetchGatePath Install $previousInstall -WhatIf
Assert-FetchGateUpgradeUnchanged
$locked = [IO.File]::OpenRead($main)
try { Assert-FetchGateStop { Invoke-FetchGatePath Install $previousInstall } '升级未完成' } finally { $locked.Dispose() }
Assert-FetchGateUpgradeUnchanged
& {
    function Test-FetchGateProgram {
        param($Exe, $MachinePath)
        if ((Get-FetchGateFileHash $Exe) -ne $hash) { throw '不可运行未验证的旧程序' }
        if ($Exe -eq $main) { throw '模拟升级验证失败' }
    }
    Assert-FetchGateStop { Invoke-FetchGatePath Install $previousInstall } '模拟升级验证失败'
}
Assert-FetchGateUpgradeUnchanged
Assert-FetchGateTestAccess $main
$upgradeNotice = Invoke-FetchGatePath Install $previousInstall 6>&1 | Out-String
Assert-FetchGateTest ($upgradeNotice.Contains('请核对 skipPackages') -and
    $upgradeNotice.Contains('skipPackages') -and $upgradeNotice.Contains('fetchgate install')) '升级遗漏白名单或命令变更提示'
$state = Invoke-FetchGatePath Status $previousInstall
Assert-FetchGateTest ($state.FilesPresent -and $state.First -and $fake.Writes -eq 5 -and
    $fake.Raw -ceq "$previousInstall;$baseline;D:\AddedLater") '升级后路径异常'
Assert-FetchGateTest ((Get-FetchGateFileHash $main) -eq $hash) '主程序未升级'
$backups = @(Get-ChildItem -LiteralPath $previousInstall -Recurse -File -Filter '*.bak')
Assert-FetchGateTest ($backups.Count -eq 1) '旧版备份数量不符'
foreach ($file in $backups) {
    Assert-FetchGateTest ((Get-FetchGateFileHash $file.FullName) -eq $previousInstallHash) '旧版备份摘要不符'
    Assert-FetchGateTestAccess $file.FullName -Private
    Assert-FetchGateTestAccess $file.DirectoryName -Private
}
Set-FetchGateProgramAccess $main -Private
Assert-FetchGateTestAccess $main -Private
Invoke-FetchGatePath Install $previousInstall | Out-Null
Assert-FetchGateTestAccess $main
Assert-FetchGateTest ((Get-FetchGateFileHash $previousInstallPolicy) -eq $policyHash -and
    $fake.Writes -eq 5 -and $promptState.Count -eq 2) '重复升级没有保留 Path 和白名单'
Invoke-FetchGatePath Disable $previousInstall | Out-Null
Write-Output 'PASS: single executable upgrade, policy preservation and rollback'

# 模拟权限申请，验证路径引用、操作名和退出码。测试不发起实际提权。
function Test-FetchGateAdministrator { return $false }
function Get-FetchGateDefaultRoot { return $mockRoot }
$launch = [pscustomobject]@{ Data = '' }
function Start-Process {
    param($FilePath, $ArgumentList, $Verb, $WorkingDirectory, [switch]$Wait, [switch]$PassThru)
    if ($ArgumentList -match ' -RegistryData ([A-Za-z0-9+/]+=*)$') {
        $launch.Data = $Matches[1]
        $ArgumentList = $ArgumentList.Substring(0, $ArgumentList.Length - $Matches[0].Length)
    }
    if ($Verb -ne 'RunAs' -or $WorkingDirectory -ne [Environment]::SystemDirectory -or -not $Wait -or -not $PassThru -or
        $ArgumentList -cne ('-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}" {1} -Launcher Elevated' -f $setup, $expectedAction)) {
        throw '管理员启动参数错误'
    }
    [pscustomobject]@{ ExitCode = $mockExit }
}
$mockExit = 0
$mockRoot = $fresh
foreach ($expectedAction in 'Install','Disable') {
    $launchNotice = Invoke-FetchGateLauncher $expectedAction Start 6>&1 | Out-String
    Assert-FetchGateTest ($launchNotice.Contains('请核对 skipPackages') -eq ($expectedAction -eq 'Install')) '原窗口升级提示不正确'
}
Assert-FetchGateTest (-not $launch.Data) '已存在的策略或关闭入口不应传入候选'
$expectedAction = 'Install'
$mockRoot = Join-Path $temp '模拟提权安装'
Invoke-RegistryFixture { Invoke-FetchGateLauncher Install Start 6>$null }
$data = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($launch.Data))
Assert-FetchGateTest ($data.Contains($mirror) -and $data.Contains($scope) -and $data -notmatch 'synthetic|project\.example\.invalid') '提权交接内容不符'
$promptState.Answer = 'Y'
Invoke-RegistryFixture {
    $env:npm_config_registry = 'invalid'
    Invoke-FetchGateLauncher Install Elevated $launch.Data 6>$null
}
$applied = Get-Content -LiteralPath (Join-Path $mockRoot 'trusted-policy.json') -Encoding UTF8 -Raw | ConvertFrom-Json
Assert-FetchGateTest ($applied.registry -ceq $mirror -and $applied.scopeRegistries.'@demo' -ceq $scope -and $promptState.Count -eq 3) '管理员未确认或没有保留用户候选'
$expectedAction = 'Disable'
$mockExit = 1
Assert-FetchGateStop { Invoke-FetchGateLauncher Disable Start } '管理员操作未完成'
Write-Output 'PASS: simulated UAC relaunch and cancellation'

# 使用两个真实 CMD 入口，替换临时目录中的 PowerShell 后端，确保不会提权或改写本机 Path。
$launchDir = Join-Path $temp '关闭入口 & FetchGate'
[void][IO.Directory]::CreateDirectory($launchDir)
$disableCmd = Join-Path $launchDir 'disable.cmd'
$batch = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\scripts\disable.cmd') -Raw -Encoding UTF8
[IO.File]::WriteAllText($disableCmd, ($batch -replace '\r?\n', "`r`n"), [Text.Encoding]::ASCII)
$probe = @'
param([string]$Action, [string]$Launcher)
if ($Action -cnotin 'Install','Disable' -or $Launcher -cne 'Start' -or $args.Count) { exit 24 }
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'observed.txt'), $Action)
if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'simulate-error')) { exit 17 }
exit 0
'@
[IO.File]::WriteAllText((Join-Path $launchDir 'windows-path.ps1'), $probe, [Text.Encoding]::ASCII)
$observed = Join-Path $launchDir 'observed.txt'
' ' | & $disableCmd | Out-Null
Assert-FetchGateTest ($LASTEXITCODE -eq 1 -and -not (Test-Path -LiteralPath $observed)) '不完整的解压目录未拒绝'
[IO.File]::Copy($cmd, (Join-Path $launchDir 'install.cmd'))
' ' | & $disableCmd /unexpected | Out-Null
Assert-FetchGateTest ($LASTEXITCODE -eq 2 -and -not (Test-Path -LiteralPath $observed)) '不应接受额外参数'
Set-Content -LiteralPath (Join-Path $launchDir 'windows-path.ps1') -Stream Zone.Identifier -Encoding ASCII -Value $zone
' ' | & (Join-Path $launchDir 'install.cmd') | Out-Null
Assert-FetchGateTest ($LASTEXITCODE -eq 0 -and [IO.File]::ReadAllText($observed) -ceq 'Install') '带下载标记的安装入口未正确调用 Install'
' ' | & $disableCmd | Out-Null
Assert-FetchGateTest ($LASTEXITCODE -eq 0 -and [IO.File]::ReadAllText($observed) -ceq 'Disable') '关闭入口未正确调用 Disable'
[IO.File]::WriteAllText((Join-Path $launchDir 'simulate-error'), 'failure')
' ' | & $disableCmd | Out-Null
Assert-FetchGateTest ($LASTEXITCODE -eq 17) '关闭入口未传递失败退出码'
Write-Output 'PASS: disable.cmd dispatch, missing files, invalid arguments and exit codes'

# 带参数从其他目录调用时，仍须使用解压目录中的验收脚本。探针不访问网络。
$verifyCmd = Join-Path $launchDir 'verify-install.cmd'
$batch = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\scripts\verify-install.cmd') -Raw -Encoding UTF8
[IO.File]::WriteAllText($verifyCmd, ($batch -replace '\r?\n', "`r`n"), [Text.Encoding]::ASCII)
[IO.File]::WriteAllText((Join-Path $launchDir 'verify-install.cjs'), 'process.exit(["", "--online", "--offline"].indexOf(process.argv.slice(2).join(" ")) + 22)')
& $verifyCmd /no-pause
Assert-FetchGateTest ($LASTEXITCODE -eq 22) '默认验收参数异常'
& $verifyCmd /no-pause --online
Assert-FetchGateTest ($LASTEXITCODE -eq 23) '验收入口未定位包内脚本或未正确传递参数'
& $verifyCmd /no-pause --offline
Assert-FetchGateTest ($LASTEXITCODE -eq 24) '离线验收参数异常'
Write-Output 'PASS: verify-install.cmd from a different working directory'
