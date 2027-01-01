# 拉取原作者更新 -> 把剪贴板补丁 rebase 上去 -> 编译测试 -> 发布（可选部署）
# 用法（在仓库根目录或任意位置都行）：
#   powershell -ExecutionPolicy Bypass -File .\scripts\update-and-build.ps1
#   powershell -ExecutionPolicy Bypass -File .\scripts\update-and-build.ps1 -Deploy
#   powershell -ExecutionPolicy Bypass -File .\scripts\update-and-build.ps1 -Deploy -Push
param(
    [switch]$Deploy,
    [switch]$Push,
    [string]$InstallPath = 'D:\Download\fenxiang-clipboard-fdd.exe'
)

$ErrorActionPreference = 'Stop'
$branch = 'feat/clipboard-sync-lan'

# 脚本既可在仓库的 scripts\ 下运行，也可放在仓库外的目录
$candidateSame = Split-Path -Parent $PSScriptRoot
if (Test-Path (Join-Path $candidateSame '.git')) {
    $repo = $candidateSame
} elseif (Test-Path (Join-Path $PSScriptRoot '..\fenxiang-src\.git')) {
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '..\fenxiang-src')).Path
} else {
    Write-Host '!! 找不到 fenxiang-src 仓库，请把脚本放在仓库的 scripts 目录下运行' -ForegroundColor Red
    exit 1
}

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Fail($msg) { Write-Host "!! $msg" -ForegroundColor Red; exit 1 }

if (-not (git -C $repo remote | Select-String -Quiet '^fork$')) {
    git -C $repo remote add fork https://github.com/Kurasen/fenxiang.git
}

Step "拉取原作者最新代码 (origin = ahuaiab/fenxiang)"
git -C $repo fetch origin --prune
if ($LASTEXITCODE -ne 0) { Fail 'git fetch 失败，检查网络/代理' }

Step '同步 main 到原作者最新'
git -C $repo checkout main
if ($LASTEXITCODE -ne 0) { Fail '切换 main 失败（先提交或清理本地改动）' }
git -C $repo merge --ff-only origin/main
if ($LASTEXITCODE -ne 0) { Fail 'main 无法快进到 origin/main，请先检查本地 main 是否有未推送提交' }

Step '把剪贴板补丁 rebase 到最新 main'
git -C $repo checkout $branch
if ($LASTEXITCODE -ne 0) { Fail "切换到 $branch 失败" }
git -C $repo rebase origin/main
if ($LASTEXITCODE -ne 0) {
    Write-Host ''
    Write-Host 'rebase 冲突了（原作者改了同一片代码）。处理办法：' -ForegroundColor Yellow
    Write-Host '  1. 编辑冲突文件，删掉 <<<<<<< ======= >>>>>>> 标记并保留剪贴板逻辑'
    Write-Host '  2. git add <文件> && git rebase --continue'
    Write-Host '  3. 再重新运行本脚本；想放弃改回旧状态执行 git rebase --abort'
    exit 1
}

if ($Push) {
    Step '强制推送更新后的分支到 fork (Kurasen/fenxiang)'
    git -C $repo push --force-with-lease fork $branch
    if ($LASTEXITCODE -ne 0) { Fail '推送 fork 失败' }
}

Step '编译 Release'
dotnet build (Join-Path $repo 'Fenxiang.sln') -c Release | Out-Host
if ($LASTEXITCODE -ne 0) { Fail '编译失败' }

Step '运行单元测试'
dotnet run --project (Join-Path $repo 'Fenxiang.Tests') -c Release --no-build | Out-Host
if ($LASTEXITCODE -ne 0) { Fail '测试失败' }

$ver = ([xml](Get-Content (Join-Path $repo 'Directory.Build.props') -Raw)).Project.PropertyGroup.Version
if (-not $ver) { $ver = '0.0.0' }
Step "发布 fdd 单文件版 (上游版本 $ver，含剪贴板补丁)"
$outDir = Join-Path $repo 'dist\win-x64-fdd'
dotnet publish (Join-Path $repo 'Fenxiang.App\Fenxiang.App.csproj') -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:Version=$ver -o $outDir
if ($LASTEXITCODE -ne 0) { Fail '发布失败' }

$built = Join-Path $outDir 'fenxiang.exe'
Write-Host ('产物: {0} ({1:N1} MB, v{2})' -f $built, ((Get-Item $built).Length / 1MB), $ver) -ForegroundColor Green

if ($Deploy) {
    Step "部署：停服务/托盘 -> 覆盖 $InstallPath -> 重注册服务并启动"
    Stop-Service -Name FenxiangService -Force -ErrorAction SilentlyContinue
    Get-Process -Name 'fenxiang*' -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Milliseconds 1200
    Copy-Item -LiteralPath $built -Destination $InstallPath -Force
    $p = Start-Process -FilePath $InstallPath -ArgumentList '--install-service' -Wait -PassThru
    if ($p.ExitCode -ne 0) { Fail "服务安装失败 exit=$($p.ExitCode)" }
    Start-Sleep -Seconds 2
    Start-Process -FilePath $InstallPath
    Start-Sleep -Seconds 3
    Get-CimInstance Win32_Service -Filter "Name='FenxiangService'" | Select-Object Name, State, PathName | Format-List
    Get-Process | Where-Object { $_.ProcessName -match 'fenxiang' } | Select-Object Id, ProcessName, @{n = 'MB'; e = { [math]::Round($_.WorkingSet64 / 1MB, 1) } }, Path | Format-Table -AutoSize
    Write-Host '部署完成。旧版本 exe 仍保留在 D:\Download，可回退。' -ForegroundColor Green
} else {
    Write-Host '仅发布未部署；加 -Deploy 可直接替换并重启。' -ForegroundColor Yellow
}

Step '关闭编译残留的 dotnet 后台进程'
dotnet build-server shutdown | Out-Null
