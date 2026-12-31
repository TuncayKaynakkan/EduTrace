#Requires -Version 5
<#
  EduTrace release build:
    1. Backend  -> installer\build\backend\EduTraceEngine.exe (PyInstaller, UAC admin)
    2. Frontend -> flutter build windows --release
    3. Installer -> installer\Output\EduTrace-Setup-<version>.exe (Inno Setup 6)
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host '== 1/3 Backend (PyInstaller) ==' -ForegroundColor Cyan
Set-Location "$root\backend"
python -m pip install -q -r requirements.txt pyinstaller

# The closed-source Pro add-on lives in a private repo next to this one
# (or wherever EDUTRACE_PRO points). Without it the build is the free edition.
$proDir = if ($env:EDUTRACE_PRO) { $env:EDUTRACE_PRO } else { Join-Path (Split-Path -Parent $root) 'EduTrace-Pro' }
$proArgs = @()
if (Test-Path (Join-Path $proDir 'edutrace_pro\__init__.py')) {
  Write-Host "   Pro eklentisi ekleniyor: $proDir" -ForegroundColor Yellow
  python -m pip install -q -r (Join-Path $proDir 'requirements.txt')
  $proArgs = @('--paths', $proDir, '--hidden-import', 'edutrace_pro', '--collect-submodules', 'edutrace_pro',
               '--collect-all', 'reportlab')
} elseif ($env:EDUTRACE_PRO_ZORUNLU -eq '1') {
  throw "Pro eklentisi bulunamadi: $proDir"
} else {
  Write-Host '   Pro eklentisi bulunamadi: ucretsiz surum derleniyor.' -ForegroundColor Yellow
}

# --noupx: UPX-packed binaries that sniff traffic and change the firewall are a classic
# antivirus false positive; the size saving is not worth it.
python -m PyInstaller --noconfirm --clean --onedir --noconsole --noupx --name EduTraceEngine `
  --collect-submodules engineio --collect-submodules socketio `
  --collect-all scapy --collect-all aiohttp --collect-all google.genai --hidden-import sklearn.ensemble --collect-submodules watchdog `
  @proArgs `
  --distpath "$root\installer\build" --workpath "$root\installer\build\work" `
  --icon "$root\panel\windows\runner\resources\app_icon.ico" `
  --specpath "$root\installer\build" edutrace_ultimate.py
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }

# Start the packaged engine once: a missing or broken bundled package (like aiohttp under
# google-genai in 1.3.1/1.3.2) must stop the release here, not on the user's PC. The engine is a
# GUI exe: PowerShell does not wait for it and its exit code means nothing, so it writes the result
# to a file. A crash before the self-test leaves no file, which also fails the build.
$selftestOut = Join-Path $root 'installer\build\selftest.txt'
Remove-Item $selftestOut -ErrorAction SilentlyContinue
$smoke = Start-Process -FilePath "$root\installer\build\EduTraceEngine\EduTraceEngine.exe" `
  -ArgumentList '--selftest', "`"$selftestOut`"" -Wait -PassThru -WorkingDirectory $env:SystemRoot
if (-not (Test-Path $selftestOut)) { throw "Packaged engine self-test left no result (it crashed on start, exit $($smoke.ExitCode))" }
$selftestText = (Get-Content $selftestOut -Raw).Trim()
if ($selftestText -ne 'OK') { throw "Packaged engine self-test failed: $selftestText" }

Write-Host '== 2/3 Flutter (Windows release) ==' -ForegroundColor Cyan
Set-Location "$root\panel"
flutter build windows --release
if ($LASTEXITCODE -ne 0) { throw 'flutter build failed' }

Write-Host '== 3/3 Installer (Inno Setup) ==' -ForegroundColor Cyan
$iscc = @(
  "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
  "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
  "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 not found. Install: winget install JRSoftware.InnoSetup' }
& $iscc "$root\installer\edutrace.iss"
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed' }
Write-Host 'Done -> installer\Output' -ForegroundColor Green
