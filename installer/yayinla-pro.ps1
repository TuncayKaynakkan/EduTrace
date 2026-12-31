#Requires -Version 5
<#
  Build the installer WITH the Pro add-on and put it on the release, replacing the
  free build that GitHub Actions attached. Run on the maintainer's PC after the
  version tag has been pushed. Pro stays locked until a license is verified.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$proDir = if ($env:EDUTRACE_PRO) { $env:EDUTRACE_PRO } else { Join-Path (Split-Path -Parent $root) 'EduTrace-Pro' }
if (-not (Test-Path (Join-Path $proDir 'edutrace_pro\__init__.py'))) {
  throw "Pro deposu bulunamadi: $proDir (git clone https://github.com/TuncayKaynakkan/EduTrace-Pro)"
}
git -C $proDir pull --ff-only
if ($LASTEXITCODE -ne 0) { throw 'Pro deposu guncellenemedi' }

$surum = (Select-String -Path "$root\installer\edutrace.iss" -Pattern '#define AppVersion "([\d.]+)"').Matches[0].Groups[1].Value
$env:EDUTRACE_PRO_ZORUNLU = '1'
& "$root\installer\build.ps1"

$exe = "$root\installer\Output\EduTrace-Setup-$surum.exe"
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash
"$hash  EduTrace-Setup-$surum.exe" | Out-File -FilePath "$exe.sha256" -Encoding ascii
$notlar = "SHA-256: ``$hash```n`nİndirdikten sonra ``Get-FileHash .\EduTrace-Setup-$surum.exe -Algorithm SHA256`` çıktısını karşılaştırın. Kurulum imzasızdır; Windows SmartScreen uyarısı bu yüzden çıkabilir. Pro özellikleri kurulumun içindedir ve lisans anahtarıyla açılır."

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
  Write-Host "gh bulunamadi. Su iki dosyayi surum sayfasinda eskilerinin yerine yukleyin:" -ForegroundColor Yellow
  Write-Host "  $exe`n  $exe.sha256`nSHA-256: $hash"
  Start-Process "https://github.com/TuncayKaynakkan/EduTrace/releases/edit/v$surum"
  Start-Process explorer.exe "$root\installer\Output"
  return
}
# The tag workflow must have finished, or it would overwrite this upload with the free build
$dosyalar = gh release view "v$surum" --json assets --jq '.assets[].name'
if ($LASTEXITCODE -ne 0 -or $dosyalar -notcontains "EduTrace-Setup-$surum.exe") {
  throw "v$surum surumu henuz hazir degil. GitHub Actions bitince bu betigi tekrar calistirin."
}
gh release upload "v$surum" $exe "$exe.sha256" --clobber
if ($LASTEXITCODE -ne 0) { throw 'yukleme basarisiz' }
gh release edit "v$surum" --notes $notlar
if ($LASTEXITCODE -ne 0) { throw 'surum notu guncellenemedi' }
Write-Host "Pro'lu kurulum v$surum surumune yuklendi. SHA-256: $hash" -ForegroundColor Green
