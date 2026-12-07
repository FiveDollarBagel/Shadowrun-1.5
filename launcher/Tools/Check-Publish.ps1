. (Join-Path $PSScriptRoot 'Common.ps1')
Show-PublishStatus 'launcher'
$m=Get-Content -LiteralPath (Join-Path $package 'publication.json') -Raw|ConvertFrom-Json
$pointer=(Invoke-WebRequest -UseBasicParsing -TimeoutSec 45 -Headers @{'Cache-Control'='no-cache'} -Uri ($hosting.base_url+'/launcher-current.txt')).Content
$expected="SHADOWRUN-LAUNCHER-1`n"+$m.files.'ShadowrunLauncher-Package.exe'.sha256+"`n"+$m.files.'ShadowrunLauncher-Package.exe'.size+"`n"
if($pointer -cne $expected){throw 'HTTPS does not serve this launcher version yet. Check the publication journal.'}
$setupHash=$m.files.'Shadowrun-Launcher-Setup.exe'.sha256
Verify-HostedFile ($hosting.base_url+'/Shadowrun-Launcher-Setup.exe') $setupHash
$feed=Invoke-RestMethod -TimeoutSec 45 -Headers @{'Cache-Control'='no-cache'} -Uri ($hosting.base_url+'/launcher-update.json')
$item=$m.files.'ShadowrunLauncher-Package.exe'
$expectedUrl=$hosting.base_url+'/launcher/'+$item.sha256+'/ShadowrunLauncher.exe'
if($feed.schemaVersion -ne 1 -or $feed.version -cne $m.version -or $feed.sha256 -cne $item.sha256 -or $feed.size -ne $item.size -or $feed.url -cne $expectedUrl){throw 'Launcher self-update feed does not match this kit.'}
Verify-HostedFile $expectedUrl $item.sha256
$game=Invoke-RestMethod -TimeoutSec 45 -Headers @{'Cache-Control'='no-cache'} -Uri ($hosting.base_url+'/stable.json')
if($game.launcherSetupSha256 -cne $setupHash){throw 'The game manifest references a different launcher setup.'}
Write-Host ("VERIFIED over HTTPS: launcher {0}, setup and self-update download. Game version {1}." -f $m.version,$game.version)
