. (Join-Path $PSScriptRoot 'Common.ps1')
Need-Key
$m=Get-Content -LiteralPath (Join-Path $package 'publication.json') -Raw|ConvertFrom-Json
foreach($name in @('Shadowrun-Launcher-Setup.exe','ShadowrunLauncher-Package.exe')){
 $p=Get-Item -LiteralPath (Join-Path $package $name);$item=$m.files.$name
 if($p.Length -ne $item.size -or (Get-FileHash -LiteralPath $p.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ne $item.sha256){throw ('Package checksum mismatch: '+$name)}
}
$remote='/srv/shadowrun-pkg5-incoming/launcher-'+[Guid]::NewGuid().ToString('N')
& ssh @sshArgs $downloadServer "ip -4 -o addr show | grep -q '192.0.2.20/' && mkdir -p '$remote' && chmod 700 '$remote'"
if($LASTEXITCODE -ne 0){throw 'Could not verify/prepare the second VPS. Nothing published.'}
& scp @sshArgs (Join-Path $package 'Shadowrun-Launcher-Setup.exe') (Join-Path $package 'ShadowrunLauncher-Package.exe') (Join-Path $package 'publication.json') (Join-Path $PSScriptRoot 'publish.py') (Join-Path $PSScriptRoot 'hosting.json') "${downloadServer}:$remote/"
if($LASTEXITCODE -ne 0){throw 'Upload incomplete; nothing published.'}
Start-Publish 'launcher' $remote
