$ErrorActionPreference='Stop'
$hosting=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'hosting.json') -Raw|ConvertFrom-Json
$package=Split-Path $PSScriptRoot -Parent
$downloadServer='root@'+$hosting.ip
$downloadKey=Join-Path $env:USERPROFILE '.ssh\shadowrun-downloads'
$sshArgs=@('-o','ConnectTimeout=20','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3','-o','IdentitiesOnly=yes','-i',$downloadKey)
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
function Need-Key {
 if(!(Test-Path -LiteralPath $downloadKey -PathType Leaf)){throw 'Missing SSH key: .ssh\shadowrun-downloads. Use the desktop where you created it.'}
}
function Start-Publish([string]$kind,[string]$remote) {
 $unit='shadowrun-pkg5-'+$kind+'-'+[Guid]::NewGuid().ToString('N')
 $record=[ordered]@{kind=$kind;unit=$unit;remote=$remote}
 [IO.File]::WriteAllText((Join-Path $package ('Last-'+$kind+'-Publish.json')),($record|ConvertTo-Json))
 Write-Host ('Run reference: '+$unit)
 Write-Host ('VPS console status: journalctl -u '+$unit+'.service --no-pager -l -n 60')
 Write-Host ('VPS console retry ONLY if the journal has no entries and no job is running: systemd-run --collect --unit='+$unit+' --property=Type=exec --property=RuntimeMaxSec=1800 /usr/bin/python3 '+$remote+'/publish.py '+$kind+' '+$remote)
 & ssh @sshArgs $downloadServer "systemd-run --collect --unit='$unit' --property=Type=exec --property=RuntimeMaxSec=1800 /usr/bin/python3 '$remote/publish.py' '$kind' '$remote'"
 if($LASTEXITCODE -ne 0){throw 'Publication start uncertain. Keep Last-Publish JSON. Use the check command or printed console journal before repeating.'}
 Write-Host 'Publication started independently of SSH. Run the corresponding CHECK command.'
}
function Show-PublishStatus([string]$kind) {
 $recordPath=Join-Path $package ('Last-'+$kind+'-Publish.json')
 if((Test-Path -LiteralPath $recordPath) -and (Test-Path -LiteralPath $downloadKey)){
  $r=Get-Content -LiteralPath $recordPath -Raw|ConvertFrom-Json
  if($r.unit -notmatch '^shadowrun-pkg5-(launcher|game)-[0-9a-f]{32}$'){throw 'Invalid stored publication reference'}
  & ssh @sshArgs $downloadServer "journalctl -u $($r.unit).service --no-pager -l -n 50"
  if($LASTEXITCODE -ne 0){Write-Host 'SSH unavailable; continuing with public HTTPS verification.'}
 }
}
function Verify-HostedFile([string]$url,[string]$hash) {
 $temp=Join-Path ([IO.Path]::GetTempPath()) ('Shadowrun-PKG5-Verify-'+[Guid]::NewGuid().ToString('N')+'.exe')
 try {
  Invoke-WebRequest -UseBasicParsing -TimeoutSec 90 -Headers @{'Cache-Control'='no-cache'} -Uri $url -OutFile $temp
  if((Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash){throw 'Hosted file checksum does not match this kit.'}
 } finally {Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue}
}
