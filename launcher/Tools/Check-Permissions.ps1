$ErrorActionPreference='Stop'
$report=New-Object System.Collections.Generic.List[string]
$reportPath=Join-Path $env:TEMP 'Shadowrun-PKG4-Permissions.txt'
try {
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
 $principal=New-Object Security.Principal.WindowsPrincipal($identity)
 if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run this check normally, not as administrator. It must test your ordinary account.'}
 $root=(Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowrunRELauncher').InstallLocation
 if(-not $root -or -not (Test-Path -LiteralPath $root -PathType Container)){throw 'No registered Shadowrun installation found.'}
 $report.Add('Installation: '+$root)
 $report.Add('Windows account: '+$identity.Name)
 function Check-Folder([string]$folder) {
  $item=Get-Item -LiteralPath $folder
  while($null -ne $item){
   if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked installation paths are not supported by this check.'}
   $item=$item.Parent
  }
  $a=Join-Path $folder ('permission-test-'+[Guid]::NewGuid().ToString('N')+'.tmp')
  $b=$a+'.renamed'
  try {
   [IO.File]::WriteAllText($a,'Shadowrun permission test')
   [IO.File]::Move($a,$b)
   [IO.File]::Delete($b)
   $report.Add('PASS create / write / rename / delete: '+$folder)
  } finally {
   if([IO.File]::Exists($a)){[IO.File]::Delete($a)}
   if([IO.File]::Exists($b)){[IO.File]::Delete($b)}
  }
 }
 Check-Folder $root
 $release=Join-Path $root 'release'
 if(Test-Path -LiteralPath $release -PathType Container){Check-Folder $release}
 else {
  $child=Join-Path $root ('permission-child-'+[Guid]::NewGuid().ToString('N'))
  try {[void][IO.Directory]::CreateDirectory($child);Check-Folder $child}
  finally {if([IO.Directory]::Exists($child)){[IO.Directory]::Delete($child,$false)}}
 }
 $report.Add('PASS ordinary-user installation permissions. No game/config/DXVK files changed.')
} catch {
 $report.Add('CHECK FAILED: '+$_.Exception.Message)
} finally {
 $report|ForEach-Object {Write-Host $_}
 $report|Out-File -LiteralPath $reportPath -Encoding utf8
 Write-Host ('Report: '+$reportPath)
}
