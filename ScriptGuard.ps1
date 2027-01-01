[CmdletBinding()]
param(
 [ValidateSet('Check','Status','Test','Probe','Scan','Enable','Allow','Reset','Disable')]
 [string]$Action='Status',
 [string]$Path,[switch]$UI,
 [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256
)
$ErrorActionPreference='Stop'
if (![Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {throw 'Use 64-bit Windows PowerShell 5.1'}
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($Action -eq 'Scan'){
 if($admin){throw 'Scan from a non-elevated Windows PowerShell window'}
 $item=Get-Item -LiteralPath $Path
 if($item.Extension -notin '.bat','.cmd','.vbs' -or $item.Length -gt 524288 -or $item.FullName -notmatch '^[A-Za-z]:\\'){throw 'Expected local BAT, CMD or VBS <= 512 KiB'}
 $exe=Join-Path $PSScriptRoot 'lite antivirus 1.1.7.exe'
 if(!(Test-Path -LiteralPath $exe)){$exe=Join-Path $PSScriptRoot 'lite antivirus 1.0.exe'}
 $stream=[IO.File]::Open($item.FullName,'Open','Read','Read')
 try{
  $hash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
  $proc=Start-Process -FilePath $exe -ArgumentList ('--audit-script "'+$item.FullName+'"') -Wait -PassThru
  if($proc.ExitCode -ne 0){throw 'Rejected or unreadable. No approval.'}
  Write-Output "No local detection. Only if you trust this script, run as administrator:"
  Write-Output ".\ScriptGuard.ps1 Allow -Sha256 $hash"
 }finally{$stream.Dispose()}
 return
}
$env:PSModulePath="$PSHOME\Modules"
Import-Module "$PSHOME\Modules\AppLocker\AppLocker.psd1"
$policyType=(Get-AppLockerPolicy -Local).GetType()
$empty='<AppLockerPolicy Version="1" />'
$base=@'
<AppLockerPolicy Version="1"><RuleCollection Type="Script" EnforcementMode="Enabled">
<FilePathRule Id="e1bb2e78-29db-41f0-8821-00000bbd0199" Name="LiteAV PS1" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*.ps1"/></Conditions></FilePathRule>
<FilePathRule Id="b6386f2b-c52e-474d-8a48-6d154d240089" Name="LiteAV JS" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*.js"/></Conditions></FilePathRule>
</RuleCollection></AppLockerPolicy>
'@
function Convert-GuardPolicy([string]$xml){
 $policyType::FromXml($xml)
}
function Add-GuardHash([xml]$doc,[string]$hash){
 if($hash -notmatch '^[a-fA-F0-9]{64}$'){throw 'Run Scan first'}
 $hash=$hash.ToUpperInvariant()
 $id=[guid]::NewGuid()
 $fragment=$doc.CreateDocumentFragment()
 $fragment.InnerXml="<FileHashRule Id='$id' Name='LiteAV $hash' Description='' UserOrGroupSid='S-1-1-0' Action='Allow'><Conditions><FileHashCondition><FileHash Type='SHA256' Data='0x$hash' SourceFileName='approved' SourceFileLength='0'/></FileHashCondition></Conditions></FileHashRule>"
 [void]$doc.AppLockerPolicy.RuleCollection.AppendChild($fragment)
}
function Assert-GuardPolicy([xml]$doc){
 $rules=$doc.AppLockerPolicy.RuleCollection
 if(@($rules).Count -ne 1 -or $rules.Type -ne 'Script' -or $rules.EnforcementMode -ne 'Enabled' -or
    @($rules.FilePathRule).Count -ne 2 -or $rules.FilePathRule.Id -notcontains 'e1bb2e78-29db-41f0-8821-00000bbd0199' -or
    $rules.FilePathRule.Id -notcontains 'b6386f2b-c52e-474d-8a48-6d154d240089'){throw 'Not a LiteAV policy'}
 if($rules.ChildNodes.Count -ne @($rules.FilePathRule).Count + @($rules.SelectNodes('FileHashRule')).Count){throw 'Mixed policy'}
 foreach($rule in $rules.ChildNodes){
  if($rule.ChildNodes.Count -ne 1 -or $rule.Conditions.ChildNodes.Count -ne 1){throw 'Extra conditions'}
  if($rule.LocalName -eq 'FilePathRule'){
   $ref=([xml]$base).SelectSingleNode("//FilePathRule[@Id='$($rule.Id)']")
   if(!$ref -or $rule.Name -cne $ref.Name -or $rule.Conditions.FilePathCondition.Path -cne $ref.Conditions.FilePathCondition.Path){throw 'Changed path'}
  }else{
   $hash=$rule.Conditions.FileHashCondition.FileHash
   if($rule.Conditions.FileHashCondition.ChildNodes.Count -ne 1 -or $hash.Type -ne 'SHA256' -or $hash.Data -notmatch '^0x[A-F0-9]{64}$' -or $rule.Name -ne ('LiteAV '+$hash.Data.Substring(2))){throw 'Changed hash'}
  }
  if($rule.Action -ne 'Allow' -or $rule.UserOrGroupSid -ne 'S-1-1-0' -or
     $rule.Name -notmatch '^LiteAV (JS|PS1|[A-F0-9]{64})$' -or $rule.LocalName -notin 'FilePathRule','FileHashRule'){throw 'Unexpected policy rule'}
 }
}
if($Action -eq 'Test'){
 $dir=[IO.Directory]::CreateDirectory((Join-Path $env:TEMP ([guid]::NewGuid().ToString())))
 try{
  $who=[Security.Principal.WindowsIdentity]::GetCurrent().Name
  foreach($ext in 'bat','cmd','vbs','ps1','js'){
   $file=Join-Path $dir.FullName "sample.$ext"
   [IO.File]::WriteAllText($file,'test data only')
   $expected=if($ext -in 'ps1','js'){'Allowed'}else{'DeniedByDefault'}
   $doc=[xml]$base
   foreach($decision in $expected,'Allowed',$expected){
    Assert-GuardPolicy (Convert-GuardPolicy $doc.OuterXml).ToXml()
    $result=Test-AppLockerPolicy -PolicyObject (Convert-GuardPolicy $doc.OuterXml) -Path $file -User $who
    if($result.PolicyDecision -ne $decision){throw "$ext expected $decision got $($result.PolicyDecision)"}
    if(!$doc.AppLockerPolicy.RuleCollection.FileHashRule){Add-GuardHash $doc (Get-FileHash -LiteralPath $file).Hash}
    else{[IO.File]::AppendAllText($file,' changed')}
   }
   Write-Output "$ext OK"
   [IO.File]::Delete($file)
  }
  [void](Convert-GuardPolicy $empty)
 }finally{if(!$dir.GetFileSystemInfos().Count){$dir.Delete()}}
 return
}
$local=Get-AppLockerPolicy -Local -Xml
$effective=Get-AppLockerPolicy -Effective -Xml
$svc=Get-Service AppIDSvc
if($Action -eq 'Status'){
 $svc | Select-Object Name,Status,StartType
 Write-Output $effective
 return
}
if($Action -eq 'Check'){
 if($local -ne $effective){exit 21}
 if(!([xml]$local).AppLockerPolicy.RuleCollection){exit 20}
 try{Assert-GuardPolicy ([xml]$local)}catch{exit 21}
 if($svc.Status -ne 'Running'){exit 25}
}
if($Action -in 'Probe','Check'){
 try{
 $blocked=0;$ran=0
 if($admin){throw 'Use a non-elevated PowerShell window'}
 $dir=[IO.Directory]::CreateDirectory((Join-Path $env:TEMP ([guid]::NewGuid().ToString())))
 try{
  foreach($pair in 'bat:cmd','cmd:cmd','vbs:cscript','vbs:wscript'){
   $ext,$hostName=$pair.Split(':')
   $name=([guid]::NewGuid().ToString())+'.'+$ext
   $file=Join-Path $dir.FullName $name
   $body=if($ext -eq 'vbs'){"WScript.Quit 37`r`n' $name"}else{"@exit /b 37`r`nrem $name"}
   $arguments=if($ext -eq 'vbs'){"//B //Nologo $name"}else{"/D /C $name"}
   $start=Get-Date
   $bytes=[Text.Encoding]::ASCII.GetBytes($body)
   $out=[IO.File]::Open($file,'CreateNew','Write','None')
   try{$out.Write($bytes,0,$bytes.Length)}finally{$out.Dispose()}
   $lock=[IO.File]::Open($file,'Open','Read','Read')
   try{
    if($lock.Length -ne $bytes.Length -or [IO.File]::ReadAllText($file) -cne $body){throw 'Changed sample'}
    $proc=Start-Process -FilePath "$env:SystemRoot\System32\$hostName.exe" -WorkingDirectory $dir.FullName -ArgumentList $arguments -WindowStyle Hidden -PassThru
    if(!$proc.WaitForExit(6000)){throw 'Probe timeout'}
    if($proc.ExitCode -eq 37){$ran++;Write-Output "$pair NOT BLOCKED";continue}
    Start-Sleep -Milliseconds 600
    $events=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/MSI and Script';Id=8007;StartTime=$start} -ErrorAction SilentlyContinue
    if($events | Where-Object {$_.ToXml().Contains($name) -or $_.ToXml().ToLowerInvariant().Contains($name)}){$blocked++;Write-Output "$pair BLOCKED (8007)"}
    else{Write-Output "$pair UNKNOWN - no matching AppLocker event"}
   }finally{$lock.Dispose();[IO.File]::Delete($file)}
  }
 }finally{if(!$dir.GetFileSystemInfos().Count){$dir.Delete()}}
 if($Action -eq 'Check'){
  if($ran){exit 23}
  if($blocked -eq 4 -and (Get-AppLockerPolicy -Effective -Xml) -eq $effective -and (Get-Service AppIDSvc).Status -eq 'Running'){exit 22}
  exit 24
 }
 }catch{if($Action -eq 'Check'){exit 24};throw}
 return
}
if(!$admin){throw 'Use Windows PowerShell as administrator'}
if($local -ne $effective){throw 'Local and effective policies differ. Refusing to edit.'}
$doc=[xml]$local
if($Action -eq 'Enable'){
 if($doc.AppLockerPolicy.RuleCollection){throw 'Existing AppLocker policy. No changes.'}
 if((Get-CimInstance Win32_ComputerSystem).PartOfDomain){throw 'Managed computer. No changes.'}
 $doc=[xml]$base
}else{
 Assert-GuardPolicy $doc
 switch($Action){
  'Allow'{Add-GuardHash $doc $Sha256}
  'Reset'{$doc=[xml]$base}
  'Disable'{$doc=[xml]$empty}
 }
}
$policy=Convert-GuardPolicy $doc.OuterXml
if($Action -eq 'Enable'){
 Write-Warning 'Blocks ALL unapproved BAT/CMD/VBS including admin, startup and installer scripts. AppIDSvc will start automatically even after Disable. Disable before uninstalling.'
}
if($Action -eq 'Allow'){Write-Warning "Allow this content for ALL users, any location: $Sha256"}
if(!$UI -and (Read-Host "Type $Action to confirm machine-wide change") -cne $Action){return}
if($Action -eq 'Enable'){
 if($svc.StartType -ne 'Automatic'){
  & "$env:SystemRoot\System32\sc.exe" config AppIDSvc start= auto
  if($LASTEXITCODE){throw 'Cannot configure AppIDSvc'}
 }
 Start-Service AppIDSvc
 (Get-Service AppIDSvc).WaitForStatus('Running',[TimeSpan]::FromSeconds(10))
}
if((Get-AppLockerPolicy -Local -Xml) -ne $local -or (Get-AppLockerPolicy -Effective -Xml) -ne $effective){throw 'Policy changed. Aborting.'}
Set-AppLockerPolicy -PolicyObject $policy
if($UI){exit 30}
Write-Output 'Policy written. Check Status and test enforcement with harmless scripts before relying on it.'
