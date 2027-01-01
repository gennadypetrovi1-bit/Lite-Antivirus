# Run only the read-only status branch against synthetic policy and probe outcomes.
$ErrorActionPreference='Stop'
$src=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\ScriptGuard.ps1'))
$src=$src.Substring(0,$src.IndexOf("if(!"+'$admin'+"){throw 'Use Windows PowerShell as administrator'"))
if($src.Contains('Set-AppLockerPolicy') -or $src.Contains('Start-Service')){throw 'Unexpected mutating action'}
$from=$src.IndexOf('$local=Get-AppLockerPolicy')
$to=$src.IndexOf("if("+ '$Action' +" -eq 'Check')")
$head=$src.Substring(0,$from)
$tail=$src.Substring($to)
$tail=$tail.Substring(0,$tail.IndexOf(' $blocked=0;'))+$tail.Substring($tail.IndexOf(' if($Action -eq ''Check''){'))
$tail=$tail.Replace('(Get-AppLockerPolicy -Effective -Xml)','$after').Replace('(Get-Service AppIDSvc).Status','$status')
$tail=$tail.Replace('exit ','return ')
$test=[scriptblock]::Create($head+@'
$local=$base
$effective=$base
$after=$base
$blocked=4
$ran=0
$status='Running'
switch($case){
 'off'{$effective=$local=$empty}
 'other'{$effective=$empty}
 'changed'{$local=$effective=$base.Replace('*.js','*')}
 'extra'{$local=$effective=$base.Replace('</FilePathRule>','<Exceptions/></FilePathRule>')}
 'service'{$status='Stopped'}
 'partial'{$blocked=3}
 'race'{$after=$empty}
 'failed'{$ran=1;$blocked=3}
 'allowed'{$doc=[xml]$base;Add-GuardHash $doc ('A'*64);$local=$effective=$after=$doc.OuterXml}
 'hash'{$doc=[xml]$base;Add-GuardHash $doc ('A'*64);$local=$effective=$doc.OuterXml.Replace(('0x'+('A'*64)),('0x'+('B'*64)))}
}
$svc=@{Status=$status}
'@+"`n"+$tail)
$cases=@{off=20;other=21;changed=21;extra=21;service=25;partial=24;race=24;failed=23;allowed=22;hash=21;ok=22}
foreach($case in $cases.Keys){
 $result=& $test -Action Check
 if($result -ne $cases[$case]){throw "$case got $result"}
 Write-Output "$case OK ($result)"
}
