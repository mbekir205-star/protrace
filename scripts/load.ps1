#Requires -RunAsAdministrator
param(
    [ValidateSet("install","start","stop","status","delete")]
    [string]$Action = "status",
    [string]$SysPath = ".\x64\Debug\proctrace.sys"
)

$svc = "ProcTrace"
switch ($Action) {
    "install" {
        if (!(Test-Path $SysPath)) { throw "missing $SysPath" }
        $p = (Resolve-Path $SysPath).Path
        sc.exe create $svc type= kernel start= demand binPath= "$p"
    }
    "start"  { sc.exe start $svc }
    "stop"   { sc.exe stop $svc }
    "status" { sc.exe query $svc }
    "delete" { sc.exe stop $svc 2>$null | Out-Null; sc.exe delete $svc }
}
