# Two instances of SQL Server 2025 Express on Windows, for the live tests that need SQL Server Browser.
#   dev/named-instances.ps1 install   install SQLEXPRESS and SECOND, those that are missing, and Browser.
#                                     This accepts Microsoft's license terms. Nothing starts with Windows,
#                                     and nothing runs until `start`
#   dev/named-instances.ps1 start     start them, and wait until they listen
#   dev/named-instances.ps1 test      run the tests. With administrator rights, also restart SQLEXPRESS on
#                                     another port while a session is open
#   dev/named-instances.ps1 stop      stop them, keeping their data
# `install`, `start` and `stop` ask for administrator rights if they lack them. Run dev/windows-env.ps1
# before `test`. Setup opens no port in the firewall.
param([Parameter(Mandatory)][ValidateSet('install', 'start', 'test', 'stop')][string]$Command)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-Location (Split-Path $PSScriptRoot)

$names = 'SQLEXPRESS', 'SECOND'
$installer = 'https://download.microsoft.com/download/7ab8f535-7eb8-4b16-82eb-eca0fa2d38f3/SQL2025-SSEI-Expr.exe'
$sha256 = '1c677a33b318481c3217128835f8405cf0026621dcd04b13eb6cb0982e823f27'
$state = "$PWD\dev\.sql-server\windows"
$registry = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
$engines = @($names | ForEach-Object { "MSSQL`$$_" })
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Get-Password { (Get-Content "$state\env") -replace '^MSSQL_SA_PASSWORD=', '' }

# Runs this script again with administrator rights, and shows what it said.
function Invoke-AsAdmin {
    $log = New-TemporaryFile
    try {
        $quoted = "'$($PSCommandPath -replace "'", "''")'", "'$("$log" -replace "'", "''")'"
        $code = "try { & $($quoted[0]) $Command *> $($quoted[1]) } catch { `"`$_`" >> $($quoted[1]); exit 1 }"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
        $p = Start-Process (Get-Process -Id $PID).Path -Verb RunAs -WindowStyle Hidden -Wait -PassThru `
            -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded
        Get-Content $log
        if ($p.ExitCode) { throw "$Command failed." }
    } finally { Remove-Item $log }
}

# Our own password file says that the instances are ours, and not somebody's who uses the same names.
function Assert-Ours {
    $there = @($engines | Where-Object { Get-Service $_ -ErrorAction Ignore })
    if ($there -and -not (Test-Path "$state\env")) { throw "$there was not installed by this script, or $state\env, with the password of sa, is missing." }
    if ($Command -ne 'install' -and $there.Count -lt $engines.Count) { throw 'Run dev/named-instances.ps1 install first.' }
}

# What other instances on this machine may need too, and we leave alone if there are any.
function Get-SharedServices {
    $others = (Get-ItemProperty $registry).InstalledInstances | Where-Object { $_ -notin $names }
    if (-not $others) { 'SQLBrowser', 'SQLWriter' }
}

function Show-Services { Get-Service ($engines + 'SQLBrowser') | Format-Table Name, Status, StartType }

function Invoke-Setup($Path, $Arguments) {
    $p = Start-Process $Path -ArgumentList $Arguments -Wait -PassThru
    # 3010 is success, but Windows wants to restart.
    if ($p.ExitCode -notin 0, 3010) { throw "$(Split-Path -Leaf $Path) failed with exit code $($p.ExitCode)" }
}

# Before asking for administrator rights, so that the file belongs to whoever runs the tests.
function New-Password {
    if (Test-Path "$state\env") { return }
    New-Item -ItemType Directory -Force $state | Out-Null
    icacls $state /inheritance:r /grant:r "$(whoami):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    $random = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLower()
    Set-Content "$state\env" "MSSQL_SA_PASSWORD=Aa1_$random"
}

function Install-Instances {
    $missing = @($names | Where-Object { -not (Get-Service "MSSQL`$$_" -ErrorAction Ignore) })
    if ($missing) {
        $work = Join-Path ([IO.Path]::GetTempPath()) "mssql-blood-$([guid]::NewGuid())"
        New-Item -ItemType Directory $work | Out-Null
        try {
            Invoke-WebRequest $installer -OutFile "$work\installer.exe" -MaximumRetryCount 3 -RetryIntervalSec 5
            if ((Get-FileHash "$work\installer.exe").Hash -ne $sha256) { throw 'The installer is not the one we expect.' }
            Invoke-Setup "$work\installer.exe" '/ACTION=Download', "/MEDIAPATH=`"$work\media`"", '/MEDIATYPE=Core', '/LANGUAGE=en-US', '/QUIET'
            $media = (Get-ChildItem "$work\media" -Filter 'SQLEXPR*.exe')[0].FullName
            $signature = Get-AuthenticodeSignature $media
            if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'Microsoft did not sign the download.' }
            Invoke-Setup $media '/Q', "/X:`"$work\setup`""
            foreach ($name in $missing) {
                "Installing $name"
                Invoke-Setup "$work\setup\setup.exe" '/Q', '/ACTION=Install', '/FEATURES=SQLENGINE', "/INSTANCENAME=$name", '/SECURITYMODE=SQL',
                    "/SAPWD=$(Get-Password)", '/TCPENABLED=1', '/SQLSVCSTARTUPTYPE=Manual', "/SQLSYSADMINACCOUNTS=`"$(whoami)`"",
                    '/UPDATEENABLED=False', '/IACCEPTSQLSERVERLICENSETERMS', '/SUPPRESSPRIVACYSTATEMENTNOTICE'
            }
        } finally { Remove-Item -Recurse -Force $work }
    }
    # Setup lets some of these start with Windows, and disables Browser if nobody asks for it.
    $ours = $engines + @($names | ForEach-Object { "SQLTELEMETRY`$$_" }) + @(Get-SharedServices)
    Get-Service $ours -ErrorAction Ignore | Set-Service -StartupType Manual
    # `start` needs Browser. Other instances do not mind if it can be started.
    if ((Get-Service SQLBrowser).StartType -eq 'Disabled') { Set-Service SQLBrowser -StartupType Manual }
    Stop-Instances
}

function Start-Instances {
    # Browser comes last, when there is something to tell.
    Start-Service $engines
    Start-Service SQLBrowser
    $end = (Get-Date).AddMinutes(1)
    foreach ($name in $names) {
        $key = Get-TcpKey $name
        while (-not (Get-NetTCPConnection -State Listen -LocalPort (Get-ItemProperty $key).TcpDynamicPorts -ErrorAction Ignore)) {
            if ((Get-Date) -gt $end) { throw "$name does not listen on TCP." }
            Start-Sleep -Milliseconds 200
        }
    }
    Show-Services
}

function Stop-Instances {
    $ours = @($names | ForEach-Object { "SQLTELEMETRY`$$_" }) + $engines + @(Get-SharedServices)
    Get-Service $ours -ErrorAction Ignore | Stop-Service -Force
    Show-Services
}

function Get-TcpKey($Name) { "$registry\$((Get-ItemProperty "$registry\Instance Names\SQL").$Name)\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" }

function Test-Instances {
    if (Get-Service ($engines + 'SQLBrowser') | Where-Object Status -ne 'Running') { throw 'Run dev/named-instances.ps1 start first.' }
    $env:MSSQL_TEST_INSTANCES = $names -join ','
    $env:MSSQL_TEST_INSTANCE_PASSWORD = Get-Password
    Remove-Item env:MSSQL_TEST_MOVES -ErrorAction Ignore
    blood test --tag live -k instance -k Browser
    if ($LASTEXITCODE) { throw 'The tests failed.' }
    if (-not $admin) { 'Without administrator rights, no instance was moved to another port.'; return }

    $mover = Start-Job -ArgumentList (Get-TcpKey $names[0]), $engines[0] {
        param($key, $service)
        $ErrorActionPreference = 'Stop'
        $port = (Get-ItemProperty $key).TcpDynamicPorts
        # The test has to be connected by then.
        while (-not (Get-NetTCPConnection -LocalPort $port -State Established -ErrorAction Ignore)) { Start-Sleep -Milliseconds 200 }
        Start-Sleep 2
        Set-ItemProperty $key TcpDynamicPorts '0'
        Restart-Service $service -Force
        "$service moved from port $port to $((Get-ItemProperty $key).TcpDynamicPorts)"
    }
    try {
        $env:MSSQL_TEST_MOVES = '1'
        blood test --tag live -k 'follows its instance' --timeout 240
        $failed = $LASTEXITCODE
        if (-not $failed) { Wait-Job $mover -Timeout 60 | Out-Null }
        Receive-Job $mover
        if ($failed) { throw 'The test failed.' }
    } finally {
        Remove-Item env:MSSQL_TEST_MOVES
        Remove-Job -Force $mover
    }
}

Assert-Ours
if ($Command -eq 'install') { New-Password }
if ($Command -ne 'test' -and -not $admin) { Invoke-AsAdmin; return }
switch ($Command) {
    'install' { Install-Instances }
    'start' { Start-Instances }
    'test' { Test-Instances }
    'stop' { Stop-Instances }
}
