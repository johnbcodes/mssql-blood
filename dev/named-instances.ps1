# Two instances of SQL Server 2025 Express on Windows, for the live tests that need SQL Server Browser.
#   dev/named-instances.ps1 install   install SQLEXPRESS and SECOND, those that are missing, and Browser.
#                                     Needs administrator rights, and accepts Microsoft's license terms
#   dev/named-instances.ps1 test      run the tests. With administrator rights, also restart SQLEXPRESS on
#                                     another port while a session is open
# They start with Windows. Setup opens no port in the firewall. Run dev/windows-env.ps1 before `test`.
param([Parameter(Mandatory)][ValidateSet('install', 'test')][string]$Command)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-Location (Split-Path $PSScriptRoot)

$names = 'SQLEXPRESS', 'SECOND'
$installer = 'https://download.microsoft.com/download/7ab8f535-7eb8-4b16-82eb-eca0fa2d38f3/SQL2025-SSEI-Expr.exe'
$sha256 = '1c677a33b318481c3217128835f8405cf0026621dcd04b13eb6cb0982e823f27'
$state = "$PWD\dev\.sql-server\windows"
$registry = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Get-Password { (Get-Content "$state\env") -replace '^MSSQL_SA_PASSWORD=', '' }

function Invoke-Setup($Path, $Arguments) {
    $p = Start-Process $Path -ArgumentList $Arguments -Wait -PassThru
    # 3010 is success, but Windows wants to restart.
    if ($p.ExitCode -notin 0, 3010) { throw "$(Split-Path -Leaf $Path) failed with exit code $($p.ExitCode)" }
}

function Install-Instances {
    if (-not $admin) { throw 'Installing SQL Server needs administrator rights.' }
    $missing = @($names | Where-Object { -not (Get-Service "MSSQL`$$_" -ErrorAction Ignore) })
    if (-not $missing) { 'Both instances are there already.'; return }
    if (-not (Test-Path "$state\env")) {
        # Without the password of the instance that is there, the tests could not use it.
        if ($missing.Count -lt $names.Count) { throw "$state\env, with the password of sa, is missing." }
        New-Item -ItemType Directory -Force $state | Out-Null
        icacls $state /inheritance:r /grant:r "$(whoami):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        $random = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLower()
        Set-Content "$state\env" "MSSQL_SA_PASSWORD=Aa1_$random"
    }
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
                "/SAPWD=$(Get-Password)", '/TCPENABLED=1', '/BROWSERSVCSTARTUPTYPE=Automatic', "/SQLSYSADMINACCOUNTS=`"$(whoami)`"",
                '/UPDATEENABLED=False', '/IACCEPTSQLSERVERLICENSETERMS', '/SUPPRESSPRIVACYSTATEMENTNOTICE'
        }
    } finally { Remove-Item -Recurse -Force $work }
    Get-Service (@($names | ForEach-Object { "MSSQL`$$_" }) + 'SQLBrowser') | Format-Table Name, Status, StartType
}

function Test-Instances {
    $env:MSSQL_TEST_INSTANCES = $names -join ','
    $env:MSSQL_TEST_INSTANCE_PASSWORD = Get-Password
    Remove-Item env:MSSQL_TEST_MOVES -ErrorAction Ignore
    blood test --tag live -k instance -k Browser
    if ($LASTEXITCODE) { throw 'The tests failed.' }
    if (-not $admin) { 'Without administrator rights, no instance was moved to another port.'; return }

    $key = "$registry\$((Get-ItemProperty "$registry\Instance Names\SQL").($names[0]))\MSSQLServer\SuperSocketNetLib\Tcp\IPAll"
    $mover = Start-Job -ArgumentList $key, "MSSQL`$$($names[0])" {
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

if ($Command -eq 'install') { Install-Instances } else { Test-Instances }
