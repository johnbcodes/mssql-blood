# Lets Blood find Clang and the Visual C++ libraries on Windows, in this window only:
#   . dev/windows-env.ps1
# Needs LLVM and the Visual Studio C++ Build Tools.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw 'The Visual Studio C++ Build Tools are not installed.' }
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'The Visual Studio C++ Build Tools are not installed.' }

# Running it twice would make PATH grow each time.
if ($env:MSSQL_BLOOD_ENV -ne $vs) {
    cmd /d /c "call `"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set" | ForEach-Object {
        $name, $value = $_ -split '=', 2
        if ($name) { Set-Item -LiteralPath "env:$name" -Value $value }
    }
    if (-not $env:VCToolsInstallDir) { throw 'vcvars64.bat did not set up Visual C++.' }
    $env:Path = "$env:ProgramFiles\LLVM\bin;$env:Path"
    $env:MSSQL_BLOOD_ENV = $vs
}
