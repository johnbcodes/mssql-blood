# Lets Blood find Clang, the Visual C++ libraries and OpenSSL on Windows, in this window only:
#   . dev/windows-env.ps1
# Needs LLVM, the Visual Studio C++ Build Tools and, from vcpkg, openssl:x64-windows-static-md-release.
# That one is linked in, because Blood runs some tests without the PATH that would find OpenSSL's DLLs.
# VCPKG_ROOT says where vcpkg is, if not in your home folder.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw 'The Visual Studio C++ Build Tools are not installed.' }
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'The Visual Studio C++ Build Tools are not installed.' }

$root = if ($env:VCPKG_ROOT) { $env:VCPKG_ROOT } else { "$HOME\vcpkg" }
$openssl = "$root\installed\x64-windows-static-md-release"
if (-not (Test-Path "$openssl\lib\libssl.lib")) { throw "No OpenSSL in $openssl. Run: vcpkg install openssl:x64-windows-static-md-release" }

# Running it twice would make PATH grow each time.
if ($env:MSSQL_BLOOD_ENV -ne $openssl) {
    cmd /d /c "call `"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set" | ForEach-Object {
        $name, $value = $_ -split '=', 2
        if ($name) { Set-Item -LiteralPath "env:$name" -Value $value }
    }
    if (-not $env:VCToolsInstallDir) { throw 'vcvars64.bat did not set up Visual C++.' }
    $env:INCLUDE = "$openssl\include;$env:INCLUDE"
    $env:LIB = "$openssl\lib;$env:LIB"
    $env:Path = "$env:ProgramFiles\LLVM\bin;$env:Path"
    $env:MSSQL_BLOOD_ENV = $openssl
}
