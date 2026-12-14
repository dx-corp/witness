# Installs the newest witness release on Windows (x64).
# Usage: irm https://raw.githubusercontent.com/dx-corp/witness/main/install.ps1 | iex
# Set WITNESS_INSTALL_DIR to choose where the program goes (default: %LOCALAPPDATA%\witness).
$ErrorActionPreference = 'Stop'

$repo = 'https://github.com/dx-corp/witness/releases/latest/download'
$target = 'x86_64-pc-windows-msvc'
$archive = "witness-$target.zip"
$dir = if ($env:WITNESS_INSTALL_DIR) { $env:WITNESS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'witness' }

$work = Join-Path ([System.IO.Path]::GetTempPath()) ([System.Guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Write-Host "Downloading witness for $target..."
    Invoke-WebRequest -UseBasicParsing -Uri "$repo/$archive" -OutFile (Join-Path $work $archive)
    Invoke-WebRequest -UseBasicParsing -Uri "$repo/SHA256SUMS" -OutFile (Join-Path $work 'SHA256SUMS')

    $expected = (Get-Content (Join-Path $work 'SHA256SUMS') | Where-Object { ($_ -split '\s+')[1] -in @($archive, "*$archive") } | ForEach-Object { ($_ -split '\s+')[0] }) | Select-Object -First 1
    $actual = (Get-FileHash -Algorithm SHA256 (Join-Path $work $archive)).Hash.ToLowerInvariant()
    if (-not $expected -or $expected -ne $actual) {
        throw 'The download does not match its published checksum. Nothing was installed.'
    }

    $unpacked = Join-Path $work 'unpacked'
    Expand-Archive -Path (Join-Path $work $archive) -DestinationPath $unpacked
    $bin = Get-ChildItem -Path $unpacked -Recurse -Filter 'witness.exe' | Select-Object -First 1
    if (-not $bin) { throw 'The download holds no witness program. Nothing was installed.' }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item -Force $bin.FullName (Join-Path $dir 'witness.exe')

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($userPath -split ';') -notcontains $dir) {
        [Environment]::SetEnvironmentVariable('Path', (($userPath, $dir) -join ';').Trim(';'), 'User')
        $env:Path = "$env:Path;$dir"
        Write-Host "Added $dir to your PATH. Open a new window to use it everywhere."
    }
    Write-Host "Installed $(& (Join-Path $dir 'witness.exe') --version) to $dir"
}
finally {
    Remove-Item -Recurse -Force $work
}
