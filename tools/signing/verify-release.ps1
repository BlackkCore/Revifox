<#
.SYNOPSIS
  Runs the shipped verifier's read-only "verify" on a release folder, exactly as a user's PC would check it. Installs nothing.
  Needs an elevated prompt (GitHub's Windows runners are; on your own PC use Windows Sandbox).
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Assets)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# The verifier refuses to run while any of these is set (PreMainActivationGuard); GitHub's runners set some.
$blocked = 'DOTNET_STARTUP_HOOKS', 'COMPLUS_StartupHooks', 'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH',
    'CORECLR_PROFILER_PATH_64', 'CORECLR_PROFILER_PATH_32', 'COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH',
    'COR_PROFILER_PATH_64', 'COR_PROFILER_PATH_32', 'DOTNET_ADDITIONAL_DEPS', 'DOTNET_SHARED_STORE', 'DOTNET_MULTILEVEL_LOOKUP',
    'DOTNET_ROOT', 'DOTNET_ROOT_X64', 'DOTNET_ROOT_ARM64', 'DOTNET_ROLL_FORWARD', 'DOTNET_ROLL_FORWARD_ON_NO_CANDIDATE_FX', 'DEVPATH',
    'APPDOMAIN_MANAGER_ASM', 'APPDOMAIN_MANAGER_TYPE'
$saved = @(Get-ChildItem Env: | Where-Object Name -In $blocked)
$boot = Join-Path $env:ProgramFiles "Revifox.Bootstrap-$([guid]::NewGuid().ToString('N'))"
try {
    foreach ($folder in $boot, "$boot\verifier", "$boot\bundle") {
        New-Item -ItemType Directory -Path $folder | Out-Null
        icacls $folder /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE) { throw "Could not protect $folder" }
        icacls $folder /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE) { throw "Could not take ownership of $folder" }
    }
    Copy-Item -LiteralPath (Join-Path $Assets 'Revifox.NativeInstall.exe') -Destination "$boot\verifier\"
    foreach ($pair in 'checkpoint-x64.json=checkpoint.json', 'release-x64.json=release.json', 'inner-manifest-x64.json=inner-manifest.json', 'payload-x64.rvfx=payload.rvfx') {
        $from, $to = $pair -split '='
        Copy-Item -LiteralPath (Join-Path $Assets $from) -Destination "$boot\bundle\$to"
    }
    $pin = (Get-FileHash -LiteralPath "$boot\bundle\checkpoint.json").Hash.ToLowerInvariant()
    if ($saved) { Write-Host "Cleared for the verifier: $($saved.Name -join ', ')" }
    $saved | ForEach-Object { Remove-Item "Env:$($_.Name)" }
    foreach ($feature in 'full', 'helper') {
        & "$boot\verifier\Revifox.NativeInstall.exe" verify $feature "$boot\bundle" $pin
        if ($LASTEXITCODE) { throw "The verifier refused the $feature profile." }
    }
}
finally {
    $saved | ForEach-Object { Set-Item "Env:$($_.Name)" $_.Value }
    Remove-Item -LiteralPath $boot -Recurse -Force -ErrorAction SilentlyContinue
}
