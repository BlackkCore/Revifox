<#
.SYNOPSIS
  Revifox App - technical feasibility gate test (READ-ONLY).

.DESCRIPTION
  Checks which Windows data sources the app's design depends on actually exist on this PC.
  It changes NOTHING: no settings, no logs enabled, no restore points, no sfc, no network.
  Output is a JSON file with counts, dates and yes/no results only - no computer name,
  user name, serial numbers, MAC addresses or app names.

  Run it twice if you can: once in a normal PowerShell window and once "as administrator".
  Works in Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\gate-test.ps1
#>
[CmdletBinding()]
param([string]$OutDir)

$ErrorActionPreference = 'Stop'
# $PSScriptRoot is empty in param defaults on Windows PowerShell 5.1, so resolve the default here.
if (-not $OutDir) { $OutDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$result = [ordered]@{}

function Try-Get([scriptblock]$Block) {
    try { & $Block } catch { [ordered]@{ error = $_.Exception.Message } }
}
function Get-EventData($evt) {
    $h = @{}
    ([xml]$evt.ToXml()).Event.EventData.Data | ForEach-Object { if ($_.Name) { $h[$_.Name] = $_.'#text' } }
    $h
}
function Get-Median([double[]]$v) {
    if (-not $v -or $v.Count -eq 0) { return $null }
    $s = $v | Sort-Object; $n = $s.Count
    if ($n % 2) { $s[[int][math]::Floor($n / 2)] } else { ($s[$n / 2 - 1] + $s[$n / 2]) / 2 }
}

# --- 0. Environment --------------------------------------------------------
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem
$result.environment = [ordered]@{
    scriptVersion  = '0.2'
    runAt          = (Get-Date).ToString('s')
    elevated       = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    osCaption      = $os.Caption
    build          = "$($cv.CurrentBuildNumber).$($cv.UBR)"
    featureVersion = $cv.DisplayVersion
    edition        = $cv.EditionID
    architecture   = $env:PROCESSOR_ARCHITECTURE
    psVersion      = $PSVersionTable.PSVersion.ToString()
    uptimeHours    = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
}

# --- 1. Boot performance log (events 100-110) ------------------------------
$diagLog = 'Microsoft-Windows-Diagnostics-Performance/Operational'
# Log settings are readable without admin; channelAccess shows which accounts may read it.
$result.bootPerformanceLogSettings = Try-Get {
    $gl = (wevtutil gl $diagLog 2>&1) -join "`n"
    [ordered]@{
        enabled       = ($gl -match 'enabled:\s*true')
        maxSizeBytes  = if ($gl -match 'maxSize:\s*(\d+)') { [long]$Matches[1] } else { $null }
        retention     = if ($gl -match 'retention:\s*(\w+)') { $Matches[1] } else { $null }
        channelAccess = if ($gl -match 'channelAccess:\s*(\S+)') { $Matches[1] } else { $null }
    }
}
$result.bootPerformanceLog = Try-Get {
    $info = [ordered]@{}
    $l = Get-WinEvent -ListLog $diagLog
    $info.enabled = $l.IsEnabled
    $info.recordCount = $l.RecordCount
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $diagLog; Id = 100 } -ErrorAction SilentlyContinue)
    $info.event100Count = $ev.Count
    if ($ev.Count) {
        $info.event100Oldest = $ev[-1].TimeCreated.ToString('s')
        $info.event100Newest = $ev[0].TimeCreated.ToString('s')
        $data = $ev | ForEach-Object { Get-EventData $_ }
        $info.medianBootTimeMs     = Get-Median ($data | ForEach-Object { [double]$_['BootTime'] })
        $info.medianMainPathMs     = Get-Median ($data | ForEach-Object { [double]$_['MainPathBootTime'] })
        $info.medianPostBootMs     = Get-Median ($data | ForEach-Object { [double]$_['BootPostBootTime'] })
        $info.fieldsPresent        = @($data[0].Keys | Sort-Object)
    }
    $deg = [ordered]@{}
    101..110 | ForEach-Object {
        $deg["id$_"] = @(Get-WinEvent -FilterHashtable @{ LogName = $diagLog; Id = $_ } -ErrorAction SilentlyContinue).Count
    }
    $info.degradationEventCounts = $deg
    $info
}

# --- 2. Boot type (Fast Startup) vs event 100 ------------------------------
$result.bootTypes = Try-Get {
    $info = [ordered]@{}
    $info.hiberbootEnabled = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue).HiberbootEnabled
    # Fast Startup only works when hibernation is enabled.
    $info.hibernateEnabled = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -ErrorAction SilentlyContinue).HibernateEnabled
    $kb = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Boot'; Id = 27 } -ErrorAction SilentlyContinue)
    $info.kernelBoot27Count = $kb.Count
    if ($kb.Count) {
        $info.oldest = $kb[-1].TimeCreated.ToString('s')
        # BootType: 0 = cold boot, 1 = Fast Startup (hybrid), 2 = resume from hibernate
        $info.byBootType = $kb | Group-Object { $_.Properties[0].Value } | ForEach-Object { [ordered]@{ bootType = $_.Name; count = $_.Count } }
        $ev100 = @(Get-WinEvent -FilterHashtable @{ LogName = $diagLog; Id = 100 } -ErrorAction SilentlyContinue)
        if ($ev100.Count) {
            # Does an event 100 follow each boot (within 60 min)? Grouped by boot type.
            $info.event100FollowsBoot = $kb | Group-Object { $_.Properties[0].Value } | ForEach-Object {
                $withEvent = @($_.Group | Where-Object { $t = $_.TimeCreated; $ev100 | Where-Object { $_.TimeCreated -ge $t -and $_.TimeCreated -le $t.AddMinutes(60) } }).Count
                [ordered]@{ bootType = $_.Name; boots = $_.Count; withEvent100 = $withEvent }
            }
        } else { $info.event100FollowsBoot = 'event 100 not readable or absent' }
    }
    $info
}

# --- 3. Reliability records ------------------------------------------------
$result.reliability = Try-Get {
    $info = [ordered]@{}
    $rac = Get-ScheduledTask -TaskPath '\Microsoft\Windows\RAC\' -ErrorAction SilentlyContinue
    $info.racTaskStates = @($rac | ForEach-Object { "$($_.TaskName)=$($_.State)" })
    $rr = @(Get-CimInstance Win32_ReliabilityRecords -Property TimeGenerated, SourceName, EventIdentifier)
    $info.recordCount = $rr.Count
    if ($rr.Count) {
        $times = $rr | ForEach-Object { $_.TimeGenerated } | Sort-Object
        $info.oldest = $times[0].ToString('s'); $info.newest = $times[-1].ToString('s')
        $info.bySource = $rr | Group-Object SourceName | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { [ordered]@{ source = $_.Name; count = $_.Count } }
    }
    $info
}

# --- 4. Install / update history sources -----------------------------------
$result.installHistory = Try-Get {
    $info = [ordered]@{}
    $msi = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 11707, 11724, 1033, 1034 } -ErrorAction SilentlyContinue)
    $info.msiEventCount = $msi.Count
    if ($msi.Count) { $info.msiOldest = $msi[-1].TimeCreated.ToString('s') }
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $apps = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName })
    $info.uninstallEntries = $apps.Count
    $info.uninstallEntriesWithInstallDate = @($apps | Where-Object { $_.InstallDate }).Count
    $info.appxPackagesCurrentUser = @(Get-AppxPackage -ErrorAction SilentlyContinue).Count
    $wu = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $n = $wu.GetTotalHistoryCount()
    $info.windowsUpdateHistoryCount = $n
    if ($n -gt 0) {
        $h = @($wu.QueryHistory(0, $n))
        $info.windowsUpdateOldest = ($h | Sort-Object Date | Select-Object -First 1).Date.ToString('s')
    }
    $pnp = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-UserPnp'; Id = 20001, 20003 } -ErrorAction SilentlyContinue)
    $info.driverInstallEventCount = $pnp.Count
    $info
}

# --- 5. Crash sources --------------------------------------------------------
$result.crashes = Try-Get {
    [ordered]@{
        appErrorEvents1000      = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000 } -ErrorAction SilentlyContinue).Count
        bugcheckEvents1001      = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001 } -ErrorAction SilentlyContinue).Count
        unexpectedShutdowns41   = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41 } -ErrorAction SilentlyContinue).Count
    }
}

# --- 6. Performance counters (one sample each) -----------------------------
$result.counters = Try-Get {
    $paths = @(
        '\Processor Information(_Total)\% Processor Performance',
        '\Processor Information(_Total)\% of Maximum Frequency',
        '\Processor Information(_Total)\% Performance Limit',
        '\Processor Information(_Total)\Performance Limit Flags',
        '\Processor Information(_Total)\% Processor Utility',
        '\Thermal Zone Information(*)\Temperature',
        '\Thermal Zone Information(*)\High Precision Temperature',
        '\Thermal Zone Information(*)\% Passive Limit',
        '\Thermal Zone Information(*)\Throttle Reasons',
        '\Memory\Committed Bytes',
        '\Memory\Commit Limit',
        '\Memory\Pages Input/sec',
        '\PhysicalDisk(_Total)\Avg. Disk sec/Read',
        '\GPU Engine(*)\Utilization Percentage',
        '\GPU Adapter Memory(*)\Dedicated Usage'
    )
    $out = [ordered]@{}
    foreach ($p in $paths) {
        try {
            $s = (Get-Counter -Counter $p -ErrorAction Stop).CounterSamples
            $out[$p] = [ordered]@{ available = $true; instances = $s.Count; sample = [math]::Round(($s | Select-Object -First 1).CookedValue, 2) }
        } catch { $out[$p] = [ordered]@{ available = $false; error = $_.Exception.Message } }
    }
    $out
}

# --- 6b. Does the thermal zone reading actually vary? (constant = no evidence)
$result.thermalZoneVariation = Try-Get {
    $samples = (Get-Counter '\Thermal Zone Information(*)\High Precision Temperature' -SampleInterval 1 -MaxSamples 8 -ErrorAction Stop).CounterSamples
    @($samples | Group-Object InstanceName | ForEach-Object {
        $c = $_.Group | ForEach-Object { [math]::Round($_.CookedValue / 10 - 273.15, 1) }
        [ordered]@{ zone = "zone$([array]::IndexOf(@($samples | Select-Object -ExpandProperty InstanceName -Unique), $_.Name))"; minC = ($c | Measure-Object -Minimum).Minimum; maxC = ($c | Measure-Object -Maximum).Maximum; varies = (($c | Select-Object -Unique).Count -gt 1) }
    })
}

# --- 7. Throttling / firmware-limit events --------------------------------
$result.processorPowerEvents = Try-Get {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power' } -MaxEvents 2000 -ErrorAction SilentlyContinue)
    [ordered]@{
        total   = $ev.Count
        byId    = $ev | Group-Object Id | ForEach-Object { [ordered]@{ id = $_.Name; count = $_.Count } }
        # Id 37 = "speed of processor is being limited by system firmware"
        firmwareLimitEvents37 = @($ev | Where-Object Id -eq 37).Count
    }
}

# --- 8. Storage health ------------------------------------------------------
$result.storage = Try-Get {
    @(Get-PhysicalDisk | ForEach-Object {
        $d = $_
        $rc = try { $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch { $null }
        [ordered]@{
            mediaType = "$($d.MediaType)"; busType = "$($d.BusType)"; sizeGB = [math]::Round($d.Size / 1GB)
            reliabilityCounterReadable = [bool]$rc
            wearAvailable        = [bool]($rc -and $null -ne $rc.Wear)
            temperatureAvailable = [bool]($rc -and $null -ne $rc.Temperature -and $rc.Temperature -gt 0)
            readErrorsAvailable  = [bool]($rc -and $null -ne $rc.ReadErrorsTotal)
        }
    })
}
$result.systemDrive = Try-Get {
    $v = Get-Volume -DriveLetter ($env:SystemDrive.TrimEnd(':'))
    [ordered]@{ freePercent = [math]::Round(100 * $v.SizeRemaining / $v.Size, 1); sizeGB = [math]::Round($v.Size / 1GB) }
}

# --- 9. Battery and power state --------------------------------------------
Add-Type -Namespace GateTest -Name Power -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct SYSTEM_POWER_STATUS { public byte ACLineStatus; public byte BatteryFlag; public byte BatteryLifePercent; public byte SystemStatusFlag; public int BatteryLifeTime; public int BatteryFullLifeTime; }
[DllImport("kernel32.dll")] public static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS s);
'@
$result.power = Try-Get {
    $s = New-Object GateTest.Power+SYSTEM_POWER_STATUS
    [void][GateTest.Power]::GetSystemPowerStatus([ref]$s)
    $info = [ordered]@{
        onAC              = ($s.ACLineStatus -eq 1)
        batteryPresent    = ($s.BatteryFlag -ne 128)
        batterySaverOn    = ($s.SystemStatusFlag -eq 1)
        activeSchemeKnown = [bool](powercfg /getactivescheme 2>$null)
    }
    $static = Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue
    $full   = Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue
    if ($static -and $full) {
        $info.batteryWearPercentAvailable = $true
        $info.batteryHealthPercent = [math]::Round(100 * ($full | Select-Object -First 1).FullChargedCapacity / ($static | Select-Object -First 1).DesignedCapacity, 1)
    } else { $info.batteryWearPercentAvailable = $false }
    $info
}

# --- 10. Managed-PC detection ----------------------------------------------
$result.management = Try-Get {
    $ds = (dsregcmd /status 2>$null) -join "`n"
    [ordered]@{
        domainJoined     = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
        azureAdJoined    = ($ds -match 'AzureAdJoined\s*:\s*YES')
        enterpriseJoined = ($ds -match 'EnterpriseJoined\s*:\s*YES')
        # Provider/type/state only (no account names). Built-in entries exist on unmanaged PCs too.
        enrollments      = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue | ForEach-Object { Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue } | Where-Object { $_.ProviderID } | ForEach-Object { [ordered]@{ providerId = $_.ProviderID; enrollmentType = $_.EnrollmentType; enrollmentState = $_.EnrollmentState } })
        windowsPolicyKeys = @(Get-ChildItem 'HKLM:\SOFTWARE\Policies\Microsoft\Windows' -ErrorAction SilentlyContinue).Count
    }
}

# --- 11. System Protection / restore points --------------------------------
$result.systemRestore = Try-Get {
    $info = [ordered]@{}
    $freq = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue).SystemRestorePointCreationFrequency
    $info.creationFrequencyOverrideMinutes = $freq
    $rp = @(Get-ComputerRestorePoint -ErrorAction Stop)
    $info.restorePointCount = $rp.Count
    if ($rp.Count) { $info.newestRestorePoint = ([Management.ManagementDateTimeConverter]::ToDateTime($rp[-1].CreationTime)).ToString('s') }
    $info
}

# --- Write output ------------------------------------------------------------
$tag = if ($result.environment.elevated) { 'admin' } else { 'user' }
$file = Join-Path $OutDir ("gate-results-{0}-{1}-{2}.json" -f $result.environment.featureVersion, $tag, ([guid]::NewGuid().ToString('N').Substring(0, 6)))
$result | ConvertTo-Json -Depth 8 | Set-Content -Path $file -Encoding UTF8
Write-Host "Saved: $file"
Write-Host "No settings were changed. The file contains counts and yes/no results only - check it before sharing."
