<#
.SYNOPSIS
  Launches the real Revifox.App.exe and dumps what a screen reader sees: the UI Automation control tree of its window.
.DESCRIPTION
  Evidence for the screen-reader check. Uses the same Windows UI Automation client API that Narrator, NVDA and JAWS build on; it does not drive
  Narrator itself. For every element in the control view it prints control type, name, automation id and whether it takes keyboard focus, then a
  summary: how many focusable elements have no name, and how many headings / buttons / edits / lists exist. No input is sent; the process is closed at the end.
  Reads only the window it started. Writes only the optional -Out file.
.EXAMPLE
  .\dump-uia.ps1 -Exe <publish>\Revifox.App.exe -Arguments "--fixture=finding --screen=review" -Out review.txt
#>
param([string]$Exe, [string]$Arguments = '', [string]$Out, [int]$MaxDepth = 14)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Exe -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { [Console]::Error.WriteLine('Usage: dump-uia.ps1 -Exe <Revifox.App.exe> [-Arguments ...] [-Out file]'); exit 1 }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path -LiteralPath $Exe).Path
$psi.Arguments = $Arguments
$psi.UseShellExecute = $false
$p = [System.Diagnostics.Process]::Start($psi)
$lines = New-Object System.Collections.Generic.List[string]
try {
    for ($i = 0; $i -lt 100 -and $p.MainWindowHandle -eq [IntPtr]::Zero; $i++) { Start-Sleep -Milliseconds 100; $p.Refresh() }
    if ($p.MainWindowHandle -eq [IntPtr]::Zero) { throw 'The window did not appear.' }
    Start-Sleep -Milliseconds 2500
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    $stats = @{ Elements = 0; FocusableUnnamed = 0; Focusable = 0; Headings = 0; Buttons = 0; Edits = 0; Lists = 0; CheckBoxes = 0; RadioButtons = 0 }
    function Walk($el, [int]$depth) {
        $c = $el.Current
        $type = $c.ControlType.ProgrammaticName -replace '^ControlType\.', ''
        $stats.Elements++
        if ($c.IsKeyboardFocusable) { $stats.Focusable++; if ([string]::IsNullOrWhiteSpace($c.Name)) { $stats.FocusableUnnamed++ } }
        switch ($type) { 'Button' { $stats.Buttons++ } 'Edit' { $stats.Edits++ } 'List' { $stats.Lists++ } 'CheckBox' { $stats.CheckBoxes++ } 'RadioButton' { $stats.RadioButtons++ } }
        try { if ($el.GetCurrentPropertyValue([System.Windows.Automation.AutomationElement]::HeadingLevelProperty) -ne 0 -and $null -ne $el.GetCurrentPropertyValue([System.Windows.Automation.AutomationElement]::HeadingLevelProperty)) { $stats.Headings++ } } catch { }
        $name = if ($c.Name.Length -gt 90) { $c.Name.Substring(0, 90) + '...' } else { $c.Name }
        $focus = if ($c.IsKeyboardFocusable) { ' [focusable]' } else { '' }
        $id = if ($c.AutomationId) { " id=$($c.AutomationId)" } else { '' }
        $lines.Add(('{0}{1} "{2}"{3}{4}' -f (' ' * ($depth * 2)), $type, $name, $id, $focus))
        if ($depth -ge $MaxDepth) { return }
        $child = $walker.GetFirstChild($el)
        while ($null -ne $child) { Walk $child ($depth + 1); $child = $walker.GetNextSibling($child) }
    }
    Walk $root 0
    $lines.Add('')
    $lines.Add(("SUMMARY elements={0} focusable={1} focusableWithoutName={2} headings={3} buttons={4} checkBoxes={5} radioButtons={6} edits={7} lists={8}" -f $stats.Elements, $stats.Focusable, $stats.FocusableUnnamed, $stats.Headings, $stats.Buttons, $stats.CheckBoxes, $stats.RadioButtons, $stats.Edits, $stats.Lists))
} finally {
    if (-not $p.HasExited) { [void]$p.CloseMainWindow(); if (-not $p.WaitForExit(5000)) { $p.Kill() } }
    $p.Dispose()
    if ($Out -and $lines.Count -gt 0) { Set-Content -LiteralPath $Out -Value $lines -Encoding UTF8 }
}
$lines | Select-Object -Last 1
