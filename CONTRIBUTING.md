# Contributing to Revifox

Contributions, bug reports, and pull requests are welcome.

## Development Prerequisites

- Windows 11 x64 (build 22000 or newer)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) version `10.0.404` (pinned in `global.json`)
- PowerShell 7 (`pwsh`)

## Building and Testing

Run all commands from the root directory containing `Revifox.sln`:

```powershell
# Restore dependencies using the locked packages graph
dotnet restore Revifox.sln --locked-mode

# Build Release with warnings as errors
dotnet build Revifox.sln -c Release --no-restore -warnaserror

# Run the automated test suite (excluding live DevPc host-inspection tests)
dotnet test Revifox.sln -c Release --no-build --filter "Category!=DevPc"
```

To build a local Portable ZIP (`Revifox-1.0.1-win-x64.zip` + `SHA256SUMS.txt`):

```powershell
pwsh -NoProfile -File .\tools\packaging\build-portable.ps1 -ProductVersion 1.0.1
```

## Repository Architecture

| Path | Purpose |
|---|---|
| `src/Revifox.App` | WPF desktop application (Scan & Boost, Tweaks, Apps, Config & Updates, Undo & Proof, Settings; English & Persian RTL resources; Dark/Light themes) and the V1 runtime composition |
| `src/Revifox.Core` | Shared models, paths and runtime text keys |
| `src/Revifox.Engine.Windows` | The V1 engines: tweaks, Windows Update profiles, services, optional features, restore points, cleanup, DNS, and the persistent Undo & Proof journal |
| `src/Revifox.Windows` | Low-level Windows helpers: bounded tool runner, directory ACL guard, DLL hardening, performance counters |
| `src/Revifox.Updater` | `PortableReleaseUpdater` with SHA-256 and ECDSA P-256 (`.sig256`) verification |
| `src/Revifox.WinGet` | WinGet process wrapper, official exit-code table, search/install/uninstall/upgrade handling |
| `tests/` | Automated unit, integration, UI, and security test projects |
| `tools/packaging/` | Portable ZIP packaging script (`build-portable.ps1`) and version helpers |
| `.github/workflows/` | CI (`ci.yml`) and release/signing (`release.yml`) workflows |

## Testing Guidelines

- Keep tests deterministic and safe to run without modifying the developer's Windows installation.
- Test destructive Windows operations (AppX removal, Windows Update profile switching, repairs, bulk cleanup) inside **Windows Sandbox** rather than on a personal host.
- Ensure `dotnet build Revifox.sln -c Release -warnaserror` produces 0 warnings and 0 errors before submitting a PR.

## Licensing

By submitting a pull request, you agree that your contribution is licensed under `GPL-3.0-only` with the repository's [LICENSE-EXCEPTION.txt](LICENSE-EXCEPTION.txt). No separate CLA is required.
