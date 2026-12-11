Revifox License & Redistribution Summary
========================================

Revifox itself is licensed under GNU GPL v3.0 only (see LICENSE in the package root).
An additional permission under GPL version 3 section 7 (see LICENSE-EXCEPTION.txt)
grants permission to convey Revifox combined with the five Microsoft native runtime
binaries bundled by a self-contained .NET 10 Windows Desktop (WPF) deployment.

Those five Microsoft files are NOT covered by GPL-3.0-only and remain subject to
Microsoft's license terms included in this folder:

1. PresentationNative_cor3.dll             -> MICROSOFT-DOTNET-LIBRARY-LICENSE.txt
2. vcruntime140_cor3.dll                   -> MICROSOFT-DOTNET-LIBRARY-LICENSE.txt
3. wpfgfx_cor3.dll                         -> MICROSOFT-DOTNET-LIBRARY-LICENSE.txt
4. Microsoft.DiaSymReader.Native.amd64.dll -> MICROSOFT-DOTNET-LIBRARY-LICENSE.txt
5. D3DCompiler_47_cor3.dll                 -> MICROSOFT-WINDOWS-SDK-LICENSE.txt

Redistribution verification notes (not legal advice):
- Per Microsoft's .NET license documentation
  (https://github.com/dotnet/core/blob/main/license-information-windows.md), these
  five binaries are redistributable as part of a self-contained .NET Windows
  application (object code only, not standalone, and not subjected to an Excluded
  License).
- Including LICENSE-EXCEPTION.txt ensures Revifox's GPL-3.0-only terms do not claim
  to re-license Microsoft's binaries.
- All other .NET runtime assemblies and NuGet dependencies are covered in
  THIRD-PARTY-NOTICES.txt.
- The Revifox logo and fox mark are excluded from GPL-3.0-only; all rights are
  reserved. A changed version needs its own name, logo and icon, and must not
  claim that BlackCore published or endorses it.
