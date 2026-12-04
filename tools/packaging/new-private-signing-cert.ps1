<#
.SYNOPSIS
  Makes a self-signed code-signing certificate for a PRIVATE release: a password-protected PFX, its password file and the public .cer, in -OutDir.
.DESCRIPTION
  Nothing is added to any Windows certificate store. -OutDir must be outside every Git working tree; whoever holds it can sign as you.
  The certificate is not a CA (it cannot issue other certificates) and is limited to code signing.
  Existing files are never overwritten. Pin the printed SHA-256 in EngineHostTrustConfig.ProductionPublisherThumbprints.
#>
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$Subject = 'CN=Revifox Private Release',
    [ValidateRange(1, 5)][int]$Years = 3
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
for ($d = $OutDir; $d; $d = Split-Path -Parent $d) {
    if (Test-Path -LiteralPath (Join-Path $d '.git')) { throw "Refusing to write a private key inside a Git working tree: $d" }
}
$pfx = Join-Path $OutDir 'revifox-signing.pfx'
$passwordFile = "$pfx.password"
$cer = Join-Path $OutDir 'revifox-private-release.cer'
foreach ($f in $pfx, $passwordFile, $cer) { if (Test-Path -LiteralPath $f) { throw "Already exists, not overwritten: $f" } }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$ns = 'System.Security.Cryptography.X509Certificates'
$rsa = [System.Security.Cryptography.RSA]::Create(3072)
$request = New-Object "$ns.CertificateRequest" -ArgumentList $Subject, $rsa, ([System.Security.Cryptography.HashAlgorithmName]::SHA256), ([System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$request.CertificateExtensions.Add((New-Object "$ns.X509BasicConstraintsExtension" -ArgumentList $false, $false, 0, $true))
$request.CertificateExtensions.Add((New-Object "$ns.X509KeyUsageExtension" -ArgumentList ([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature), $true))
$usages = New-Object System.Security.Cryptography.OidCollection
$null = $usages.Add((New-Object System.Security.Cryptography.Oid -ArgumentList '1.3.6.1.5.5.7.3.3'))
$request.CertificateExtensions.Add((New-Object "$ns.X509EnhancedKeyUsageExtension" -ArgumentList $usages, $true))
$request.CertificateExtensions.Add((New-Object "$ns.X509SubjectKeyIdentifierExtension" -ArgumentList $request.PublicKey, $false))

$now = [DateTimeOffset]::UtcNow
$cert = $request.CreateSelfSigned($now.AddDays(-1), $now.AddYears($Years))
$password = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
[IO.File]::WriteAllBytes($pfx, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
[IO.File]::WriteAllText($passwordFile, $password)
[IO.File]::WriteAllBytes($cer, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))

Write-Host "Private key  : $pfx (keep this folder private and backed up)"
Write-Host "Public cert  : $cer"
Write-Host "Expires      : $($cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z"
Write-Host "SHA-256 pin  : $($cert.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256))"
