$ErrorActionPreference = 'Stop'
$raw = [System.IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'inputs.enc'))
if ([System.Text.Encoding]::ASCII.GetString($raw, 0, 8) -ne 'MSUR48E1') { throw 'Encrypted input frame changed.' }
$key = [Convert]::FromBase64String($env:MAPLESU_INPUT_KEY.Trim())
if ($key.Length -ne 32 -or $raw.Length -le 36) { throw 'Encrypted input parameters changed.' }
$nonce = $raw[8..19]
$tag = $raw[20..35]
$cipher = $raw[36..($raw.Length-1)]
$plain = [byte[]]::new($cipher.Length)
$aes = [System.Security.Cryptography.AesGcm]::new($key, 16)
try { $aes.Decrypt($nonce, $cipher, $tag, $plain, [System.Text.Encoding]::UTF8.GetBytes('MapleSU init_boot acceptance r48')) } finally { $aes.Dispose() }
$destination = Join-Path $env:RUNNER_TEMP 'r48-private-inputs'
if (Test-Path -LiteralPath $destination) { throw 'Original private input workspace already exists.' }
New-Item -ItemType Directory -Path $destination | Out-Null
$stream = [System.IO.MemoryStream]::new($plain, $false)
$zip = [System.IO.Compression.ZipArchive]::new($stream, [System.IO.Compression.ZipArchiveMode]::Read)
$expected = @{
    'input-clean-b.img'='863bfefbc7a9afaf2dec4042431086b4d4fa4f83ff3d09be4d6c166ac706acec';
    'current-before-a.img'='4e75b25cbb435e2a2de5c2ab913b019647a146ae65210d42a6402aadbdd67ac0'
}
try {
    if ($zip.Entries.Count -ne 2) { throw 'Private fixture member count changed.' }
    foreach ($entry in $zip.Entries) {
        if (-not $expected.ContainsKey($entry.FullName) -or $entry.Length -ne 8388608) { throw 'Private fixture member changed.' }
        $path = Join-Path $destination $entry.FullName
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $path, $false)
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected[$entry.FullName]) { throw 'Private image digest changed.' }
    }
} finally { $zip.Dispose(); $stream.Dispose() }
"MAPLESU_PRIVATE_INPUTS=$destination" >> $env:GITHUB_ENV
Write-Output 'Private input images authenticated and verified; no SDK or physical device operation.'
