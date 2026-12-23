$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..\build'
$folder = Join-Path $root 'Agent-Raper-1.0-x64'
$archive = "$folder.zip"
cmake --install "$root\windows" --config Release --prefix "$folder"
if ($LASTEXITCODE) { throw 'Installation failed' }
$exe = Join-Path $folder 'Agent Raper.exe'
& $exe --self-test | Out-Host
if ($LASTEXITCODE) { throw 'Desktop startup failed' }
$files = @($exe, "$folder\licenses\DearImGui.txt", "$folder\licenses\MaterialSymbols.LICENSE")
$hashes = foreach ($file in $files) {
    $relative = $file.Substring($folder.Length + 1)
    "$((Get-FileHash -LiteralPath $file).Hash)  $relative"
}
$hashes | Set-Content -Encoding ascii "$folder\SHA256SUMS.txt"
Compress-Archive -LiteralPath $exe,"$folder\licenses","$folder\SHA256SUMS.txt" -DestinationPath $archive -Force
"$((Get-FileHash -LiteralPath $archive).Hash)  Agent-Raper-1.0-x64.zip" | Set-Content -Encoding ascii "$archive.sha256"
Get-Content "$archive.sha256"
