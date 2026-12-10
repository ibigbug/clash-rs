# Executed inside the dedicated Windows ARM test VM.
param([Parameter(Mandatory)] [string] $Label)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{ arch = $env:PROCESSOR_ARCHITECTURE; os = [Environment]::OSVersion.Version.ToString(); cases = @{} }
function Invoke-TestExe($program, [string[]]$arguments) {
    # Windows PowerShell converts redirected native stderr to ErrorRecords.
    $ErrorActionPreference = 'Continue'
    $output = & $program @arguments 2>&1 | Out-String -Width 4096
    return @{ exitcode = $LASTEXITCODE; output = $output }
}
function Get-WintunDrivers {
    Get-WindowsDriver -Online | Where-Object {
        [IO.Path]::GetFileName($_.OriginalFileName) -eq 'wintun.inf'
    } | ForEach-Object Driver
}
try {
    foreach ($attempt in 1..60) {
        $vol = Get-Volume -FileSystemLabel $Label -ErrorAction SilentlyContinue
        if ($vol.DriveLetter) { break }
        Start-Sleep 2
    }
    if (!$vol.DriveLetter) { throw "Missing $Label result disk" }
    $root = "$($vol.DriveLetter):\"
    $result.run = (Get-Content -LiteralPath (Join-Path $root 'run.id') -Raw).Trim()
    if ($result.arch -ne 'ARM64') { throw "Unexpected guest architecture $($result.arch)" }
    if (Test-Path -LiteralPath (Join-Path $root 'probe.exe')) {
        $work = Join-Path $env:TEMP ("qemu-test-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $work | Out-Null
        $exe = Join-Path $work 'probe.exe'
        Copy-Item (Join-Path $root 'probe.exe') $exe
        $result.probe = (Get-FileHash $exe).Hash
        $result.drivers_before = @(Get-WintunDrivers)
        $modes = @('embedded')
        if (Test-Path (Join-Path $root 'wintun.dll')) { $modes += 'external' }
        foreach ($mode in $modes) {
            if ($mode -eq 'external') {
                Copy-Item (Join-Path $root 'wintun.dll') $work
                $result.dll = (Get-FileHash (Join-Path $work 'wintun.dll')).Hash
            }
            $result.cases[$mode] = Invoke-TestExe $exe @($mode)
            if ($mode -eq 'embedded') { $result.drivers_after = @(Get-WintunDrivers) }
        }
        $extra = Join-Path $PSScriptRoot 'extra.ps1'
        if (Test-Path -LiteralPath $extra) { & $extra $root $result }
    }
} catch {
    $result.error = $_.ToString()
} finally {
    if ($root) {
        $json = $result | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText((Join-Path $root 'result.json'), $json)
    }
    shutdown.exe /s /f /t 0
}
