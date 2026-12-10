param(
    [ValidateSet('external','embedded','embedded-first-install','clashrs-reload','both','all')] [string] $Mode = 'both',
    [string] $Guest = 'windows-x64',
    [switch] $UseBuiltProbe,
    [string] $ClashRsDir = (Join-Path $PSScriptRoot '../..')
)
$ErrorActionPreference = 'Stop'
$data = if ($env:CLASH_QEMU_DATA) { $env:CLASH_QEMU_DATA } else { $PSScriptRoot }
$env:CLASH_QEMU_DATA = [IO.Path]::GetFullPath($data)
$targetDir = if ($env:CARGO_TARGET_DIR) { [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR) } else { Join-Path $env:CLASH_QEMU_DATA 'artifacts/windows-x64/target' }
$env:CARGO_TARGET_DIR = $targetDir
$testFile = 'test_wintun.py'
[string[]] $test = switch ($Mode) {
    'all' { $testFile }
    'clashrs-reload' { "${testFile}::test_clashrs_tun_reload" }
    'both' { "${testFile}::test_wintun_tcp_udp[external]"; "${testFile}::test_wintun_tcp_udp[embedded]" }
    default { "${testFile}::test_wintun_tcp_udp[$Mode]" }
}
$testRun = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$env:PYTHONDONTWRITEBYTECODE = '1'
if ($Mode -ne 'clashrs-reload') {
    if ($UseBuiltProbe) {
        if (!(Test-Path -LiteralPath (Join-Path $targetDir 'debug/wintun-native-qa.exe') -PathType Leaf)) {
            throw 'The existing Wintun probe requested with -UseBuiltProbe is missing.'
        }
    } else {
        $manifest = Join-Path $PSScriptRoot 'probe/Cargo.toml'
        & cargo build --locked --manifest-path $manifest --target-dir $targetDir
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
    }
}
if ($Mode -in 'clashrs-reload','all') {
    $reloadExe = Join-Path $targetDir 'debug/tun_reload.exe'
    if (!$UseBuiltProbe) {
        Push-Location -LiteralPath $ClashRsDir
        try {
            $artifacts = @(& cargo test --locked -p clash-lib --no-default-features --features tun,wireguard,wind-tuic/aws-lc-rs --test tun_reload --no-run --message-format=json-render-diagnostics | ForEach-Object {
                $msg = $_ | ConvertFrom-Json
                if ($msg.reason -eq 'compiler-artifact' -and $msg.target.name -eq 'tun_reload' -and $msg.target.kind -contains 'test' -and $msg.executable) {
                    $msg.executable
                }
            })
            if ($LASTEXITCODE) { exit $LASTEXITCODE }
            if ($artifacts.Count -ne 1) { throw 'Cargo did not produce exactly one tun_reload test executable.' }
            [IO.Directory]::CreateDirectory((Split-Path $reloadExe)) | Out-Null
            $pending = "$reloadExe.$testRun.tmp"
            try {
                Copy-Item -LiteralPath $artifacts[0] -Destination $pending
                Move-Item -LiteralPath $pending -Destination $reloadExe -Force
            } finally {
                if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending }
            }
        } finally {
            Pop-Location
        }
    } elseif (!(Test-Path -LiteralPath $reloadExe -PathType Leaf)) {
        throw 'Cached tun_reload.exe missing. Run -Mode clashrs-reload once without -UseBuiltProbe.'
    }
}
$report = Join-Path $env:CLASH_QEMU_DATA "runs/$testRun-windows.xml"
& uv run --directory $PSScriptRoot --no-project --python 3.12 --with-requirements requirements.txt python -m pytest -q -s @test --guest $Guest --junitxml $report
exit $LASTEXITCODE
