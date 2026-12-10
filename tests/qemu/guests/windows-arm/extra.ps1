param($root, $result)
function Get-ReloadInterfaces {
    @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore) +
        @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore) |
        Where-Object InterfaceAlias -like 'reload-*' | ForEach-Object InterfaceAlias
}
if (Test-Path (Join-Path $root 'reload.exe')) {
    $reload = Join-Path $root 'reload.exe'
    $result.reload = (Get-FileHash $reload).Hash
    $case = 'tun_reload_restores_on_failure_and_releases_before_dns_bootstrap'
    $result.interfaces_before = @(Get-ReloadInterfaces)
    $result.cases.reload = Invoke-TestExe $reload @('--ignored', '--exact', $case, '--test-threads=1', '--color=never')
    $result.interfaces_after = @(Get-ReloadInterfaces)
}
