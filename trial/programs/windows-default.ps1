# Shows the order of curves (groups) that this machine uses for TLS, and sets the default that Microsoft documents:
# https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later
# Whether the change is in force without a restart is seen in the results: the trace names the groups that a client offers.
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
$local = 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002'
function Show($when) {
    Write-Output "$when, in use: $((Get-TlsEccCurve) -join ' ')"
    Write-Output "$when, policy: $((Get-ItemProperty $policy -ErrorAction SilentlyContinue).EccCurves -join ' ')"
    Write-Output "$when, local:  $((Get-ItemProperty $local -ErrorAction SilentlyContinue).EccCurves -join ' ')"
}
Show 'before'
if ((Get-ItemProperty $policy -ErrorAction SilentlyContinue).EccCurves) { Remove-ItemProperty $policy -Name EccCurves }
foreach ($curve in 'curve25519', 'NistP256', 'NistP384') {
    Disable-TlsEccCurve -Name $curve -ErrorAction SilentlyContinue
    Enable-TlsEccCurve -Name $curve
}
Show 'after'
