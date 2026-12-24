#Run ONLY on a native Windows test host with the freshly built companion.
param([Parameter(Mandatory=$true)][string]$Exe)
$ErrorActionPreference = 'Stop'
$exePath = (Resolve-Path -LiteralPath $Exe).Path
function Invoke-Expected($address, $port, $expected) {
  $raw = & $exePath $address ([string]$port)
  $rc = $LASTEXITCODE
  if ($rc -ne 2) { throw "Observer returned unsafe code; expected 2" }
  $r = ($raw -join [Environment]::NewLine) | ConvertFrom-Json
  if ($r.evidence_kind -ne 'windows_tcp_table_observation' -or
      $r.worktree_status -ne 'unknown' -or $r.reason -ne $expected) {
    throw "Unexpected reason: $($r.reason)"
  }
  if ($r.PSObject.Properties.Name.Count -ne 5) { throw 'Unexpected report fields' }
}
# All fixture listeners are process-owned, ephemeral, receive no requests.
$listener4 = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
try {
  $listener4.Start()
  $p = $listener4.LocalEndpoint.Port
  Invoke-Expected '127.0.0.1' $p 'binding_context_observed'
  if (![Net.Sockets.Socket]::OSSupportsIPv6) { throw 'IPv6 native scope not verified' }
  $listener6 = [Net.Sockets.TcpListener]::new([Net.IPAddress]::IPv6Loopback,$p)
  try {
    $listener6.Server.DualMode = $false
    $listener6.Start()
    Invoke-Expected '127.0.0.1' $p 'binding_context_observed'
    Invoke-Expected '::1' $p 'binding_context_observed'
  } finally { $listener6.Stop() }
} finally { $listener4.Stop() }
$wildcard = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any,0)
try {
  $wildcard.Start()
  Invoke-Expected '127.0.0.1' $wildcard.LocalEndpoint.Port 'binding_ambiguous'
} finally { $wildcard.Stop() }
$raw = & $exePath 'localhost' '3000' 2>$null
if ($LASTEXITCODE -ne 2 -or $raw) { throw 'Invalid input not rejected' }
Write-Output 'native observe smoke PASS (4 listener probes + invalid input; not worktree authentication)'
