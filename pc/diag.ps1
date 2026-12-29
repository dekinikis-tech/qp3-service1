$ErrorActionPreference = 'Continue'
$dir = $PSScriptRoot
if (-not $dir) { $dir = '.' }
$out = Join-Path $dir 'diag-result.txt'
function Log($s) { $s | Tee-Object -FilePath $out -Append }
'' | Set-Content -Path $out -Encoding UTF8
Log ('=== QP3 PC diag ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log ('Computer: ' + $env:COMPUTERNAME + '  User: ' + $env:USERNAME)
try {
  $pc = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  Log ('WindowsProxy Enable=' + $pc.ProxyEnable + ' Server=' + $pc.ProxyServer)
} catch { Log 'WindowsProxy: ?' }

Log ''
Log '--- DNS (system resolver)'
foreach ($h in @('www.youtube.com','youtube.com','i.ytimg.com','googlevideo.com','example.com')) {
  try {
    $ips = @(Resolve-DnsName $h -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
    Log ('DNS ' + $h + ' -> ' + ($ips -join ','))
  } catch { Log ('DNS ' + $h + ' -> ERROR') }
}

function CurlTest($label, $proxyArgs, $url, $maxsec) {
  $fmt = '%{http_code} time=%{time_total}s'
  $res = & curl.exe -s -o NUL -w $fmt @proxyArgs $url --max-time $maxsec 2>$null
  Log ('  ' + $label + ' curl_exit=' + $LASTEXITCODE + ' ' + $res)
}

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
  Log 'curl.exe NOT FOUND - cannot continue'
  Start-Process notepad.exe $out
  return
}

Log ''
Log '--- DIRECT (no proxy)'
CurlTest 'http://example.com/       ' @() 'http://example.com/' 8
CurlTest 'https://www.youtube.com/  ' @() 'https://www.youtube.com/' 12

$exe = Join-Path $dir 'byedpi.exe'
$YT = '":youtube.com youtu.be ytimg.com googlevideo.com ggpht.com suggestqueries.google.com"'
$base = @('--ip','127.0.0.1','--port','18080','--http-connect','--hosts',$YT)
$tail = @('--tlsrec','1+s','--auto','n')
$profiles = @(
  @{ Name='P1 phone-oob (youtube.bat set)'; Args = ($base + @('--oob','1','--tlsrec','-5+se','--auto','n') + $tail) },
  @{ Name='P2 tlsrec only (no oob)        '; Args = ($base + @('--tlsrec','-5+se','--auto','n') + $tail) },
  @{ Name='P3 auto cascade (youtube-auto) '; Args = ($base + @('--oob','1','--tlsrec','-5+se','--auto','t','--hosts',$YT,'--split','1+s','--disorder','3+s','--auto','t','--hosts',$YT,'--disorder','1','--fake','-1','--auto','t') + $tail) },
  @{ Name='P4 split+disorder (alt set)    '; Args = ($base + @('--split','1+s','--disorder','3+s','--auto','n') + $tail) },
  @{ Name='P5 disorder+fake               '; Args = ($base + @('--disorder','1','--fake','-1','--auto','n') + $tail) }
)

$altArgs = $null
foreach ($prof in $profiles) {
  Log ''
  Log ('--- PROFILE ' + $prof.Name)
  $p = Start-Process -FilePath $exe -ArgumentList $prof.Args -PassThru -WindowStyle Hidden
  Start-Sleep -Seconds 1
  if ($p.HasExited) {
    Log ('  byedpi exited immediately, exitcode=' + $p.ExitCode)
    continue
  }
  if ($prof.Name -like 'P4*') { $altArgs = $prof.Args }
  CurlTest 'viaHTTP example.com   ' @('-x','http://127.0.0.1:18080') 'http://example.com/' 8
  CurlTest 'viaHTTP youtube.com   ' @('-x','http://127.0.0.1:18080') 'https://www.youtube.com/' 15
  try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch {}
  Start-Sleep -Milliseconds 600
}

if ($altArgs) {
  Log ''
  Log '--- PROFILE P4 alt via SOCKS5'
  $p = Start-Process -FilePath $exe -ArgumentList $altArgs -PassThru -WindowStyle Hidden
  Start-Sleep -Seconds 1
  if ($p.HasExited) {
    Log '  byedpi exited immediately'
  } else {
    CurlTest 'viaSOCKS youtube.com  ' @('-x','socks5://127.0.0.1:18080') 'https://www.youtube.com/' 15
    try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch {}
  }
}

Log ''
Log 'Legend curl_exit: 0=got HTTP answer, 7=cannot connect, 28=timeout/hang, 35=TLS error, 52=empty reply, 56=reset (DPI RST)'
Log '=== DONE ==='
Start-Process notepad.exe $out
