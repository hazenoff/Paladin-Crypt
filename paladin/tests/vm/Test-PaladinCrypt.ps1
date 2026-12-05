<#
.SYNOPSIS
    Paladin Crypt 2.8 VM test: proves the PQV1 mount path end to end before any live machine.

.DESCRIPTION
    Windows PowerShell 5.1. TEST USE ONLY, IN A DISPOSABLE VM: test passwords are passed on command lines.

    Offline cases (pqvtool only; also run by CI):
      create/info, wrong secret, pattern write/verify, header tamper + backup header, data tamper, hidden volume,
      key files (mode K, P+K), raw file I/O, every cascade x L4 round trip.
    Live cases (-ConfirmVM; elevated; test-signed driver; TESTSIGNING on):
      mount/dismount, kernel write -> pqvtool verify (kernel encryption == core), pqvtool write -> kernel read
      (kernel decryption == core), NTFS format + file hash across remount, wrong password, wrong PIM, hidden and
      outer volumes, backup header, every cascade x L4 through the driver, mode K refused cleanly, legacy
      VeraCrypt-format volume (Format /create, SHA-512/AES) still mounts.

    BinDir must hold: PaladinCrypt-x64.exe (or PaladinCrypt.exe), paladincrypt-x64.sys next to it,
    PaladinCrypt Format-x64.exe (or PaladinCrypt Format.exe), pqvtool.exe.
    Release apps pin the upstream code-signing certificate (Common/Dlgcode.c VerifyModuleSignature), so until 2.9
    re-pins it the VM bundle uses the Debug|x64 apps (no pin; same code path otherwise) with the Release driver.

    Exit code: number of FAIL results (0 = all PASS). A PASS/FAIL table is printed and written with the log.

.PARAMETER BinDir
    Folder with the binaries listed above.
.PARAMETER WorkDir
    Scratch folder for containers (created; removed at the end unless -KeepWork).
.PARAMETER DriveLetter
    Free drive letter used for mounts (default T).
.PARAMETER OfflineOnly
    Run only the pqvtool cases (no admin, no driver).
.PARAMETER ConfirmVM
    Required for live cases: confirms this is a disposable test VM.
.PARAMETER Quick
    Live cascade matrix on 3 cascades instead of all 24 combinations.
.PARAMETER KeepWork
    Keep WorkDir (containers, pattern files) for inspection.

.EXAMPLE
    .\Test-PaladinCrypt.ps1 -BinDir C:\pc-vmtest -OfflineOnly
.EXAMPLE
    .\Test-PaladinCrypt.ps1 -BinDir C:\pc-vmtest -ConfirmVM

.NOTES
    Version 0.2.8.1 (Paladin Crypt r0008, Bastion). ASCII + CRLF; sign with Paladin-Sign before use (AllSigned).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BinDir,
    [string]$WorkDir = (Join-Path $env:TEMP 'PaladinCryptTest'),
    [ValidatePattern('^[D-Zd-z]$')][string]$DriveLetter = 'T',
    [switch]$OfflineOnly,
    [switch]$ConfirmVM,
    [switch]$Quick,
    [switch]$KeepWork
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ScriptVersion = '0.2.8.1'

$DriveLetter = $DriveLetter.ToUpperInvariant()
$script:Results = New-Object System.Collections.Generic.List[object]
$script:LogFile = $null
$script:Mounted = $false
$script:PayloadHash = $null

# Test secrets (disposable VM only). Long enough that the legacy Format CLI does not warn.
$PwOuter  = 'PaladinOuterTest-2026-Bastion'
$PwHidden = 'PaladinHiddenTest-2026-Bastion'
$PwLegacy = 'PaladinLegacyTest-2026-Bastion'
$PwKey    = 'PaladinKeyFileTest-2026-Bastion'
$Pim      = '1'                                    # Argon2id 64 MiB, t=3 (pc_argon2_params)
$Cascades = @('40', '42', '41', '40,41', '40,41,42', '42,40', '42,41,40', '41,42')
$L4s      = @('none', 'threefish', 'xchacha')

# ------------------------------------------------------------------ helpers
function Write-PcLog {
    param([string]$Message)
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $line
    if ($script:LogFile) { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding ASCII }
}

function ConvertTo-ArgString {
    param([string[]]$ArgList)
    $parts = foreach ($a in $ArgList) {
        if ($a -match '"') { throw "argument with a double quote is not supported: $a" }
        if ($a -eq '' -or $a -match '\s') {
            if ($a.EndsWith('\')) { throw "quoted argument may not end with a backslash: $a" }
            '"' + $a + '"'
        } else { $a }
    }
    return ($parts -join ' ')
}

function Invoke-Native {
    # Runs a program, captures stdout/stderr without PS 5.1 NativeCommandError wrapping, waits for exit.
    param([string]$Path, [string[]]$ArgList, [int]$TimeoutSec = 900)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Path
    $psi.Arguments = ConvertTo-ArgString $ArgList
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    $timedOut = -not $p.WaitForExit($TimeoutSec * 1000)
    if ($timedOut) {
        try { $p.Kill() } catch { Write-Verbose ('kill after timeout: ' + $_.Exception.Message) }
        $p.WaitForExit()
    }
    $p.WaitForExit()
    return [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $out.Result; StdErr = $err.Result; TimedOut = $timedOut }
}

function ConvertFrom-KeyValue {
    param([string]$Text)
    $h = @{}
    foreach ($line in ($Text -split "`r?`n")) {
        foreach ($tok in ($line -split '\s+')) {
            $i = $tok.IndexOf('=')
            if ($i -gt 0) { $h[$tok.Substring(0, $i)] = $tok.Substring($i + 1) }
        }
    }
    return $h
}

function Invoke-Pqv {
    # pqvtool; -Expect is the required exit code (0 ok, 2 core/open error, 3 mismatch).
    param([string[]]$ArgList, [int]$Expect = 0)
    $r = Invoke-Native -Path $script:PqvExe -ArgList $ArgList
    $shown = ($ArgList -join ' ')
    if ($r.ExitCode -ne $Expect) {
        throw ("pqvtool {0} -> exit {1} (expected {2}) {3} {4}" -f $shown, $r.ExitCode, $Expect, $r.StdOut.Trim(), $r.StdErr.Trim())
    }
    return (ConvertFrom-KeyValue $r.StdOut)
}

function Assert-That {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Add-Result {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail)
    $script:Results.Add([pscustomobject]@{ Id = $Id; Status = $Status; Name = $Name; Detail = $Detail })
    Write-PcLog ('[{0}] {1} {2} {3}' -f $Status, $Id, $Name, $Detail)
}

function Invoke-Case {
    param([string]$Id, [string]$Name, [scriptblock]$Body)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $detail = & $Body
        if ($null -eq $detail) { $detail = '' }
        Add-Result $Id $Name 'PASS' ('{0} ({1:N1}s)' -f ([string]($detail -join ' ')), $sw.Elapsed.TotalSeconds)
    } catch {
        Add-Result $Id $Name 'FAIL' $_.Exception.Message
        if ($script:Mounted) { try { Dismount-Pc } catch { Write-PcLog "cleanup dismount failed: $($_.Exception.Message)" } }
    }
}

function New-Container {
    param([string]$Name, [string[]]$Extra)
    $path = Join-Path $WorkDir $Name
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    $null = Invoke-Pqv (@('create', $path) + $Extra)
    return $path
}

function Get-FileSha256 {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '') }
    finally { $fs.Dispose(); $sha.Dispose() }
}

# ------------------------------------------------------------------ live helpers
function Test-DrivePresent {
    $n = $DriveLetter + ':\'
    return [bool]([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.Name -eq $n })
}

function Wait-Drive {
    param([bool]$Present, [int]$Seconds = 15)
    for ($i = 0; $i -lt ($Seconds * 4); $i++) {
        if ((Test-DrivePresent) -eq $Present) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Mount-Pc {
    # Returns the Mount exit code. With -ExpectFail a successful mount is dismounted and reported by the caller.
    param([string]$File, [string]$Password, [string]$PimValue = $Pim, [switch]$Backup, [string]$Hash)
    $a = @('/v', $File, '/l', $DriveLetter, '/p', $Password, '/q', '/s', '/nowaitdlg', 'y')
    if ($PimValue) { $a += @('/pim', $PimValue) }
    if ($Hash) { $a += @('/hash', $Hash) }
    if ($Backup) { $a += @('/m', 'headerbak') }
    $r = Invoke-Native -Path $script:MountExe -ArgList $a -TimeoutSec 300
    if ($r.TimedOut) { throw 'mount timed out' }
    if ($r.ExitCode -eq 0) {
        if (-not (Wait-Drive -Present $true)) { throw "mount returned 0 but ${DriveLetter}: did not appear" }
        $script:Mounted = $true
    }
    return $r.ExitCode
}

function Dismount-Pc {
    $r = Invoke-Native -Path $script:MountExe -ArgList @('/d', $DriveLetter, '/q', '/s', '/f') -TimeoutSec 120
    $gone = Wait-Drive -Present $false
    $script:Mounted = -not $gone
    if ($r.ExitCode -ne 0 -or -not $gone) { throw ("dismount {0}: exit {1}, drive gone={2}" -f $DriveLetter, $r.ExitCode, $gone) }
}

function Wait-DriveReady {
    param([int]$Seconds = 30)
    $n = $DriveLetter + ':\'
    for ($i = 0; $i -lt ($Seconds * 4); $i++) {
        $d = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.Name -eq $n }
        if ($d -and $d.IsReady) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "${DriveLetter}: has no ready file system after $Seconds s"
}

function Assert-Mount {
    param([string]$File, [string]$Password, [string]$PimValue = $Pim, [switch]$Backup)
    $code = Mount-Pc -File $File -Password $Password -PimValue $PimValue -Backup:$Backup
    Assert-That ($code -eq 0) "mount of $File failed (exit $code)"
}

function Assert-MountRefused {
    param([string]$File, [string]$Password, [string]$PimValue = $Pim, [string]$What)
    $code = Mount-Pc -File $File -Password $Password -PimValue $PimValue
    if ($code -eq 0) { Dismount-Pc; throw "$What was MOUNTED (must be refused)" }
    Assert-That (-not (Test-DrivePresent)) "$What refused (exit $code) but ${DriveLetter}: exists"
    return "refused (exit $code)"
}

function Test-KernelRoundTrip {
    # kernel write -> core verify; core write -> kernel verify. Sizes in bytes (multiples of 4096).
    param([string]$File, [string]$Password, [int]$Seed, [long]$Length = 1MB)
    $dev = '\\.\' + $DriveLetter + ':'
    $wOff = 0; $rOff = $Length                       # adjacent ranges: kernel-written [0,L), core-written [L,2L)
    $null = Invoke-Pqv @('write-pattern', $File, '--password', $Password, '--pim', $Pim, '--seed', ($Seed + 1), '--offset', $rOff, '--length', $Length)
    Assert-Mount -File $File -Password $Password
    $null = Invoke-Pqv @('dev-verify', $dev, '--seed', ($Seed + 1), '--offset', $rOff, '--length', $Length)
    $null = Invoke-Pqv @('dev-write', $dev, '--seed', $Seed, '--offset', $wOff, '--length', $Length)
    Dismount-Pc
    $v = Invoke-Pqv @('verify-pattern', $File, '--password', $Password, '--pim', $Pim, '--seed', $Seed, '--offset', $wOff, '--length', $Length)
    Assert-That ($v['result'] -eq 'match') 'kernel-written data did not decrypt to the pattern'
    return ('which={0}' -f $v['which'])
}

# ------------------------------------------------------------------ offline cases (pqvtool)
function Invoke-OfflineSuite {
    Invoke-Case 'O01' 'pqvtool version' {
        $r = Invoke-Native -Path $script:PqvExe -ArgList @('--version')
        Assert-That ($r.ExitCode -eq 0 -and $r.StdOut -match 'pqvtool \d') "version: $($r.StdOut) $($r.StdErr)"
        $r.StdOut.Trim()
    }
    Invoke-Case 'O02' 'create + info, outer and hidden' {
        $f = New-Container 'o-hidden.pqv' @('--size', '16M', '--password', $PwOuter, '--pim', $Pim, '--hidden-size', '4M',
            '--hidden-password', $PwHidden, '--hidden-pim', $Pim, '--cascade', '42,40', '--l4', 'threefish')
        $o = Invoke-Pqv @('info', $f, '--password', $PwOuter, '--pim', $Pim)
        $h = Invoke-Pqv @('info', $f, '--password', $PwHidden, '--pim', $Pim)
        Assert-That ($o['which'] -eq 'outer' -and $h['which'] -eq 'hidden') 'outer/hidden headers'
        Assert-That ($o['cascade'] -eq '42,40,00,43') "cascade $($o['cascade'])"
        Assert-That ([long]$h['data_offset'] -eq (16MB - 128KB - 4MB)) "hidden data_offset $($h['data_offset'])"
        "outer@$($o['data_offset']) hidden@$($h['data_offset'])"
    }
    Invoke-Case 'O03' 'wrong password / wrong PIM refused' {
        $f = Join-Path $WorkDir 'o-hidden.pqv'
        $null = Invoke-Pqv @('info', $f, '--password', 'wrong-password', '--pim', $Pim) -Expect 2
        $null = Invoke-Pqv @('info', $f, '--password', $PwOuter, '--pim', '2') -Expect 2
    }
    Invoke-Case 'O04' 'pattern write/verify, other seed mismatches' {
        $f = Join-Path $WorkDir 'o-hidden.pqv'
        $null = Invoke-Pqv @('write-pattern', $f, '--password', $PwHidden, '--pim', $Pim, '--seed', '17', '--length', '1M')
        $null = Invoke-Pqv @('verify-pattern', $f, '--password', $PwHidden, '--pim', $Pim, '--seed', '17', '--length', '1M')
        $null = Invoke-Pqv @('verify-pattern', $f, '--password', $PwHidden, '--pim', $Pim, '--seed', '18', '--length', '1M') -Expect 3
    }
    Invoke-Case 'O05' 'primary header tamper -> refused, backup header opens' {
        $f = Join-Path $WorkDir 'o-hidden.pqv'
        $null = Invoke-Pqv @('tamper', $f, '--offset', '1000')
        $null = Invoke-Pqv @('info', $f, '--password', $PwOuter, '--pim', $Pim) -Expect 2
        $b = Invoke-Pqv @('info', $f, '--password', $PwOuter, '--pim', $Pim, '--backup')
        Assert-That ($b['which'] -eq 'outer') 'backup header'
        $h = Invoke-Pqv @('info', $f, '--password', $PwHidden, '--pim', $Pim)
        Assert-That ($h['which'] -eq 'hidden') 'hidden header unaffected'
    }
    Invoke-Case 'O06' 'data tamper detected by verify-pattern' {
        $f = Join-Path $WorkDir 'o-hidden.pqv'
        $h = Invoke-Pqv @('info', $f, '--password', $PwHidden, '--pim', $Pim)
        $null = Invoke-Pqv @('tamper', $f, '--offset', ([long]$h['data_offset'] + 700))
        $m = Invoke-Pqv @('verify-pattern', $f, '--password', $PwHidden, '--pim', $Pim, '--seed', '17', '--length', '1M') -Expect 3
        "first bad byte at $($m['offset'])"
    }
    Invoke-Case 'O07' 'key files: mode K and P+K' {
        $priv = Join-Path $WorkDir 'k.pqk'; $pub = Join-Path $WorkDir 'k-pub.pqk'
        foreach ($x in @($priv, $pub)) { if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Force } }
        $null = Invoke-Pqv @('keygen', '--out-private', $priv, '--out-public', $pub, '--key-password', $PwKey, '--key-pim', $Pim)
        Assert-That ((Get-Item -LiteralPath $priv).Length -eq 19562 -and (Get-Item -LiteralPath $pub).Length -eq 8901) 'key file sizes'
        $k = New-Container 'o-k.pqv' @('--size', '4M', '--recipient', $pub, '--fill', 'quick')
        $i = Invoke-Pqv @('info', $k, '--key', $priv, '--key-password', $PwKey)
        Assert-That ($i['flags'] -eq '0x10') "mode K flags $($i['flags'])"
        $null = Invoke-Pqv @('info', $k, '--key', $priv, '--key-password', 'wrong') -Expect 2
        $pk = New-Container 'o-pk.pqv' @('--size', '4M', '--recipient', $pub, '--password', $PwOuter, '--pim', $Pim, '--fill', 'quick')
        $i = Invoke-Pqv @('info', $pk, '--key', $priv, '--key-password', $PwKey, '--password', $PwOuter, '--pim', $Pim)
        Assert-That ($i['flags'] -eq '0x2') "mode P+K flags $($i['flags'])"
        $null = Invoke-Pqv @('info', $pk, '--password', $PwOuter, '--pim', $Pim) -Expect 2
        $null = Invoke-Pqv @('info', $pk, '--key', $priv, '--key-password', $PwKey) -Expect 2
    }
    Invoke-Case 'O08' 'raw file dev-write/dev-verify' {
        $img = Join-Path $WorkDir 'raw.img'
        $fs = [System.IO.File]::Create($img)
        try { $fs.SetLength(4MB) } finally { $fs.Dispose() }
        $null = Invoke-Pqv @('dev-write', $img, '--seed', '5', '--offset', '64K', '--length', '1M')
        $null = Invoke-Pqv @('dev-verify', $img, '--seed', '5', '--offset', '64K', '--length', '1M')
        $null = Invoke-Pqv @('tamper', $img, '--offset', '70000')
        $m = Invoke-Pqv @('dev-verify', $img, '--seed', '5', '--offset', '64K', '--length', '1M') -Expect 3
        Assert-That ($m['offset'] -eq '70000') "mismatch offset $($m['offset'])"
    }
    Invoke-Case 'O09' 'every cascade x L4 (24) round trip' {
        $n = 0
        foreach ($c in $Cascades) {
            foreach ($l4 in $L4s) {
                $f = New-Container 'o-matrix.pqv' @('--size', '1M', '--password', $PwOuter, '--pim', $Pim, '--cascade', $c, '--l4', $l4, '--fill', 'quick', '--force')
                $null = Invoke-Pqv @('write-pattern', $f, '--password', $PwOuter, '--pim', $Pim, '--seed', '9', '--length', '64K')
                $null = Invoke-Pqv @('verify-pattern', $f, '--password', $PwOuter, '--pim', $Pim, '--seed', '9', '--length', '64K')
                $n++
            }
        }
        "$n combinations"
    }
    Invoke-Case 'O10' 'encrypted fill and refusals' {
        $f = New-Container 'o-fill.pqv' @('--size', '4M', '--password', $PwOuter, '--pim', $Pim, '--cascade', '40,41,42', '--l4', 'xchacha')
        $null = Invoke-Pqv @('create', $f, '--size', '4M', '--password', $PwOuter) -Expect 4                 # exists
        $null = Invoke-Pqv @('create', (Join-Path $WorkDir 'x.pqv'), '--size', '4M', '--password', 'p', '--cascade', '43') -Expect 1
        $null = Invoke-Pqv @('write-pattern', $f, '--password', $PwOuter, '--pim', $Pim, '--seed', '1', '--offset', '100') -Expect 1
    }
}

# ------------------------------------------------------------------ live cases (driver)
function Invoke-LiveSuite {
    Invoke-Case 'L01' 'mount + dismount (mode P, AES, encrypted fill)' {
        $f = New-Container 'l-main.pqv' @('--size', '64M', '--password', $PwOuter, '--pim', $Pim)
        Assert-Mount -File $f -Password $PwOuter
        Dismount-Pc
    }
    Invoke-Case 'L02' 'kernel encrypt/decrypt == core (AES)' {
        Test-KernelRoundTrip -File (Join-Path $WorkDir 'l-main.pqv') -Password $PwOuter -Seed 100 -Length 4MB
    }
    Invoke-Case 'L03' 'NTFS format, file hash survives remount' {
        $f = Join-Path $WorkDir 'l-main.pqv'
        Assert-Mount -File $f -Password $PwOuter
        $fmt = Invoke-Native -Path $env:ComSpec -ArgList @('/c', "echo Y| format ${DriveLetter}: /FS:NTFS /Q /V:PCTEST /Y") -TimeoutSec 300
        Assert-That ($fmt.ExitCode -eq 0) ("format exit {0}: {1}" -f $fmt.ExitCode, $fmt.StdOut.Trim())
        $src = Join-Path $WorkDir 'payload.bin'
        $bytes = New-Object byte[] (8MB)
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        [System.IO.File]::WriteAllBytes($src, $bytes)
        $dst = $DriveLetter + ':\payload.bin'
        Wait-DriveReady
        Copy-Item -LiteralPath $src -Destination $dst
        $script:PayloadHash = Get-FileSha256 $src
        Dismount-Pc
        Assert-Mount -File $f -Password $PwOuter
        Wait-DriveReady
        $h2 = Get-FileSha256 $dst
        Dismount-Pc
        Assert-That ($script:PayloadHash -eq $h2) "hash after remount $h2 != $($script:PayloadHash)"
        "sha256 $h2"
    }
    Invoke-Case 'L04' 'wrong password refused' {
        Assert-MountRefused -File (Join-Path $WorkDir 'l-main.pqv') -Password 'Wrong-Password-2026' -What 'wrong password'
    }
    Invoke-Case 'L05' 'wrong PIM refused' {
        Assert-MountRefused -File (Join-Path $WorkDir 'l-main.pqv') -Password $PwOuter -PimValue '2' -What 'wrong PIM'
    }
    Invoke-Case 'L06' 'hidden volume via driver (Serpent-AES + Threefish)' {
        $f = New-Container 'l-hidden.pqv' @('--size', '32M', '--password', $PwOuter, '--pim', $Pim, '--hidden-size', '8M',
            '--hidden-password', $PwHidden, '--hidden-pim', $Pim, '--cascade', '42,40', '--l4', 'threefish', '--fill', 'quick')
        $d = Test-KernelRoundTrip -File $f -Password $PwHidden -Seed 200 -Length 1MB
        Assert-That ($d -eq 'which=hidden') "opened $d"
        $o = Test-KernelRoundTrip -File $f -Password $PwOuter -Seed 300 -Length 1MB
        Assert-That ($o -eq 'which=outer') "opened $o"
        "$d / $o"
    }
    Invoke-Case 'L07' 'damaged primary header: refused, /m headerbak mounts' {
        $f = Join-Path $WorkDir 'l-main.pqv'
        $null = Invoke-Pqv @('tamper', $f, '--offset', '1000')
        $r = Assert-MountRefused -File $f -Password $PwOuter -What 'damaged primary header'
        Assert-That ($null -ne $script:PayloadHash) 'needs L03 (NTFS payload)'
        Assert-Mount -File $f -Password $PwOuter -Backup
        Wait-DriveReady
        $h = Get-FileSha256 ($DriveLetter + ':\payload.bin')
        Dismount-Pc
        Assert-That ($h -eq $script:PayloadHash) "payload hash via backup header $h"
        "primary $r; backup header mounted, NTFS payload intact"
    }
    Invoke-Case 'L08' 'every cascade x L4 through the driver' {
        $combos = New-Object System.Collections.Generic.List[object]
        if ($Quick) {
            $combos.Add(@('42,41,40', 'threefish')); $combos.Add(@('40,41', 'xchacha')); $combos.Add(@('41', 'none'))
        } else {
            foreach ($c in $Cascades) { foreach ($l4 in $L4s) { $combos.Add(@($c, $l4)) } }
        }
        $seed = 1000; $bad = @()
        foreach ($x in $combos) {
            $f = New-Container 'l-matrix.pqv' @('--size', '8M', '--password', $PwOuter, '--pim', $Pim, '--cascade', $x[0], '--l4', $x[1], '--fill', 'quick', '--force')
            try { $null = Test-KernelRoundTrip -File $f -Password $PwOuter -Seed $seed -Length 1MB }
            catch { $bad += ('{0}/{1}: {2}' -f $x[0], $x[1], $_.Exception.Message); if ($script:Mounted) { Dismount-Pc } }
            $seed += 10
        }
        Assert-That ($bad.Count -eq 0) ($bad -join '; ')
        "$($combos.Count) combinations"
    }
    Invoke-Case 'L09' 'mode K container refused cleanly (no key-file mount UI yet)' {
        $pub = Join-Path $WorkDir 'k-pub.pqk'
        Assert-That (Test-Path -LiteralPath $pub) 'needs O07 public key'
        $f = New-Container 'l-k.pqv' @('--size', '4M', '--recipient', $pub, '--fill', 'quick')
        Assert-MountRefused -File $f -Password $PwOuter -What 'mode K container'
    }
    Invoke-Case 'L10' 'legacy VeraCrypt volume (Format /create, SHA-512/AES) still mounts' {
        $f = Join-Path $WorkDir 'legacy.hc'
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
        $r = Invoke-Native -Path $script:FormatExe -ArgList @('/create', $f, '/size', '32M', '/password', $PwLegacy, '/hash', 'sha512',
            '/encryption', 'AES', '/filesystem', 'NTFS', '/silent', '/force') -TimeoutSec 600
        Assert-That ($r.ExitCode -eq 0 -and (Test-Path -LiteralPath $f)) "Format /create exit $($r.ExitCode)"
        $code = Mount-Pc -File $f -Password $PwLegacy -PimValue '' -Hash 'sha512'
        Assert-That ($code -eq 0) "legacy mount exit $code"
        Wait-DriveReady
        Set-Content -LiteralPath ($DriveLetter + ':\legacy.txt') -Value 'legacy ok' -Encoding ASCII
        $t = Get-Content -LiteralPath ($DriveLetter + ':\legacy.txt')
        Dismount-Pc
        Assert-That ($t -eq 'legacy ok') "read back '$t'"
    }
}

# ------------------------------------------------------------------ main
$exit = 1
try {
    if (-not (Test-Path -LiteralPath $WorkDir)) { $null = New-Item -ItemType Directory -Path $WorkDir }
    $WorkDir = (Resolve-Path -LiteralPath $WorkDir).ProviderPath
    $script:LogFile = Join-Path $WorkDir ('Test-PaladinCrypt-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Write-PcLog "Test-PaladinCrypt $ScriptVersion  BinDir=$BinDir  WorkDir=$WorkDir  Drive=${DriveLetter}:  OfflineOnly=$OfflineOnly"

    $BinDir = (Resolve-Path -LiteralPath $BinDir).ProviderPath
    $script:PqvExe = Join-Path $BinDir 'pqvtool.exe'
    if (-not (Test-Path -LiteralPath $script:PqvExe)) { throw "pqvtool.exe not found in $BinDir" }

    if (-not $OfflineOnly) {
        if (-not $ConfirmVM) { throw 'live cases change drivers and mount volumes: run only in a disposable VM and pass -ConfirmVM (or use -OfflineOnly)' }
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if (-not (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'live cases need an elevated PowerShell'
        }
        $script:MountExe = @('PaladinCrypt-x64.exe', 'PaladinCrypt.exe') | ForEach-Object { Join-Path $BinDir $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        $script:FormatExe = @('PaladinCrypt Format-x64.exe', 'PaladinCrypt Format.exe') | ForEach-Object { Join-Path $BinDir $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (-not $script:MountExe) { throw "PaladinCrypt-x64.exe / PaladinCrypt.exe not found in $BinDir" }
        if (-not $script:FormatExe) { throw "PaladinCrypt Format-x64.exe / PaladinCrypt Format.exe not found in $BinDir" }
        $sys = Join-Path $BinDir 'paladincrypt-x64.sys'
        if (-not (Test-Path -LiteralPath $sys)) { throw "paladincrypt-x64.sys must be next to the Mount app (portable driver load)" }
        $sig = Get-AuthenticodeSignature -LiteralPath $sys
        if ($null -eq $sig.SignerCertificate) { throw 'paladincrypt-x64.sys is not signed: 64-bit Windows loads only signed (test-signed with TESTSIGNING) drivers' }
        Write-PcLog ("driver signer: {0} (status {1})" -f $sig.SignerCertificate.Subject, $sig.Status)
        $opts = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions -ErrorAction SilentlyContinue)
        if ($null -eq $opts -or $opts.SystemStartOptions -notmatch 'TESTSIGNING') {
            Write-PcLog 'WARNING: TESTSIGNING not seen in SystemStartOptions; a test-signed driver will not load (bcdedit /set testsigning on, Secure Boot off, reboot)'
        }
        if (Test-DrivePresent) { throw "drive ${DriveLetter}: is in use; pick a free -DriveLetter" }
        if ($WorkDir.StartsWith($DriveLetter + ':', [System.StringComparison]::OrdinalIgnoreCase)) { throw 'WorkDir may not be on the test drive' }
    }

    Invoke-OfflineSuite
    if (-not $OfflineOnly) { Invoke-LiveSuite }

    $fails = @($script:Results | Where-Object { $_.Status -ne 'PASS' }).Count
    $exit = [Math]::Min($fails, 99)
} catch {
    Write-PcLog ('ABORT: {0}' -f $_.Exception.Message)
    Add-Result 'X00' 'setup' 'FAIL' $_.Exception.Message
    $exit = 99
} finally {
    if ($script:Mounted) { try { Dismount-Pc } catch { Write-PcLog "final dismount failed: $($_.Exception.Message)" } }
    $table = $script:Results | Format-Table -AutoSize Id, Status, Name, Detail | Out-String -Width 220
    Write-Host $table
    if ($script:LogFile) {
        Add-Content -LiteralPath $script:LogFile -Value $table -Encoding ASCII
        $csv = [System.IO.Path]::ChangeExtension($script:LogFile, '.csv')
        $script:Results | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding ASCII
        Write-Host "log: $($script:LogFile)"
    }
    $pass = @($script:Results | Where-Object { $_.Status -eq 'PASS' }).Count
    Write-Host ("RESULT: {0} PASS, {1} FAIL" -f $pass, ($script:Results.Count - $pass))
    if (-not $KeepWork -and $script:LogFile) {
        Get-ChildItem -LiteralPath $WorkDir -File | Where-Object { $_.Extension -notin @('.log', '.csv') } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}
exit $exit
