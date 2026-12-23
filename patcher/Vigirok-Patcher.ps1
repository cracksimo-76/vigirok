#Requires -Version 5.1
<#
.SYNOPSIS
  Pilote local Windows 11. Scan par défaut; installation uniquement sur autorisation explicite.
  Aucun lien CVE n'est téléchargé ou exécuté. Utilise la source WUA configurée par l'administrateur.
#>
[CmdletBinding()]
param(
    [ValidateSet('Scan','Plan','Apply','Verify','SelfTest')][string]$Mode = 'Scan',
    [Guid]$UpdateId = [Guid]::Empty,
    [int]$Revision = 0,
    [string]$TargetComputer = '',
    [string]$ChangeTicket = '',
    [string]$WindowStartUtc = '',
    [string]$WindowEndUtc = '',
    [string]$JournalPath = '',
    [switch]$ExecuteApprovedPlan,
    [switch]$RecoveryConfirmed,
    [switch]$AcceptEula
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$SecurityCategory = '0fa1201d-4330-4fa8-8ae9-b877473b6441'

function Test-Window([string]$Start, [string]$End, [DateTimeOffset]$Now) {
    # Exact UTC timestamps, no timezone ambiguity.
    if ($Start -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$' -or $End -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { throw 'Fenetre UTC obligatoire (AAAA-MM-JJTHH:mm:ssZ).' }
    $s = [DateTimeOffset]::ParseExact($Start,"yyyy-MM-dd'T'HH:mm:ss'Z'",[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
    $e = [DateTimeOffset]::ParseExact($End,"yyyy-MM-dd'T'HH:mm:ss'Z'",[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
    if ($e -le $s -or ($e-$s).TotalHours -gt 8) { throw 'Fenetre invalide (maximum 8 h).' }
    if ($Now -lt $s -or $Now.AddMinutes(30) -gt $e) { throw 'Hors fenetre ou moins de 30 minutes restantes.' }
}
function Assert-Approval([bool]$Execute,[bool]$Recovery,[string]$Target,[string]$Local,[string]$Ticket,[Guid]$Id,[int]$Rev) {
    if (!$Execute -or !$Recovery -or [string]::IsNullOrWhiteSpace($Target) -or $Target -ne $Local) { throw 'Autorisation, cible locale exacte et plan de reprise confirmes requis.' }
    if ($Ticket -notmatch '^[A-Za-z0-9._-]{3,80}$' -or $Id -eq [Guid]::Empty -or $Rev -lt 1) { throw 'Ticket, identifiant et revision approuves requis.' }
}
function Get-Blockers($Row,[bool]$AllowEula) {
    if (!$Row.Security -or $Row.Type -ne 1 -or $Row.Hidden -or $Row.Installed -or $Row.Beta -or $Row.Optional) { 'Classification ou statut non admis' }
    if ($Row.CanRequestUserInput) { 'Interaction requise' }
    if (!$Row.EulaAccepted -and !$AllowEula) { 'Licence non acceptee' }
    if ($Row.Revision -lt 1 -or $Row.Id -eq [Guid]::Empty) { 'Identite ou revision invalide' }
}
function Assert-Result([int]$Code,[int]$HResult,[int]$ItemCode,[int]$ItemHResult,[string]$Step) {
    if ($Code -ne 2 -or $ItemCode -ne 2 -or $HResult -ne 0 -or $ItemHResult -ne 0) { throw "$Step : resultat non integralement reussi (code $Code / $ItemCode, HRESULT $HResult / $ItemHResult)." }
}
function Assert-Workstation([int]$ProductType,[int]$Build) {
    # Windows client only. Windows Server deliberately blocked in this pilot.
    if ($ProductType -ne 1 -or $Build -lt 22000) { throw 'Pilote limite aux postes Windows 11 ; serveurs exclus.' }
}
function Invoke-SelfTest {
    $now = [DateTimeOffset]::Parse('2026-01-01T12:00:00Z')
    $id = [Guid]'12345678-1234-1234-1234-123456789abc'
    $row = [pscustomobject]@{Security=$true;Type=1;Hidden=$false;Installed=$false;Beta=$false;Optional=$false;CanRequestUserInput=$false;EulaAccepted=$true;Revision=4;Id=$id}
    function Expect-Block([scriptblock]$Action) {
        $blocked = $false
        try { & $Action } catch { $blocked = $true }
        if (!$blocked) { throw 'Autotest: action non bloquee.' }
    }
    Assert-Workstation 1 26100
    Expect-Block { Assert-Workstation 3 26100 }
    Expect-Block { Assert-Workstation 1 19045 }
    Test-Window '2026-01-01T11:00:00Z' '2026-01-01T14:00:00Z' $now
    Expect-Block { Test-Window '2026-01-01T11:00:00Z' '2026-01-01T12:20:00Z' $now }
    Expect-Block { Test-Window '2026-01-01T13:00:00Z' '2026-01-01T14:00:00Z' $now }
    Expect-Block { Test-Window '2026-01-01T00:00:00Z' '2026-01-02T00:00:00Z' $now }
    Assert-Approval $true $true 'LAB' 'LAB' 'CHG-123' $id 4
    Expect-Block { Assert-Approval $false $true 'LAB' 'LAB' 'CHG-123' $id 4 }
    Expect-Block { Assert-Approval $true $true 'OTHER' 'LAB' 'CHG-123' $id 4 }
    Expect-Block { Assert-Approval $true $false 'LAB' 'LAB' 'CHG-123' $id 4 }
    if (@(Get-Blockers $row $false).Count -ne 0) { throw 'Autotest: candidat valide bloque.' }
    $row.Optional=$true
    if (@(Get-Blockers $row $false).Count -eq 0) { throw 'Autotest: mise a jour facultative admise.' }
    $row.Optional=$false; $row.EulaAccepted=$false
    if (@(Get-Blockers $row $false).Count -eq 0 -or @(Get-Blockers $row $true).Count -ne 0) { throw 'Autotest: garde EULA incorrecte.' }
    $row.Security=$false
    if (@(Get-Blockers $row $true).Count -eq 0) { throw 'Autotest: classification incorrecte.' }
    Assert-Result 2 0 2 0 'Test'
    Expect-Block { Assert-Result 3 0 2 0 'Test' }
    Expect-Block { Assert-Result 2 0 2 -1 'Test' }
    Write-Output 'Autotests patcher OK (aucune operation WUA).'
}
if ($Mode -eq 'SelfTest') { Invoke-SelfTest; return }
if ($env:OS -ne 'Windows_NT') { throw 'Windows requis.' }
$os = Get-CimInstance Win32_OperatingSystem
Assert-Workstation ([int]$os.ProductType) ([int]$os.BuildNumber)
$mutex = $null
$locked = $false
$journal = $null
function Write-Event([string]$State,$Details) {
    $json = [ordered]@{timeUtc=[DateTimeOffset]::UtcNow.ToString('o');state=$State;mode=$Mode;change=$ChangeTicket;details=$Details} | ConvertTo-Json -Depth 8 -Compress
    if ($null -ne $journal) { $journal.WriteLine($json); $journal.Flush(); $journal.BaseStream.Flush($true) }
    Write-Output $json
}
function Get-WuaSearch([string]$Criteria) {
    $r = $searcher.Search($Criteria)
    if ([int]$r.ResultCode -ne 2) { throw 'Recherche WUA incomplete ou en echec.' }
    return $r
}
function Get-UpdateRow($u) {
    $security = $false
    for ($n=0; $n -lt $u.Categories.Count; $n++) {
        if ($u.Categories.Item($n).CategoryID -eq $SecurityCategory) { $security = $true }
    }
    $kb = @()
    for ($n=0; $n -lt $u.KBArticleIDs.Count; $n++) { $kb += ('KB' + $u.KBArticleIDs.Item($n)) }
    [pscustomobject]@{
        Id=[Guid]$u.Identity.UpdateID;Revision=[int]$u.Identity.RevisionNumber;Title=[string]$u.Title;KB=$kb
        Security=$security;Type=[int]$u.Type;Hidden=[bool]$u.IsHidden;Installed=[bool]$u.IsInstalled
        Beta=[bool]$u.IsBeta;Optional=[bool]$u.BrowseOnly
        CanRequestUserInput=[bool]$u.InstallationBehavior.CanRequestUserInput
        EulaAccepted=[bool]$u.EulaAccepted;Uninstallable=[bool]$u.IsUninstallable
        RebootBehavior=[int]$u.InstallationBehavior.RebootBehavior
    }
}
function Find-Approved {
    $r = Get-WuaSearch "IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0 and UpdateID='$UpdateId' and RevisionNumber=$Revision"
    if ($r.Updates.Count -ne 1) { throw 'Mise a jour exacte non applicable, remplacee ou deja installee. Nouvelle qualification requise.' }
    return $r.Updates.Item(0)
}
function Test-RebootPending {
    $info = New-Object -ComObject Microsoft.Update.SystemInfo
    return [bool]$info.RebootRequired
}
try {
    if ($Mode -eq 'Apply') {
        Assert-Approval $ExecuteApprovedPlan.IsPresent $RecoveryConfirmed.IsPresent $TargetComputer $env:COMPUTERNAME $ChangeTicket $UpdateId $Revision
        Test-Window $WindowStartUtc $WindowEndUtc ([DateTimeOffset]::UtcNow)
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Session administrateur requise.' }
        # No journal overwrite. Use an existing, administrator-protected folder on a fixed local drive.
        if ($JournalPath -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetExtension($JournalPath) -ne '.jsonl') { throw 'Chemin local absolu .jsonl requis.' }
        $full = [IO.Path]::GetFullPath($JournalPath)
        if (([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))).DriveType -ne [IO.DriveType]::Fixed) { throw 'Journal sur disque local fixe requis.' }
        $folder = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($full))
        while ($null -ne $folder) {
            if (!$folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Dossier journal absent ou redirige.' }
            $folder = $folder.Parent
        }
        $mutex = [Threading.Mutex]::new($false,'Global\VIGIROK-PATCHER')
        # An abandoned lock is treated as a previous ambiguous run; stop.
        $locked = $mutex.WaitOne(0)
        if (!$locked) { throw 'Une execution VIGIROK est deja en cours.' }
        $stream = [IO.File]::Open($full,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        $journal = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false))
        Write-Event 'autorisation_locale' @{target=$TargetComputer;id="$UpdateId";revision=$Revision;windowEnd=$WindowEndUtc;recoveryConfirmed=$true}
    }
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'VIGIROK Patcher Pilot'
    $searcher = $session.CreateUpdateSearcher()
    # Preserve the configured update service / WSUS and policy; no custom source or downloaded EXE.
    $searcher.Online = $true
    $searcher.IncludePotentiallySupersededUpdates = $false
    if ($Mode -eq 'Scan') {
        $result = Get-WuaSearch "IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0 and CategoryIDs contains '$SecurityCategory'"
        $rows = @()
        for ($i=0; $i -lt $result.Updates.Count; $i++) {
            $row = Get-UpdateRow ($result.Updates.Item($i))
            $row | Add-Member NoteProperty Blockers @(Get-Blockers $row $false)
            $rows += $row
        }
        Write-Event 'analyse_locale' @{rebootPending=(Test-RebootPending);updates=$rows}
        return
    }
    if ($UpdateId -eq [Guid]::Empty -or $Revision -lt 1) { throw 'Identifiant et revision exacts requis.' }
    if ($Mode -eq 'Verify') {
        $r = Get-WuaSearch "IsInstalled=1 and UpdateID='$UpdateId' and RevisionNumber=$Revision"
        $pending = Test-RebootPending
        $verified = $r.Updates.Count -eq 1 -and !$pending
        Write-Event 'verification' @{id="$UpdateId";revision=$Revision;installedExact=($r.Updates.Count -eq 1);rebootPending=$pending;verified=$verified}
        if (!$verified) { throw 'Correction non confirmee : verifier le redemarrage ou la supersession.' }
        return
    }
    $update = Find-Approved
    $row = Get-UpdateRow $update
    $blocks = @(Get-Blockers $row $AcceptEula.IsPresent)
    $pending = Test-RebootPending
    if ($pending) { $blocks += 'Redemarrage deja en attente' }
    Write-Event 'plan' @{update=$row;blockers=$blocks;downloaded=$false;installed=$false;source='WUA configure';rollback='Manuel, a qualifier';reboot='Aucun redemarrage declenche par VIGIROK'}
    if ($blocks.Count -gt 0) { throw 'Plan bloque : ' + ($blocks -join '; ') }
    if ($Mode -eq 'Plan') { return }
    Test-Window $WindowStartUtc $WindowEndUtc ([DateTimeOffset]::UtcNow)
    if (!$update.EulaAccepted) { $update.AcceptEula() }
    $collection = New-Object -ComObject Microsoft.Update.UpdateColl
    [void]$collection.Add($update)
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $collection
    Write-Event 'telechargement_demarre' @{id="$UpdateId";revision=$Revision}
    $d = $downloader.Download()
    $di = $d.GetUpdateResult(0)
    Assert-Result ([int]$d.ResultCode) ([int]$d.HResult) ([int]$di.ResultCode) ([int]$di.HResult) 'Telechargement'
    if (!$update.IsDownloaded) { throw 'Contenu non confirme par WUA.' }
    Write-Event 'telechargement_reussi' @{id="$UpdateId";revision=$Revision}
    # Revalidate the exact update after download, before changing the machine.
    $update = Find-Approved
    $row = Get-UpdateRow $update
    if (@(Get-Blockers $row $false).Count -gt 0 -or !$update.IsDownloaded -or (Test-RebootPending)) { throw 'Etat modifie apres telechargement ; installation annulee.' }
    $collection = New-Object -ComObject Microsoft.Update.UpdateColl
    [void]$collection.Add($update)
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $collection
    $installer.AllowSourcePrompts = $false
    $installer.ForceQuiet = $true
    $installer.IsForced = $false
    if ($installer.IsBusy -or $installer.RebootRequiredBeforeInstallation) { throw 'Windows Update occupe ou redemarrage requis.' }
    Test-Window $WindowStartUtc $WindowEndUtc ([DateTimeOffset]::UtcNow)
    Write-Event 'installation_demarrage' @{id="$UpdateId";revision=$Revision}
    $result = $installer.Install()
    $item = $result.GetUpdateResult(0)
    Write-Event 'resultat_wua' @{code=[int]$result.ResultCode;hresult=[int]$result.HResult;itemCode=[int]$item.ResultCode;itemHResult=[int]$item.HResult;rebootRequired=[bool]$result.RebootRequired}
    Assert-Result ([int]$result.ResultCode) ([int]$result.HResult) ([int]$item.ResultCode) ([int]$item.HResult) 'Installation'
    if ($result.RebootRequired -or (Test-RebootPending)) {
        Write-Event 'installation_redemarrage_a_planifier' @{verified=$false;id="$UpdateId";revision=$Revision}
        return
    }
    $check = Get-WuaSearch "IsInstalled=1 and UpdateID='$UpdateId' and RevisionNumber=$Revision"
    if ($check.Updates.Count -ne 1) { throw 'Installation declaree reussie mais non confirmee par la recherche WUA.' }
    Write-Event 'installation_verifiee' @{verified=$true;id="$UpdateId";revision=$Revision}
} catch {
    Write-Event 'arrete_echec_ou_etat_a_qualifier' @{message=$_.Exception.Message}
    throw
} finally {
    if ($null -ne $journal) { $journal.Dispose() }
    if ($null -ne $mutex) { if ($locked) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}
