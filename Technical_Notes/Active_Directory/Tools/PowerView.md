# PowerView Hızlı Başvuru Rehberi — Active Directory Keşfi

> Önce PowerView modülünü yükleyin:
> ```powershell
> Import-Module .\PowerView.ps1
> # veya execution policy'yi atlatın:
> powershell -ep bypass -c "Import-Module .\PowerView.ps1"
> ```

---

## Domain Bilgileri

### 1. Domain bilgilerini alma
```powershell
Get-Domain
Get-Domain -Domain target.local
```

### 2. Domain Controller'ları tespit etme
```powershell
Get-DomainController
Get-DomainController -Domain target.local | Select Name, IPAddress, OSVersion
```

### 3. Domain parola politikasını alma
```powershell
Get-DomainPolicyData | Select -ExpandProperty SystemAccess
(Get-DomainPolicyData).SystemAccess
```

### 4. Domain SID değerini çözümleme
```powershell
Get-DomainSID
Get-DomainSID -Domain target.local
```

### 5. Forest bilgilerini alma
```powershell
Get-Forest
Get-Forest -Forest target.local
```

### 6. Forest içindeki tüm domain'leri listeleme
```powershell
Get-ForestDomain
Get-ForestDomain -Forest target.local
```

### 7. AD alt ağlarını (subnet) keşfetme
```powershell
Get-DomainSubnet
Get-DomainSubnet | Select Name, SiteObject
```

---

## Kullanıcı Keşfi (User Enumeration)

### 8. Tüm domain kullanıcılarını listeleme
```powershell
Get-DomainUser
Get-DomainUser | Select SamAccountName, MemberOf, LastLogon
```

### 9. Belirli bir kullanıcı hakkında ayrıntılı bilgi alma
```powershell
Get-DomainUser -Identity jdoe
Get-DomainUser -Identity jdoe | Select *
```

### 10. AdminCount=1 olan hesapları bulma
```powershell
Get-DomainUser -AdminCount | Select SamAccountName, AdminCount
```

### 11. SPN tanımlı hesapları bulma (Kerberoasting)
```powershell
Get-DomainUser -SPN | Select SamAccountName, ServicePrincipalName
```

### 12. Ön kimlik doğrulaması gerektirmeyen hesapları bulma (AS-REP Roasting)
```powershell
Get-DomainUser -PreauthNotRequired | Select SamAccountName, UserAccountControl
```

### 13. Tüm kullanıcıların kapsamlı keşfi ve risk analizi
```powershell
Write-Host "[*] Fetching users and applying updated risk matrix (Roastable > Unconstrained)..." -ForegroundColor Cyan
Write-Host "[*] Resolving DCSync rights from domain ACL (this may take a moment)..." -ForegroundColor Cyan
$DCSyncGUIDs = @(
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
)
$DCSyncSIDs = @{}
try {
    $DomainDN = (Get-Domain).DistinguishedName
    $AclEntries = Get-DomainObjectAcl -SearchBase $DomainDN -ResolveGUIDs -ErrorAction Stop
    foreach ($Entry in $AclEntries) {
        $IsExtendedRight = $Entry.ActiveDirectoryRights -match "ExtendedRight"
        $IsDCSyncGuid    = $Entry.ObjectAceType -in $DCSyncGUIDs
        $IsAllowAce      = $Entry.AceType -match "Allow"
        if ($IsExtendedRight -and $IsDCSyncGuid -and $IsAllowAce) {
            $SidValue = $Entry.SecurityIdentifier.Value
            if ($SidValue -and -not $DCSyncSIDs.ContainsKey($SidValue)) {
                $DCSyncSIDs[$SidValue] = $true
            }
        }
    }
    Write-Host "[+] Found $($DCSyncSIDs.Count) principal(s) holding DCSync ExtendedRights." -ForegroundColor Green
} catch {
    Write-Host "[!] Could not resolve domain ACL ($($_.Exception.Message)). Falling back to group-membership check only." -ForegroundColor Yellow
}
$Level1Rids = [ordered]@{
    "512" = "Domain Admins"
    "519" = "Enterprise Admins"
    "518" = "Schema Admins"
    "544" = "Administrators"
    "516" = "Domain Controllers"
    "498" = "Enterprise Read-Only Domain Controllers"
    "521" = "Read-Only Domain Controllers"
}
$Level2Rids = [ordered]@{
    "548" = "Account Operators"
    "549" = "Server Operators"
    "551" = "Backup Operators"
    "520" = "Group Policy Creator Owners"
    "550" = "Print Operators"
    "569" = "Cryptographic Operators"
    "578" = "Hyper-V Administrators"
    "582" = "Storage Replica Administrators"
    "526" = "Key Admins"
    "527" = "Enterprise Key Admins"
    "553" = "RAS and IAS Servers"
    "557" = "Cert Publishers"
    "580" = "Remote Management Users"
}
Write-Host "[*] Resolving privileged group membership (Level 1 / Level 2 RIDs)..." -ForegroundColor Cyan
$PrivGroupMemberMap = @{}
$PrivGroupLevelMap   = @{}
function Add-PrivGroupHit {
    param($Sid, $GroupName, $Level)
    if (-not $Sid) { return }
    if (-not $PrivGroupMemberMap.ContainsKey($Sid)) {
        $PrivGroupMemberMap[$Sid] = New-Object System.Collections.ArrayList
    }
    [void]$PrivGroupMemberMap[$Sid].Add($GroupName)
    if (-not $PrivGroupLevelMap.ContainsKey($Sid)) {
        $PrivGroupLevelMap[$Sid] = $Level
    } elseif ($PrivGroupLevelMap[$Sid] -ne $Level) {
        $PrivGroupLevelMap[$Sid] = "Level1+2"
    }
}
try {
    $DomainSidObj = Get-DomainSID -ErrorAction Stop
}
catch {
    Write-Host "[!] Could not resolve Domain SID ($($_.Exception.Message)). Privileged-group RID lookups may be incomplete." -ForegroundColor Yellow
    $DomainSidObj = $null
}
$BuiltinRids = @("544", "548", "549", "551", "550", "569", "553")
foreach ($RidTable in @(@{Level = "Level1"; Table = $Level1Rids}, @{Level = "Level2"; Table = $Level2Rids})) {
    foreach ($Rid in $RidTable.Table.Keys) {
        $GroupName = $RidTable.Table[$Rid]
        $CandidateSid = if ($BuiltinRids -contains $Rid) {
            "S-1-5-32-$Rid"
        } elseif ($DomainSidObj) {
            "$DomainSidObj-$Rid"
        } else {
            $null
        }
        if (-not $CandidateSid) { continue }
        try {
            $GroupMembers = Get-DomainGroupMember -Identity $CandidateSid -Recurse -ErrorAction Stop
        } catch {
            continue
        }
        foreach ($Member in $GroupMembers) {
            $MemberSid = $Member.MemberSID
            if ($MemberSid) {
                Add-PrivGroupHit -Sid $MemberSid -GroupName $GroupName -Level $RidTable.Level
            }
        }
    }
}
Write-Host "[+] Resolved privileged membership for $($PrivGroupMemberMap.Count) unique principal(s)." -ForegroundColor Green

# --- DNSAdmins kontrolü ---
# DNSAdmins, yukarıdaki gruplar gibi sabit (well-known) bir RID'ye sahip değildir;
# RID değeri DNS sunucu rolü kurulduğunda dinamik olarak atanır, bu nedenle
# "$DomainSidObj-$Rid" ile sorgulanamaz ve adıyla çözümlenmelidir. Bu gruba üyelik
# bilinen bir yetki yükseltme yoludur (dnscmd /config serverlevelplugindll -> DC üzerinde SYSTEM),
# bu yüzden Level1 olarak değerlendirilir.
try {
    $DnsAdminsMembers = Get-DomainGroupMember -Identity "DNSAdmins" -Recurse -ErrorAction Stop
    if ($DnsAdminsMembers) {
        foreach ($Member in $DnsAdminsMembers) {
            $MemberSid = $Member.MemberSID
            if ($MemberSid) {
                Add-PrivGroupHit -Sid $MemberSid -GroupName "DNSAdmins" -Level "Level1"
            }
        }
        Write-Host "[+] Resolved DNSAdmins membership ($(@($DnsAdminsMembers).Count) member(s))." -ForegroundColor Green
    }
} catch {
    Write-Host "[!] Could not resolve DNSAdmins group ($($_.Exception.Message)). It may not exist in this domain." -ForegroundColor Yellow
}

# --- Primary Group ID (primaryGroupID) kontrolü ---
# memberof özelliği kullanıcının birincil grubunu (primary group) içermez; bu nedenle
# primaryGroupID değeri yetkili bir RID'ye (ör. 512) yönlendirilmiş bir hesap,
# memberof tabanlı keşiflerde görünmeden o yetkiye sahip olabilir.
# Her iki tabloyu kapsayan tek bir RID -> {Name, Level} eşlemesi oluşturulur;
# aşağıda $AuditResults oluşturulurken her kullanıcının primaryGroupID değeri buradan kontrol edilir.
$AllPrivRids = @{}
foreach ($Rid in $Level1Rids.Keys) { $AllPrivRids[$Rid] = @{ Name = $Level1Rids[$Rid]; Level = "Level1" } }
foreach ($Rid in $Level2Rids.Keys) { $AllPrivRids[$Rid] = @{ Name = $Level2Rids[$Rid]; Level = "Level2" } }

$RawUsers = Get-DomainObject -LDAPFilter "(objectCategory=person)" -Properties samaccountname, useraccountcontrol, serviceprincipalname, memberof, objectsid, msds-allowedtodelegateto, primarygroupid
$GroupSidCache = @{}
$AuditResults = foreach ($User in $RawUsers) {
    # Get-DomainObject (Get-DomainUser'dan farklı olarak) objectsid değerini SID metni yerine
    # ham byte[] dizisi olarak döndürür. Aşağıdaki PrivGroupMemberMap / PrivGroupLevelMap /
    # DCSyncSIDs aramaları ise SID *metni* (Get-DomainGroupMember'ın döndürdüğü MemberSID) ile
    # anahtarlanmıştır. Bu dönüşüm yapılmazsa $User.objectsid bu tablo anahtarlarıyla eşleşmez ve
    # ContainsKey() her kullanıcı için sessizce $false döndürür.
    $UserObjectSid = $User.objectsid
    if ($UserObjectSid -is [byte[]]) {
        try {
            $UserObjectSid = (New-Object System.Security.Principal.SecurityIdentifier($UserObjectSid, 0)).Value
        } catch {
            $UserObjectSid = $null
        }
    } elseif ($UserObjectSid) {
        $UserObjectSid = [string]$UserObjectSid
    }
    $UAC = [int]$User.useraccountcontrol
    $SPN = $User.serviceprincipalname
    $Disabled = [bool]($UAC -band 2)
    $HasSPN = ($null -ne $SPN) -and (@($SPN).Count -gt 0) -and (-not [string]::IsNullOrWhiteSpace(@($SPN)[0]))
    $Kerberoastable = $HasSPN -and (-not $Disabled)
    $ASREP          = [bool]($UAC -band 4194304)
    $Unconstrained  = [bool]($UAC -band 524288)
    $PasswdNotReqd  = [bool]($UAC -band 32)
    $Constrained    = [bool]($User."msds-allowedtodelegateto")
    $Groups = if ($User.memberof) {
        @($User.memberof) | ForEach-Object {
            ($_ -split ",*CN=")[1] -split "," | Select-Object -First 1
        }
    } else {
        @()
    }
    $UserSid = $UserObjectSid
    $DCSync = $false
    if ($UserSid -and $DCSyncSIDs.ContainsKey($UserSid)) {
        $DCSync = $true
    }
    elseif ($Groups.Count -gt 0) {
        foreach ($GroupName in $Groups) {
            if (-not $GroupSidCache.ContainsKey($GroupName)) {
                try {
                    $GroupObj = Get-DomainGroup -Identity $GroupName -Properties objectsid -ErrorAction Stop
                    $GroupObjSid = $GroupObj.objectsid
                    if ($GroupObjSid -is [byte[]]) {
                        $GroupObjSid = (New-Object System.Security.Principal.SecurityIdentifier($GroupObjSid, 0)).Value
                    } elseif ($GroupObjSid) {
                        $GroupObjSid = [string]$GroupObjSid
                    }
                    $GroupSidCache[$GroupName] = $GroupObjSid
                } catch {
                    $GroupSidCache[$GroupName] = $null
                }
            }
            $GroupSid = $GroupSidCache[$GroupName]
            if ($GroupSid -and $DCSyncSIDs.ContainsKey($GroupSid)) {
                $DCSync = $true
                break
            }
        }
    }
    if (-not $DCSync -and $DCSyncSIDs.Count -eq 0) {
        $DCSync = [bool]($Groups -contains "Domain Admins" -or $Groups -contains "Enterprise Admins")
    }
    $UserSidForPriv = $UserObjectSid
    $PrivLevel  = $null
    $PrivGroups = @()
    if ($UserSidForPriv -and $PrivGroupLevelMap.ContainsKey($UserSidForPriv)) {
        $PrivLevel  = $PrivGroupLevelMap[$UserSidForPriv]
        $PrivGroups = $PrivGroupMemberMap[$UserSidForPriv] | Select-Object -Unique
    }

    # --- Primary Group ID kontrolü (kullanıcının yetki sonucuna dahil edilir) ---
    $PrimaryGroupID = $User.primarygroupid
    if ($PrimaryGroupID -and $AllPrivRids.ContainsKey([string]$PrimaryGroupID)) {
        $PgInfo  = $AllPrivRids[[string]$PrimaryGroupID]
        $PgName  = $PgInfo.Name
        $PgLevel = $PgInfo.Level
        if ($PrivGroups -notcontains $PgName) {
            $PrivGroups += $PgName
        }
        if (-not $PrivLevel) {
            $PrivLevel = $PgLevel
        } elseif ($PrivLevel -ne $PgLevel -and $PrivLevel -ne "Level1+2") {
            $PrivLevel = "Level1+2"
        }
    }

    $IsLevel1Admin = ($PrivLevel -eq "Level1" -or $PrivLevel -eq "Level1+2")
    $IsLevel2Admin = ($PrivLevel -eq "Level2" -or $PrivLevel -eq "Level1+2")
    $IsPrivileged  = [bool]($PrivLevel)
    $PrivGroupsDisplay = if ($PrivGroups.Count -gt 0) { ($PrivGroups -join ", ") } else { "-" }
    $SortWeight = 0
    if ($IsLevel1Admin) { $SortWeight += 20000 }
    if ($DCSync) { $SortWeight += 10000 }
    if ($IsLevel2Admin) { $SortWeight += 7000 }
    if ($ASREP) { $SortWeight += 5000 }
    if ($Kerberoastable) { $SortWeight += 4000 }
    if ($Unconstrained) { $SortWeight += 3000 }
    if ($Constrained) { $SortWeight += 1000 }
    if ($PasswdNotReqd) { $SortWeight += 500 }
    if ($Disabled) { $SortWeight = -100 }
    [PSCustomObject]@{
        "Username"      = $User.samaccountname
        "Disabled"      = $Disabled
        "IsAdmin"       = $IsPrivileged
        "DCSync"        = $DCSync
        "ASREP"         = $ASREP
        "Roastable"     = $Kerberoastable
        "Unconstrained" = $Unconstrained
        "Constrained"   = $Constrained
        "PasswdNotReqd" = $PasswdNotReqd
        "PrivGroups"    = $PrivGroupsDisplay
        "Weight"        = $SortWeight
    }
}
if ($AuditResults) {
    Write-Host "`n[+] Advanced Attribute Audit Complete. Colorized Results:" -ForegroundColor Green
    $Header = "{0,-20} {1,-10} {2,-9} {3,-10} {4,-10} {5,-12} {6,-15} {7,-13} {8,-14}" -f "Username", "Disabled", "IsAdmin", "DCSync", "ASREP", "Roastable", "Unconstrained", "Constrained", "PasswdNotReqd"
    Write-Host $Header -ForegroundColor White
    Write-Host ("-" * $Header.Length) -ForegroundColor Gray
    $SortedResults = $AuditResults | Sort-Object "Weight" -Descending
    foreach ($Row in $SortedResults) {
        if ($Row.Disabled -eq $true) {
            $Line = "{0,-20} {1,-10} {2,-9} {3,-10} {4,-10} {5,-12} {6,-15} {7,-13} {8,-14}" -f $Row.Username, $Row.Disabled, $Row.IsAdmin, $Row.DCSync, $Row.ASREP, $Row.Roastable, $Row.Unconstrained, $Row.Constrained, $Row.PasswdNotReqd
            Write-Host $Line -ForegroundColor Red
            continue
        }
        Write-Host ("{0,-20} " -f $Row.Username) -NoNewline -ForegroundColor White
        Write-Host ("{0,-10} " -f $Row.Disabled) -NoNewline -ForegroundColor Gray
        if ($Row.IsAdmin) { Write-Host ("{0,-9} " -f $Row.IsAdmin) -NoNewline -ForegroundColor Red }
        else { Write-Host ("{0,-9} " -f $Row.IsAdmin) -NoNewline -ForegroundColor Gray }
        if ($Row.DCSync) { Write-Host ("{0,-10} " -f $Row.DCSync) -NoNewline -ForegroundColor Magenta }
        else { Write-Host ("{0,-10} " -f $Row.DCSync) -NoNewline -ForegroundColor Gray }
        if ($Row.ASREP) { Write-Host ("{0,-10} " -f $Row.ASREP) -NoNewline -ForegroundColor Yellow }
        else { Write-Host ("{0,-10} " -f $Row.ASREP) -NoNewline -ForegroundColor Gray }
        if ($Row.Roastable) { Write-Host ("{0,-12} " -f $Row.Roastable) -NoNewline -ForegroundColor Cyan }
        else { Write-Host ("{0,-12} " -f $Row.Roastable) -NoNewline -ForegroundColor Gray }
        if ($Row.Unconstrained) { Write-Host ("{0,-15} " -f $Row.Unconstrained) -NoNewline -ForegroundColor DarkYellow }
        else { Write-Host ("{0,-15} " -f $Row.Unconstrained) -NoNewline -ForegroundColor Gray }
        if ($Row.Constrained) { Write-Host ("{0,-13} " -f $Row.Constrained) -NoNewline -ForegroundColor Green }
        else { Write-Host ("{0,-13} " -f $Row.Constrained) -NoNewline -ForegroundColor Gray }
        if ($Row.PasswdNotReqd) { Write-Host ("{0,-14}" -f $Row.PasswdNotReqd) -ForegroundColor DarkRed }
        else { Write-Host ("{0,-14}" -f $Row.PasswdNotReqd) -ForegroundColor Gray }
    }
    $PrivUsers = $SortedResults | Where-Object { $_.IsAdmin -eq $true }
    if ($PrivUsers) {
        Write-Host "`n[+] Privileged Group Membership Details:" -ForegroundColor Green
        $DetailHeader = "{0,-20} {1,-10} {2,-50}" -f "Username", "Disabled", "Member Of (Privileged Groups)"
        Write-Host $DetailHeader -ForegroundColor White
        Write-Host ("-" * $DetailHeader.Length) -ForegroundColor Gray
        foreach ($PRow in $PrivUsers) {
            $LineColor = if ($PRow.Disabled) { "Red" } else { "White" }
            $DetailLine = "{0,-20} {1,-10} {2,-50}" -f $PRow.Username, $PRow.Disabled, $PRow.PrivGroups
            Write-Host $DetailLine -ForegroundColor $LineColor
        }
    } else {
        Write-Host "`n[i] No users found in privileged (Level 1 / Level 2) groups." -ForegroundColor Yellow
    }
} else {
    Write-Host "[-] No users found or execution failed." -ForegroundColor Red
}
```

---

## Grup Keşfi (Group Enumeration)

### 14. Tüm grupları listeleme
```powershell
Get-DomainGroup
Get-DomainGroup | Select Name, Description
```

### 15. Grup üyelerini listeleme
```powershell
Get-DomainGroupMember -Identity "Domain Admins"
Get-DomainGroupMember -Identity "Domain Admins" | Select MemberName, MemberObjectClass
```

### 16. İç içe (nested) grup üyeliklerini çözümleme
```powershell
Get-DomainGroupMember -Identity "Domain Admins" -Recurse
```

### 17. Belirli bir kullanıcının üye olduğu tüm grupları bulma
```powershell
Get-DomainGroup -UserName jdoe
```

### 18. Adında "admin" geçen grupları bulma
```powershell
Get-DomainGroup -Identity *admin* | Select Name, Description
```

### 19. Bir makinedeki yerel grupları listeleme
```powershell
Get-NetLocalGroup -ComputerName DC01
Get-NetLocalGroupMember -ComputerName DC01 -GroupName Administrators
```

### 20. Protected Users grubu üyeliğini kontrol etme
```powershell
Get-DomainGroupMember -Identity "Protected Users" -Recurse | Select MemberName
```

---

## Bilgisayar Keşfi (Computer Enumeration)

### 21. Domain'deki tüm bilgisayarları listeleme
```powershell
Get-DomainComputer
Get-DomainComputer | Select Name, OperatingSystem, DNSHostName
```

### 22. Yalnızca sunucuları filtreleme
```powershell
Get-DomainComputer -OperatingSystem "*Server*" | Select Name, OperatingSystem
```

### 23. Eski işletim sistemi sürümlerini tespit etme
```powershell
Get-DomainComputer | Where-Object { $_.OperatingSystem -match "2003|2008|XP|Vista|7" } | Select Name, OperatingSystem
```

### 24. Aktif (ping'e yanıt veren) bilgisayarları tespit etme
```powershell
Get-DomainComputer | ForEach-Object { if (Test-Connection $_.DNSHostName -Count 1 -Quiet) { $_.Name } }
```

### 25. Belirli bir bilgisayar hakkında tüm ayrıntıları alma
```powershell
Get-DomainComputer -Identity DC01 | Select *
```

---

## Delegasyon (Delegation)

### 26. Kısıtsız Delegasyona (Unconstrained Delegation) sahip bilgisayarları ve kullanıcıları bulma
```powershell
Get-DomainComputer -Unconstrained | Select Name, DNSHostName
Get-DomainUser -Unconstrained | Select-Object SamAccountName, ServicePrincipalName
```

### 27. Kısıtlı Delegasyona (Constrained Delegation) sahip bilgisayarları ve kullanıcıları bulma
```powershell
Get-DomainComputer -LDAPFilter "(msDS-AllowedToDelegateTo=*)" | Select-Object Name, msDS-AllowedToDelegateTo
Get-DomainUser -LDAPFilter "(msDS-AllowedToDelegateTo=*)" | Select-Object SamAccountName, msDS-AllowedToDelegateTo
```

### 28. RBCD yapılandırmalarını bulma
```powershell
function Get-RBCDAudit {
    [CmdletBinding()]
    param(
        [switch]$ExpandGroups,
        [switch]$IncludeDisabled
    )
    function Get-RBCDVerdict {
        param($TargetEnabled, $AttackerEnabled, $HasSPN, $Resolved, $ObjClass)
        if (-not $Resolved) {
            return "UNKNOWN (unresolved/cross-forest SID — verify manually)"
        }
        if (-not $TargetEnabled) {
            return "UNLIKELY (target computer is disabled)"
        }
        if ($AttackerEnabled -eq $false) {
            return "UNLIKELY (attacker account is disabled)"
        }
        if ($HasSPN) {
            return "CONFIRMED (attacker has SPN — S4U2Self/S4U2Proxy directly usable)"
        }
        if ($ObjClass -eq "computer") {
            return "LIKELY (computer object, no SPN listed — confirm SPN/dNSHostName)"
        }
        if ($ObjClass -eq "user") {
            return "LIKELY (conditional — user has no SPN; exploitable only if attacker can self-add an SPN, e.g. via owned machine account or write rights on self)"
        }
        return "LIKELY (conditional — verify SPN-add capability)"
    }
    $Targets = Get-DomainObject -LDAPFilter "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)" `
        -Properties samaccountname,distinguishedname,objectclass,useraccountcontrol,msds-allowedtoactonbehalfofotheridentity
    foreach ($Target in $Targets) {
        $TargetEnabled = -not ([int]$Target.useraccountcontrol -band 2)  # ACCOUNTDISABLE biti
        if (-not $IncludeDisabled -and -not $TargetEnabled) { continue }
        $RawData = $Target."msds-allowedtoactonbehalfofotheridentity"
        if (-not $RawData) { continue }
        $SD = New-Object System.Security.AccessControl.RawSecurityDescriptor($RawData, 0)
        foreach ($ACE in $SD.DiscretionaryAcl) {
            if ($ACE.AceType -ne "AccessAllowed") { continue }
            $SID = $ACE.SecurityIdentifier.Value
            $ResolvedObj = $null
            try {
                $ResolvedObj = Get-DomainObject -Identity $SID -Properties samaccountname,objectclass,useraccountcontrol,serviceprincipalname -ErrorAction Stop
            } catch {}
            $Resolved        = [bool]$ResolvedObj
            $IdentityName    = if ($ResolvedObj) { $ResolvedObj.samaccountname } else { "UNRESOLVED ($SID)" }
            $ObjClass        = if ($ResolvedObj) { $ResolvedObj.objectclass[-1] } else { "unknown" }
            $HasSPN          = if ($ResolvedObj) { [bool]$ResolvedObj.serviceprincipalname } else { $false }
            $AttackerEnabled = if ($ResolvedObj) { -not ([int]$ResolvedObj.useraccountcontrol -band 2) } else { $null }

            $Verdict = Get-RBCDVerdict -TargetEnabled $TargetEnabled -AttackerEnabled $AttackerEnabled `
                                        -HasSPN $HasSPN -Resolved $Resolved -ObjClass $ObjClass
            [PSCustomObject]@{
                "Target Computer (Victim)"      = $Target.samaccountname
                "Target Enabled"                = $TargetEnabled
                "Allowed Identity (Attacker)"   = $IdentityName
                "Attacker SID"                  = $SID
                "Attacker Object Type"          = $ObjClass
                "Attacker Enabled"              = $AttackerEnabled
                "Attacker Has SPN (S4U-ready)"  = $HasSPN
                "RBCD Exploitability"           = $Verdict
                "Direct or Group?"               = "Direct"
            }
            if ($ExpandGroups -and $ResolvedObj -and $ResolvedObj.objectclass -contains "group") {
                $Members = Get-DomainGroupMember -Identity $SID -Recurse -ErrorAction SilentlyContinue
                foreach ($Member in $Members) {
                    $MemberObj = $null
                    try {
                        $MemberObj = Get-DomainObject -Identity $Member.MemberSID -Properties objectclass,useraccountcontrol,serviceprincipalname -ErrorAction Stop
                    } catch {}
                    $MemberResolved = [bool]$MemberObj
                    $MemberClass    = if ($MemberObj) { $MemberObj.objectclass[-1] } else { "unknown" }
                    $MemberHasSPN   = if ($MemberObj) { [bool]$MemberObj.serviceprincipalname } else { $false }
                    $MemberEnabled  = if ($MemberObj) { -not ([int]$MemberObj.useraccountcontrol -band 2) } else { $null }
                    $MemberVerdict = Get-RBCDVerdict -TargetEnabled $TargetEnabled -AttackerEnabled $MemberEnabled `
                                                      -HasSPN $MemberHasSPN -Resolved $MemberResolved -ObjClass $MemberClass
                    [PSCustomObject]@{
                        "Target Computer (Victim)"      = $Target.samaccountname
                        "Target Enabled"                = $TargetEnabled
                        "Allowed Identity (Attacker)"   = $Member.MemberName
                        "Attacker SID"                  = $Member.MemberSID
                        "Attacker Object Type"          = $MemberClass
                        "Attacker Enabled"              = $MemberEnabled
                        "Attacker Has SPN (S4U-ready)"  = $MemberHasSPN
                        "RBCD Exploitability"           = $MemberVerdict
                        "Direct or Group?"               = "Via group: $IdentityName"
                    }
                }
            }
        }
    }
    Write-Host "`n[*] Note: This function only audits RBCD." -ForegroundColor Yellow
    Write-Host "[*] For unconstrained delegation, run: Get-DomainComputer -Unconstrained" -ForegroundColor Yellow
    Write-Host "[*] For classic constrained delegation, run: Get-DomainComputer -TrustedToAuth" -ForegroundColor Yellow
}
Get-RBCDAudit -ExpandGroups -IncludeDisabled |
    Sort-Object "RBCD Exploitability" |
    Out-GridView
```

---

## AD CS, LAPS ve SPN'ler

### 29. Sertifika Servislerini (AD CS) keşfetme
```powershell
Get-DomainObject -LDAPFilter "(objectClass=pKIEnrollmentService)" | Select Name, DNSHostName
Get-DomainObject -SearchBase "CN=Configuration,DC=domain,DC=local" -LDAPFilter "(objectClass=pKIEnrollmentService)"
```

### 30. LAPS etkin bilgisayarları bulma
```powershell
Get-DomainComputer | Where-Object { $_.ms-mcs-admpwdexpirationtime } | Select Name
Get-DomainComputer -LDAPFilter "(ms-mcs-admpwd=*)" | Select Name
```

### 31. LAPS parolalarını okuma
```powershell
Get-DomainComputer -LDAPFilter "(ms-mcs-admpwd=*)" | Select Name, 'ms-mcs-admpwd'
Get-DomainComputer -Identity TARGET01 | Select Name, 'ms-mcs-admpwd'
```

### 32. Bilgisayar hesaplarındaki SPN'leri listeleme
```powershell
Get-DomainComputer -SPN | Select Name, ServicePrincipalName
```

---

## ACL Keşfi (ACL Enumeration)

### 33. Belirli bir kullanıcının ACL kayıtlarını alma
```powershell
Get-DomainObjectAcl -Identity jdoe -ResolveGUIDs
```

### 34. Belirli kritik izinlere sahip kullanıcıları bulma
```powershell
Get-DomainObjectAcl -Identity jdoe -ResolveGUIDs | Where-Object { $_.ActiveDirectoryRights -match "WriteProperty|GenericAll|GenericWrite" }
```

### 35. ForceChangePassword izinlerini bulma
```powershell
Get-DomainObjectAcl -ResolveGUIDs | Where-Object { $_.ObjectAceType -eq "User-Force-Change-Password" } | Select ObjectDN, SecurityIdentifier
```

### 36. Domain genelinde dikkat çekici ACL kayıtlarını bulma
```powershell
Find-InterestingDomainAcl -ResolveGUIDs
Find-InterestingDomainAcl -ResolveGUIDs | Select ObjectDN, AceType, SecurityIdentifier
```

### 37. Domain kökündeki ACL kayıtlarını listeleme
```powershell
Get-DomainObjectAcl -SearchBase "DC=domain,DC=local" -ResolveGUIDs | Select SecurityIdentifier, ActiveDirectoryRights
```

### 38. DCSync izinlerini bulma
```powershell
Get-DomainObjectAcl -SearchBase "DC=domain,DC=local" -ResolveGUIDs | Where-Object {
    ($_.ObjectAceType -match "DS-Replication-Get-Changes") -or
    ($_.ActiveDirectoryRights -match "ExtendedRight")
} | Select SecurityIdentifier, ObjectAceType
```

### 39. Belirli bir grubun ACL kayıtlarını alma
```powershell
Get-DomainObjectAcl -Identity "Domain Admins" -ResolveGUIDs
```

### 40. AddMember izinlerini bulma
```powershell
Get-DomainObjectAcl -ResolveGUIDs | Where-Object { $_.ObjectAceType -eq "Self-Membership" -or $_.ActiveDirectoryRights -match "WriteProperty" } | Select ObjectDN, SecurityIdentifier, ActiveDirectoryRights
```

---

## Güven İlişkisi Keşfi (Trust Enumeration)

### 41. Domain güven ilişkilerini (trust) listeleme
```powershell
Get-DomainTrust
Get-DomainTrust | Select SourceName, TargetName, TrustType, TrustDirection
```

### 42. Forest güven ilişkilerini listeleme
```powershell
Get-ForestTrust
Get-ForestTrust | Select TopLevelNames, TrustDirection, TrustType
```

### 43. Harici güven ilişkilerini (external trust) tespit etme
```powershell
Get-DomainTrust | Where-Object { $_.TrustType -eq "External" }
```

### 44. SID Filtering durumunu kontrol etme
```powershell
Get-DomainTrust | Select SourceName, TargetName, SIDFilteringForestAware, SIDFilteringQuarantined
```

### 45. Çift yönlü (bidirectional) güven ilişkilerini bulma
```powershell
Get-DomainTrust | Where-Object { $_.TrustDirection -eq "Bidirectional" }
```

### 46. Tüm güven ilişkilerinin haritasını çıkarma
```powershell
Get-ForestDomain | ForEach-Object { Get-DomainTrust -Domain $_.Name } | Select SourceName, TargetName, TrustDirection, TrustType
```

### 47. Forest genelindeki tüm kullanıcıları sayma
```powershell
Get-ForestDomain | ForEach-Object { $d = $_.Name; $c = (Get-DomainUser -Domain $d).Count; "$d : $c users" }
```

### 48. Alt domain'leri (child domain) tespit etme
```powershell
Get-ForestDomain | Where-Object { $_.Parent -ne $null } | Select Name, Parent
```

---

## GPO Keşfi (GPO Enumeration)

### 49. Tüm GPO'ları listeleme
```powershell
Get-DomainGPO | Select DisplayName, Name, GPCFileSysPath
```

### 50. Belirli bir bilgisayara uygulanan GPO'ları bulma
```powershell
Get-DomainGPO -ComputerIdentity DC01 | Select DisplayName
```

### 51. Belirli bir kullanıcıya uygulanan GPO'ları bulma
```powershell
Get-DomainGPO -UserIdentity jdoe | Select DisplayName
```

### 52. Bir GPO üzerindeki ACL kayıtlarını alma
```powershell
Get-DomainObjectAcl -Identity "GPO_DisplayName" -ResolveGUIDs
```

### 53. Bir OU'ya bağlı GPO'ları bulma
```powershell
Get-DomainOU | Select Name, GPLink
Get-DomainGPOLocalGroup | Select GPODisplayName, GroupName, GroupMemberOf
```

---

## İleri Düzey Keşif (Advanced Enumeration)

### 54. Resource-Based Constrained Delegation (RBCD) keşfi
```powershell
Get-DomainComputer | Where-Object { $_.msDS-AllowedToActOnBehalfOfOtherIdentity } | Select Name, 'msDS-AllowedToActOnBehalfOfOtherIdentity'
```

### 55. krbtgt hesabı bilgilerini alma
```powershell
Get-DomainUser -Identity krbtgt | Select SamAccountName, PasswordLastSet, PasswordNeverExpires
```

### 56. Yüksek değerli SPN'leri tespit etme
```powershell
Get-DomainUser -SPN | Where-Object { $_.ServicePrincipalName -match "MSSQLSvc|http|ldap|cifs|host" } | Select SamAccountName, ServicePrincipalName
```

### 57. Delegasyona uygun servisleri bulma
```powershell
Get-DomainUser -TrustedToAuth | Select SamAccountName, msds-AllowedToDelegateTo
Get-DomainComputer -TrustedToAuth | Select Name, msds-AllowedToDelegateTo
```

### 58. Kerberos politikasını inceleme
```powershell
(Get-DomainPolicyData).KerberosPolicy
```

---

## Oturum ve Giriş Keşfi (Session & Login Enumeration)

### 59. Aktif ağ oturumlarını listeleme
```powershell
Get-NetSession -ComputerName DC01
Get-NetSession -ComputerName DC01 | Select CName, UserName
```

### 60. Şu anda oturum açmış kullanıcıları tespit etme
```powershell
Get-NetLoggedon -ComputerName DC01
Get-NetLoggedon -ComputerName WS01 | Select UserName, LogonDomain
```

### 61. Yerel yönetici (local admin) yetkisine sahip olduğunuz makineleri bulma
```powershell
Find-LocalAdminAccess
Find-LocalAdminAccess -ComputerFile computers.txt
```

### 62. Domain Admin oturumlarını gizlice (stealth) bulma
```powershell
Find-DomainUserLocation -UserGroupIdentity "Domain Admins" -Stealth
Find-DomainUserLocation -UserGroupIdentity "Domain Admins" | Select UserName, SessionFromName
```

---

## Paylaşım Keşfi (Share Enumeration)

### 63. SMB paylaşımlarını listeleme
```powershell
Get-NetShare -ComputerName DC01
Get-DomainComputer | Get-NetShare
```

### 64. Erişilebilir paylaşımları tespit etme
```powershell
Find-DomainShare
Find-DomainShare -CheckShareAccess | Select Name, ComputerName
```

### 65. Paylaşımlarda dikkat çekici dosyaları arama
```powershell
Find-InterestingDomainShareFile
Find-InterestingDomainShareFile -Include "*.txt","*.xml","*.config","*.ps1","*.bat"
Find-InterestingDomainShareFile -SharePath "\\DC01\SYSVOL"
```

---

## Çeşitli Kontroller

### 66. AdminSDHolder tarafından korunan hesapları bulma
```powershell
Get-DomainObjectAcl -SearchBase "CN=AdminSDHolder,CN=System,DC=domain,DC=local" -ResolveGUIDs | Select SecurityIdentifier, ActiveDirectoryRights
```

### 67. Schema Admins grubunu tespit etme
```powershell
Get-DomainGroup -Identity "Schema Admins" | Select Name
Get-DomainGroupMember -Identity "Schema Admins" | Select MemberName
```

### 68. ms-DS-MachineAccountQuota değerini kontrol etme
```powershell
Get-DomainObject -Identity "DC=domain,DC=local" | Select 'ms-DS-MachineAccountQuota'
```

### 69. Shadow Credentials özniteliğini kontrol etme
```powershell
Get-DomainUser | Where-Object { $_.'msDS-KeyCredentialLink' } | Select SamAccountName, 'msDS-KeyCredentialLink'
Get-DomainComputer | Where-Object { $_.'msDS-KeyCredentialLink' } | Select Name, 'msDS-KeyCredentialLink'
```

---

## BloodHound ve İstatistikler

### 70. BloodHound için veri toplama
```powershell
# SharpHound (önerilen)
.\SharpHound.exe -c All --zipfilename bloodhound.zip

# PowerView tabanlı veri toplama
Invoke-BloodHound -CollectionMethod All -OutputDirectory C:\temp\ -OutputPrefix "domain"
Invoke-BloodHound -CollectionMethod All,GPOLocalGroup -Stealth
```

### 71. Genel domain istatistiklerini çekme
```powershell
$users     = (Get-DomainUser).Count
$computers = (Get-DomainComputer).Count
$groups    = (Get-DomainGroup).Count
$admins    = (Get-DomainGroupMember -Identity "Domain Admins").Count

Write-Host "Users:     $users"
Write-Host "Computers: $computers"
Write-Host "Groups:    $groups"
Write-Host "DA Count:  $admins"
```

---

## Hızlı Referans — Sık Kullanılan Parametreler

| Parametre | Açıklama |
|-----------|----------|
| `-Domain` | Belirli bir domain'i hedefler |
| `-Server` / `-DomainController` | Sorgulanacak Domain Controller'ı belirtir |
| `-Credential` | Alternatif kimlik bilgisi kullanır (`New-Object PSCredential`) |
| `-LDAPFilter` | Ham LDAP filtre dizesi |
| `-Properties` | Yalnızca belirtilen öznitelikleri döndürür |
| `-SearchBase` | LDAP aramasını belirli bir OU/DN'den başlatır |
| `-ResolveGUIDs` | ACL'lerdeki GUID değerlerini okunabilir adlara çevirir |
| `-Recurse` | İç içe grupları özyinelemeli olarak çözümler |
| `-AdminCount` | AdminCount=1 olan nesneleri filtreler |
| `-SPN` | SPN tanımlı nesneleri filtreler |
| `-Unconstrained` | Kısıtsız delegasyona sahip nesneleri filtreler |
| `-TrustedToAuth` | Kısıtlı delegasyona sahip nesneleri filtreler |
| `-UACFilter` | UserAccountControl bayraklarına göre filtreler |
| `-PreauthNotRequired` | AS-REP Roasting'e açık hesapları filtreler |

---

## Alternatif Kimlik Bilgisi Örneği

```powershell
$cred = New-Object System.Management.Automation.PSCredential("domain\user", (ConvertTo-SecureString "password" -AsPlainText -Force))

Get-DomainUser -Credential $cred -Domain target.local
Get-DomainComputer -Credential $cred
Get-DomainController -Credential $cred -Domain target.local
```
