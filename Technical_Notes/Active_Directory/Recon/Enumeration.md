# Active Directory Recon — 100 Görev

> PowerView ve ADModule ile profesyonel seviyede Active Directory keşfi öğrenmek için

---

## 01 — Domain Keşfi (Domain Recon)

**T01 — Domain bilgisini al**
```powershell
# PowerView
Get-NetDomain

# ADModule
Get-ADDomain
```
> Domain adı, SID, PDC Emulator, forest adı gibi bilgileri gösterir.

---

**T02 — Domain Controller'ları bul**
```powershell
# PowerView
Get-NetDomainController

# ADModule
Get-ADDomainController -Filter *
```
> Tüm DC'lerin listesini, IP adreslerini ve rollerini gösterir.

---

**T03 — Domain Parola Politikasını (Password Policy) al**
```powershell
# PowerView
(Get-DomainPolicy)."system access"

# ADModule
Get-ADDefaultDomainPasswordPolicy
```
> Minimum parola uzunluğu, hesap kilitleme eşiği (lockout threshold) ve karmaşıklık gereksinimlerini gösterir.

---

**T04 — Domain SID değerini öğren**
```powershell
# PowerView
Get-DomainSID

# ADModule
(Get-ADDomain).DomainSID
```
> Golden Ticket ve SID History saldırıları için gereklidir.

---

**T05 — Forest bilgisini al**
```powershell
# PowerView
Get-NetForest

# ADModule
Get-ADForest
```
> Forest root domain, schema master ve Global Catalog sunucularını gösterir.

---

**T06 — Forest içindeki tüm domain'leri bul**
```powershell
# PowerView
Get-NetForestDomain

# ADModule
(Get-ADForest).Domains
```
> Forest içindeki tüm domain'lerin listesi.

---

**T07 — Global Catalog sunucularını bul**
```powershell
# PowerView
Get-NetForestCatalog

# ADModule
(Get-ADForest).GlobalCatalogs
```
> Global Catalog sunucuları tüm forest bilgilerini barındırır.

---

**T08 — AD Site'larını bul**
```powershell
# PowerView
Get-NetSite

# ADModule
Get-ADReplicationSite -Filter *
```
> Fiziksel ağ bölümlemesini anlamak için kullanılır.

---

**T09 — AD Subnet'lerini bul**
```powershell
# PowerView
Get-NetSubnet

# ADModule
Get-ADReplicationSubnet -Filter *
```
> Hangi IP aralığının hangi site'a ait olduğunu gösterir.

---

**T10 — OU yapısını bul**
```powershell
# PowerView
Get-NetOU

# ADModule
Get-ADOrganizationalUnit -Filter * | select Name, DistinguishedName
```
> Organizational Unit (OU) hiyerarşisini anlamak için kullanılır.

---

## 02 — Kullanıcı Keşfi (User Enumeration)

**T11 — Tüm kullanıcıları listele**
```powershell
# PowerView
Get-NetUser | select name, samaccountname

# ADModule
Get-ADUser -Filter * | select Name, SamAccountName
```
> Domain'deki tüm kullanıcıların listesi.

---

**T12 — Belirli bir kullanıcı hakkında bilgi al**
```powershell
# PowerView
Get-NetUser -Identity jdoe

# ADModule
Get-ADUser -Identity jdoe -Properties *
```
> Bir kullanıcının tüm özniteliklerini (attribute) gösterir.

---

**T13 — AdminCount=1 olan hesapları bul**
```powershell
# PowerView
Get-NetUser -AdminCount 1 | select name

# ADModule
Get-ADUser -Filter {AdminCount -eq 1} | select Name
```
> AdminSDHolder tarafından korunan ayrıcalıklı (privileged) hesaplar.

---

**T14 — SPN tanımlı hesapları bul (Kerberoasting)**
```powershell
# PowerView
Get-NetUser -SPN | select name, serviceprincipalname

# ADModule
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName
```
> Kerberoasting saldırısı için hedef hesaplar.

---

**T15 — Pre-Authentication gerektirmeyen hesapları bul (AS-REP Roasting)**
```powershell
# PowerView
Get-NetUser -PreauthNotRequired | select name

# ADModule
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $True} | select Name
```
> AS-REP Roasting saldırısı için hedef hesaplar.

---

**T16 — Aktif (enabled) kullanıcıları bul**
```powershell
# PowerView
Get-NetUser | ? {-not ($_.useraccountcontrol -band 2)} | select name

# ADModule
Get-ADUser -Filter {Enabled -eq $true} | select Name
```
> Devre dışı bırakılmamış (aktif) kullanıcılar.

---

**T17 — Parolası hiç süresi dolmayan hesapları bul**
```powershell
# PowerView
Get-NetUser | ? {$_.pwdlastset -eq 0} | select name

# ADModule
Get-ADUser -Filter {PasswordNeverExpires -eq $true} | select Name
```
> Uzun süredir değiştirilmemiş parolalar — önemli bir zafiyet noktasıdır.

---

**T18 — Son oturum açma (login) tarihlerini öğren**
```powershell
# PowerView
Get-NetUser | select name, lastlogon | sort lastlogon

# ADModule
Get-ADUser -Filter * -Properties LastLogonDate | select Name, LastLogonDate | sort LastLogonDate
```
> Aktif olmayan hesapları tespit etmek için kullanılır.

---

**T19 — Parolasını kendi değiştiremeyen kullanıcıları bul**
```powershell
# PowerView
Get-NetUser | ? {$_.useraccountcontrol -band 64} | select name

# ADModule
Get-ADUser -Filter {CannotChangePassword -eq $true} | select Name
```
> Servis hesapları (service account) genellikle bu şekilde yapılandırılır.

---

**T20 — Kilitlenmiş (locked out) hesapları bul**
```powershell
# PowerView
Get-NetUser | ? {$_.badpwdcount -gt 0} | select name, badpwdcount

# ADModule
Search-ADAccount -LockedOut | select Name, SamAccountName
```
> Kaba kuvvet (brute-force) denemelerini veya kilitli hesapları tespit etmek için kullanılır.

---

## 03 — Grup Keşfi (Group Enumeration)

**T21 — Tüm grupları listele**
```powershell
# PowerView
Get-NetGroup | select name

# ADModule
Get-ADGroup -Filter * | select Name
```
> Domain'deki tüm grupların listesi.

---

**T22 — Domain Admins üyelerini bul**
```powershell
# PowerView
Get-NetGroupMember -Identity "Domain Admins" | select MemberName

# ADModule
Get-ADGroupMember "Domain Admins" | select Name
```
> En yüksek yetkiye sahip (privileged) hesapların listesi.

---

**T23 — Enterprise Admins üyelerini bul**
```powershell
# PowerView
Get-NetGroupMember -Identity "Enterprise Admins" | select MemberName

# ADModule
Get-ADGroupMember "Enterprise Admins" | select Name
```
> Tüm forest üzerinde tam yetkiye sahip hesaplar.

---

**T24 — İç içe (nested) grup üyeliklerini bul**
```powershell
# PowerView
Get-NetGroupMember -Identity "Domain Admins" -Recurse | select MemberName

# ADModule
Get-ADGroupMember "Domain Admins" -Recursive | select Name
```
> Dolaylı yoldan Domain Admin yetkisine sahip hesapları bulmak için kullanılır.

---

**T25 — Bir kullanıcının üye olduğu tüm grupları bul**
```powershell
# PowerView
Get-DomainGroup -MemberIdentity "mmorgan"

# ADModule
Get-ADPrincipalGroupMembership jdoe | select Name
```
> Kullanıcının tüm grup üyeliklerini görmek için kullanılır.

---

**T26 — Adında "admin" geçen grupları bul**
```powershell
# PowerView
Get-NetGroup *admin*

# ADModule
Get-ADGroup -Filter {Name -like "*admin*"} | select Name
```
> Yönetici yetkisiyle ilişkili grupları keşfetmek için kullanılır.

---

**T27 — Bir bilgisayardaki yerel (local) grupları bul**
```powershell
# PowerView
Get-NetLocalGroup -ComputerName WS01

# ADModule
# Yerleşik: net localgroup \\WS01
Invoke-Command -ComputerName WS01 -ScriptBlock {Get-LocalGroup}
```
> Uzak makinedeki yerel grupların listesi.

---

**T28 — Yerel Administrators grubunun üyelerini bul**
```powershell
# PowerView
Get-NetLocalGroupMember -ComputerName WS01 -GroupName Administrators

# ADModule
Invoke-Command -ComputerName WS01 -ScriptBlock {Get-LocalGroupMember Administrators}
```
> Bir makinede yerel yönetici (local admin) olan hesaplar.

---

**T29 — Protected Users grubunu kontrol et**
```powershell
# PowerView
Get-NetGroupMember "Protected Users" | select MemberName

# ADModule
Get-ADGroupMember "Protected Users" | select Name
```
> Kimlik bilgisi hırsızlığına (credential theft) karşı ek korumaya sahip hesaplar.

---

**T30 — Boş grupları bul**
```powershell
# PowerView
Get-NetGroup | ? {-not $_.member} | select name

# ADModule
Get-ADGroup -Filter * | ? {-not (Get-ADGroupMember $_ -ErrorAction SilentlyContinue)} | select Name
```
> Üyesi olmayan gruplar — temizlik ve analiz için dikkate alınmalıdır.

---

## 04 — Bilgisayar Keşfi (Computer Enumeration)

**T31 — Tüm bilgisayarları listele**
```powershell
# PowerView
Get-NetComputer | select name

# ADModule
Get-ADComputer -Filter * | select Name
```
> Domain'e katılmış tüm bilgisayarların listesi.

---

**T32 — Sunucuları (Server) filtrele**
```powershell
# PowerView
Get-NetComputer -OperatingSystem "*server*" | select name, operatingsystem

# ADModule
Get-ADComputer -Filter {OperatingSystem -like "*server*"} -Properties OperatingSystem | select Name, OperatingSystem
```
> Yalnızca sunucu işletim sistemine sahip makineler.

---

**T33 — Aktif (ping yanıtı veren) bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -Ping | select name

# ADModule
Get-ADComputer -Filter {Enabled -eq $true} | select Name
```
> Şu anda açık ve erişilebilir olan makineler.

---

**T34 — Eski işletim sistemine sahip bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -OperatingSystem "*2003*" | select name, operatingsystem

# ADModule
Get-ADComputer -Filter {OperatingSystem -like "*2003*"} -Properties OperatingSystem
```
> Desteği sonlanmış (End-of-Life), yamasız sistemler — yüksek risk taşır.

---

**T35 — Bir bilgisayar hakkında tam bilgi al**
```powershell
# PowerView
Get-NetComputer -Identity WS01

# ADModule
Get-ADComputer WS01 -Properties *
```
> Bir makinenin tüm Active Directory öznitelikleri.

---

**Certification Authority (CA) nesnelerini bulma**
```powershell
Get-DomainObject -SearchBase "CN=Certification Authorities,CN=Public Key Services,CN=Services,CN=Configuration,DC=warzone,DC=oxsium,DC=local"
```
> AD CS sunucularını tespit etmek için kullanılır.

---

**T36 — Unconstrained Delegation etkin bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -Unconstrained | select name

# ADModule
Get-ADComputer -Filter {TrustedForDelegation -eq $true} | select Name
```
> TGT saklayabilen makineler — yüksek öncelikli saldırı hedefleridir.

---

**T37 — Constrained Delegation etkin bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -TrustedToAuth | select name, msds-allowedtodelegateto

# ADModule
Get-ADComputer -Filter {TrustedToAuthForDelegation -eq $true} -Properties msDS-AllowedToDelegateTo
```
> S4U2Proxy saldırısı için hedef sistemler.

---

**T38 — LAPS etkin bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -Properties ms-mcs-admpwd | ? {$_."ms-mcs-admpwd" -ne $null}

# ADModule
Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwd | ? {$_."ms-Mcs-AdmPwd" -ne $null}
```
> LAPS parolası okunabiliyorsa yerel yönetici (local admin) erişimi mümkündür.

---

**T39 — Bilgisayarların SPN değerlerini bul**
```powershell
# PowerView
Get-NetComputer | Select name,serviceprincipalname

# ADModule
Get-ADComputer -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName
```
> Makine hesaplarının Service Principal Name (SPN) kayıtları.

---

**T40 — Son 90 günde aktif olan bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -LastLogon 90

# ADModule
Get-ADComputer -Filter * -Properties LastLogonDate | ? {$_.LastLogonDate -gt (Get-Date).AddDays(-90)}
```
> Gerçek ortamda aktif olarak kullanılan makineleri belirlemek için kullanılır.

---

## 05 — ACL / İzinler (Permissions)

**T41 — Bir kullanıcı üzerindeki ACL kayıtlarını al**
```powershell
# PowerView
Get-ObjectAcl -SamAccountName jdoe -ResolveGUIDs
Get-ObjectAcl -SamAccountName jkimmich -ResolveGUIDs | Select objectsid,activedirectoryrights
Convert-SidToName S-1-5-21-3623811015-3361034348-30300820-1013

# ADModule
(Get-ACL "AD:$(Get-ADUser jdoe | select -ExpandProperty DistinguishedName)").Access
```
> Kullanıcı nesnesi üzerindeki tüm izinler.

---

**T42 — GenericAll iznine sahip ACL kayıtlarını bul**
```powershell
# PowerView
Get-ObjectAcl -ResolveGUIDs | ? {$_.ActiveDirectoryRights -eq "GenericAll"}

# ADModule
# Bu görev için PowerView daha uygundur
```
> Tam denetim izni — hedef nesne üzerinde her türlü işlem yapılabilir.

---

**T43 — WriteDACL iznini bul**
```powershell
# PowerView
Get-ObjectAcl -ResolveGUIDs | ? {$_.ActiveDirectoryRights -match "WriteDacl"}

# ADModule
# Bu görev için PowerView daha uygundur
```
> ACL değiştirme izni — kendi hesabınıza yetki (ör. Domain Admin) tanımlayabilirsiniz.

---

**T44 — ForceChangePassword iznini bul**
```powershell
# PowerView
Get-ObjectAcl -ResolveGUIDs | ? {$_.ObjectAceType -match "User-Force-Change-Password"}

# ADModule
# PowerView'a özeldir, ADModule ile doğrudan kontrol edilmez
```
> Başka bir kullanıcının parolasını sıfırlama izni.

---

**T45 — Tüm domain üzerindeki ilgi çekici ACL'leri bul**
```powershell
# PowerView
Find-InterestingDomainAcl -ResolveGUIDs

# ADModule
# PowerView'a özeldir
```
> Tüm domain genelinde istismar (exploitation) için kullanılabilir ACL kayıtları.

---

**T46 — GenericWrite iznini bul**
```powershell
# PowerView
Get-ObjectAcl -ResolveGUIDs | ? {$_.ActiveDirectoryRights -match "GenericWrite"}

# ADModule
# PowerView daha uygundur
```
> Öznitelik yazma izni — SPN ekleyip Kerberoasting yapmak mümkündür.

---

**T47 — Domain kökü (root) üzerindeki ACL kayıtları**
```powershell
# PowerView
Get-ObjectAcl -DistinguishedName "DC=corp,DC=local" -ResolveGUIDs

# ADModule
(Get-ACL "AD:DC=corp,DC=local").Access
```
> Domain kökü üzerindeki kritik izinler.

---

**T48 — DCSync iznini bul**
```powershell
# PowerView
Get-ObjectAcl -DistinguishedName "DC=corp,DC=local" -ResolveGUIDs | ? {$_.ObjectAceType -match "DS-Replication-Get-Changes"}

# ADModule
(Get-ACL "AD:DC=corp,DC=local").Access | ? {$_.ActiveDirectoryRights -match "ExtendedRight"}
```
> DS-Replication izni — parola hash'lerini çekmek (dump) mümkündür.

---

**T49 — Bir grup üzerindeki ACL kayıtlarını al**
```powershell
# PowerView
Get-ObjectAcl -SamAccountName "Domain Admins" -ResolveGUIDs

# ADModule
(Get-ACL "AD:$(Get-ADGroup 'Domain Admins' | select -ExpandProperty DistinguishedName)").Access
```
> Gruba üye ekleyebilen kullanıcıları tespit etmek için kullanılır.

---

**T50 — AddMember iznini bul**
```powershell
# PowerView
Get-ObjectAcl -ResolveGUIDs | ? {$_.ActiveDirectoryRights -match "WriteProperty" -and $_.ObjectAceType -match "member"}

# ADModule
# PowerView daha uygundur
```
> Gruba kendi kendine üye ekleyebilecek hesaplar.

---

## 06 — Trust ve Forest

**T51 — Domain trust ilişkilerini bul**
```powershell
# PowerView
Get-NetDomainTrust

# ADModule
Get-ADTrust -Filter *
```
> Tüm trust ilişkilerinin yönünü ve türünü gösterir.

---

**T52 — Forest trust ilişkilerini bul**
```powershell
# PowerView
Get-NetForestTrust

# ADModule
Get-ADTrust -Filter {ForestTransitive -eq $true}
```
> Forest'lar arası trust ilişkileri.

---

**T53 — External trust ilişkilerini bul**
```powershell
# PowerView
Get-NetDomainTrust | ? {$_.TrustType -eq "External"}

# ADModule
Get-ADTrust -Filter {TrustType -eq "External"}
```
> Harici domain'lerle kurulan trust ilişkileri.

---

**T54 — SID Filtering durumunu kontrol et**
```powershell
# PowerView
Get-NetDomainTrust | select SourceName, TargetName, TrustAttributes

# ADModule
Get-ADTrust -Filter * | select Name, SIDFilteringForestAware, SIDFilteringQuarantined
```
> SID Filtering devre dışıysa SID History saldırısı mümkündür.

---

**T55 — Bidirectional (çift yönlü) trust ilişkilerini bul**
```powershell
# PowerView
Get-NetDomainTrust | ? {$_.TrustDirection -eq "Bidirectional"}

# ADModule
Get-ADTrust -Filter {TrustDirection -eq 3}
```
> Çift yönlü trust — her iki domain arasında yanal hareket (lateral movement) mümkündür.

---

**T56 — Trust haritasını çıkar**
```powershell
# PowerView
Invoke-MapDomainTrust

# ADModule
Get-ADTrust -Filter * | select Source, Target, Direction, TrustType
```
> Tüm trust yollarının haritasını çıkarır.

---

**T57 — Tüm forest içindeki kullanıcıları listele**
```powershell
# PowerView
Get-NetForestDomain | % {Get-NetUser -Domain $_} | select name, domain

# ADModule
(Get-ADForest).Domains | % {Get-ADUser -Filter * -Server $_ | select Name}
```
> Forest içindeki tüm domain'lerin kullanıcılarını listeler.

---

**T58 — Child domain'leri bul**
```powershell
# PowerView
Get-NetDomainTrust | ? {$_.TrustType -eq "ParentChild"}

# ADModule
(Get-ADDomain).SubordinateReferences
```
> Parent domain altındaki alt (child) domain'ler.

---

**T59 — Selective Authentication durumunu kontrol et**
```powershell
# PowerView
Get-NetDomainTrust | select TargetName, TrustAttributes

# ADModule
Get-ADTrust -Filter * | select Name, SelectiveAuthentication
```
> Selective Authentication etkin değilse tüm kullanıcılar kimlik doğrulaması yapabilir.

---

**T60 — Forest'ların Global Catalog sunucularını bul**
```powershell
# PowerView
Get-NetForest | select GlobalCatalogs

# ADModule
(Get-ADForest).GlobalCatalogs
```
> Global Catalog sunucuları tüm forest bilgilerini barındırır.

---

## 07 — GPO Keşfi (GPO Enumeration)

**T61 — Tüm GPO'ları listele**
```powershell
# PowerView
Get-NetGPO | select DisplayName, WhenCreated

# ADModule
Get-GPO -All | select DisplayName, CreationTime
```
> Domain'deki tüm Group Policy Object (GPO) kayıtları.

---

**T62 — Bir bilgisayara uygulanan GPO'ları bul**
```powershell
# PowerView
Get-NetGPO -ComputerName WS01

# ADModule
Get-GPResultantSetOfPolicy -Computer WS01 -ReportType Html -Path C:\gpo_report.html
```
> Bir makineye hangi GPO'ların uygulandığını görmek için kullanılır.

---

**T63 — Bir kullanıcıya uygulanan GPO'ları bul**
```powershell
# PowerView
Get-NetGPO -UserName jdoe

# ADModule
Get-GPResultantSetOfPolicy -User jdoe -ReportType Html -Path C:\gpo_user.html
```
> Bir kullanıcıya uygulanan GPO'ları görmek için kullanılır.

---

**T64 — GPO üzerindeki ACL kayıtlarını bul**
```powershell
# PowerView
Get-NetGPO | % {Get-ObjectAcl -ResolveGUIDs -Name $_.displayname}

# ADModule
Get-GPO -All | % {(Get-ACL "AD:CN={$($_.Id)},CN=Policies,...").Access}
```
> GPO'ları değiştirebilecek yetkiye sahip kullanıcıları bulmak için kullanılır.

---

**T65 — Restricted Groups GPO'larını bul**
```powershell
# PowerView
Get-NetGPOGroup

# ADModule
# GPO raporlarında manuel inceleme gerekir
```
> Yerel yönetici (local admin) ekleyen GPO'lar — yanal hareket için önemlidir.

---

**T66 — OU'ya bağlanmış GPO'ları bul**
```powershell
# PowerView
Get-NetOU | select name, gplink

# ADModule
Get-ADOrganizationalUnit -Filter * -Properties LinkedGroupPolicyObjects | select Name, LinkedGroupPolicyObjects
```
> Hangi OU'nun hangi GPO'ya bağlı olduğunu görmek için kullanılır.

---

**T67 — GPO ile yerel admin yetkisi verilen bilgisayarları bul**
```powershell
# PowerView
Find-GPOLocation -UserName jdoe -Verbose

# ADModule
# PowerView'a özeldir
```
> Bir kullanıcının GPO aracılığıyla yerel yönetici olduğu makineler.

---

**T68 — GPO ile belirli bir gruba yerel admin yetkisi verilen makineleri bul**
```powershell
# PowerView
Find-GPOLocation -GroupName "Domain Admins"

# ADModule
# PowerView'a özeldir
```
> Bir grubun GPO aracılığıyla yerel yönetici olduğu makineler.

---

**T69 — AppLocker politikasını kontrol et**
```powershell
# PowerView
Get-NetGPO | ? {$_.gpcmachineextensionnames -match "AppLocker"}

# ADModule
Get-AppLockerPolicy -Effective | select -ExpandProperty RuleCollections
```
> Hangi uygulamaların çalıştırılmasına izin verildiğini gösterir.

---

**T70 — GPO'ların son değiştirilme tarihini gör**
```powershell
# PowerView
Get-NetGPO | select DisplayName, WhenChanged

# ADModule
Get-GPO -All | select DisplayName, ModificationTime
```
> Yakın zamanda değiştirilmiş GPO'lar şüpheli olabilir.

---

## 08 — Kerberos Saldırıları (Kerberos Attacks)

**T71 — Kerberoastable hesapları bul**
```powershell
# PowerView
Get-NetUser -SPN | select name, serviceprincipalname

# ADModule
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName | select Name, ServicePrincipalName
```
> SPN tanımlı kullanıcı hesapları — TGS bileti alınıp çevrimdışı (offline) kırılabilir.

---

**T72 — AS-REP Roastable hesapları bul**
```powershell
# PowerView
Get-NetUser -PreauthNotRequired | select name

# ADModule
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $True} | select Name
```
> Pre-Authentication gerektirmeyen hesaplar — AS-REP hash'i doğrudan alınabilir.

---

**T73 — Unconstrained Delegation etkin bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -Unconstrained | select name

# ADModule
Get-ADComputer -Filter {TrustedForDelegation -eq $true} | select Name
```
> Bu makinelere erişim sağlandığında onlara bağlanan kullanıcıların TGT biletleri elde edilebilir.

---

**T74 — Constrained Delegation etkin bilgisayarları bul**
```powershell
# PowerView
Get-NetComputer -TrustedToAuth | select name, "msds-allowedtodelegateto"

# ADModule
Get-ADComputer -Filter {TrustedToAuthForDelegation -eq $true} -Properties msDS-AllowedToDelegateTo | select Name, msDS-AllowedToDelegateTo
```
> S4U2Proxy — belirli servislere delegation yapılması mümkündür.

---

**T75 — Constrained Delegation etkin kullanıcıları bul**
```powershell
# PowerView
Get-NetUser -TrustedToAuth | select name, "msds-allowedtodelegateto"

# ADModule
Get-ADUser -Filter {TrustedToAuthForDelegation -eq $true} -Properties msDS-AllowedToDelegateTo
```
> Kullanıcı hesaplarındaki Constrained Delegation yapılandırmaları.

---

**T76 — Resource-Based Constrained Delegation (RBCD)**
```powershell
# PowerView
Get-NetComputer | select name, "msds-allowedtoactonbehalfofotheridentity"

# ADModule
Get-ADComputer -Filter * -Properties msDS-AllowedToActOnBehalfOfOtherIdentity | ? {$_."msDS-AllowedToActOnBehalfOfOtherIdentity" -ne $null}
```
> RBCD yapılandırması — GenericWrite yetkisiyle istismar edilebilir.

---

**T77 — `krbtgt` hesabı hakkında bilgi al**
```powershell
# PowerView
Get-NetUser -UserName krbtgt

# ADModule
Get-ADUser krbtgt -Properties *
```
> Golden Ticket oluşturmak için `krbtgt` hesabının hash'i gereklidir.

---

**T78 — Yüksek değerli SPN'leri bul**
```powershell
# PowerView
Get-NetUser -SPN | ? {$_.serviceprincipalname -match "MSSQL|HTTP|Exchange|FTP"}

# ADModule
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName | ? {$_.ServicePrincipalName -match "MSSQL|HTTP|Exchange"}
```
> Kritik servislere ait SPN kayıtları daha yüksek önceliğe sahiptir.

---

**T79 — Delegation için izin verilen servisleri bul**
```powershell
# PowerView
Get-NetComputer -TrustedToAuth | select name, "msds-allowedtodelegateto" | % {$_."msds-allowedtodelegateto"}

# ADModule
Get-ADComputer -Filter {TrustedToAuthForDelegation -eq $true} -Properties msDS-AllowedToDelegateTo | select -ExpandProperty msDS-AllowedToDelegateTo
```
> Delegation izni bulunan spesifik servislerin listesi.

---

**T80 — Kerberos Politikasını (Kerberos Policy) öğren**
```powershell
# PowerView
(Get-DomainPolicy)."Kerberos Policy"

# ADModule
Get-ADDefaultDomainPasswordPolicy | select MaxTicketAge, MaxRenewAge
```
> Bilet geçerlilik ve yenileme süreleri — Silver/Golden Ticket için önemlidir.

---

## 09 — Oturum ve Bağlantı Keşfi (Session & Logon)

**T81 — Aktif ağ oturumlarını (session) bul**
```powershell
# PowerView
Get-NetSession -ComputerName DC01

# ADModule
# PowerView'a özeldir — NetSessionEnum API kullanır
```
> DC'ye bağlı aktif oturumlar.

---

**T82 — Şu anda oturum açmış kullanıcıları bul**
```powershell
# PowerView
Get-NetLoggedon -ComputerName WS01

# ADModule
Invoke-Command -ComputerName WS01 -ScriptBlock {query user}
```
> Bir makinede aktif olarak oturumu açık olan kullanıcılar.

---

**T83 — Yerel admin olduğun makineleri bul**
```powershell
# PowerView
Find-LocalAdminAccess

# ADModule
# PowerView'a özeldir
```
> Mevcut oturum ile yerel yönetici erişimine sahip olunan makineler.

---

**T84 — Domain Admin oturumlarını bul**
```powershell
# PowerView
Find-DomainUserLocation -UserGroupIdentity "Domain Admins"

# ADModule
# PowerView'a özeldir
```
> Domain Admin'lerin hangi makinelerde oturum açtığını bulmak için (ör. Pass-the-Hash).

---

**T85 — Belirli bir kullanıcının oturumunu bul**
```powershell
# PowerView
Find-DomainUserLocation -UserName jdoe

# ADModule
# PowerView'a özeldir
```
> Hedef kullanıcının şu anda hangi makinede oturum açtığını bulmak için kullanılır.

---

**T86 — Domain Admins oturumlarını sessiz (stealth) şekilde bul**
```powershell
# PowerView
Find-DomainUserLocation -Stealth -UserGroupIdentity "Domain Admins"

# ADModule
# PowerView'a özeldir
```
> Daha az günlük (log) oluşturmak için stealth modu.

---

**T87 — SMB paylaşımlarını (share) bul**
```powershell
# PowerView
Find-DomainShare

# ADModule
# PowerView'a özeldir
```
> Domain genelindeki tüm paylaşılan klasörler.

---

**T88 — Erişilebilir paylaşımları bul**
```powershell
# PowerView
Find-DomainShare -CheckShareAccess

# ADModule
# PowerView'a özeldir
```
> Mevcut kullanıcı tarafından erişilebilen paylaşımlar.

---

**T89 — Paylaşımlarda ilgi çekici dosyaları bul**
```powershell
# PowerView
Find-InterestingDomainShareFile -Include *.ps1, *.bat, *.config, *.xml

# ADModule
# PowerView'a özeldir
```
> Parola veya yapılandırma bilgisi içerebilecek dosyaları bulmak için kullanılır.

---

**T90 — WMI ile uzak makinedeki işlemleri (process) gör**
```powershell
# PowerView
# Uygulanamaz (N/A)

# ADModule / Yerleşik
Get-WmiObject -Class Win32_Process -ComputerName WS01 | select Name, ProcessId
```
> Uzak makinede çalışan işlemlerin listesi.

---

## 10 — İleri Düzey Teknikler (Advanced Techniques)

**T91 — AdminSDHolder tarafından korunan hesapları bul**
```powershell
# PowerView
Get-NetUser -AdminCount 1 | select name, admincount

# ADModule
Get-ADUser -Filter {AdminCount -eq 1} | select Name
```
> AdminSDHolder tarafından ACL'si düzenli olarak sıfırlanan hesaplar.

---

**T92 — Schema Admins grubunu bul**
```powershell
# PowerView
Get-NetGroupMember "Schema Admins" | select MemberName

# ADModule
Get-ADGroupMember "Schema Admins" | select Name
```
> AD şemasını değiştirebilecek hesaplar — çok nadir kullanılmalıdır.

---

**T93 — Fine-Grained Password Policy (PSO) politikalarını bul**
```powershell
# PowerView
Get-NetFineGrainedPasswordPolicy

# ADModule
Get-ADFineGrainedPasswordPolicy -Filter *
```
> Farklı kullanıcılar veya gruplar için tanımlanmış özel parola politikaları.

---

**T94 — `ms-DS-MachineAccountQuota` değerini kontrol et**
```powershell
# PowerView
Get-NetDomain | select ms-DS-MachineAccountQuota

# ADModule
Get-ADObject -Identity "DC=corp,DC=local" -Properties ms-DS-MachineAccountQuota | select ms-DS-MachineAccountQuota
```
> Varsayılan değeri 10'dur — her standart kullanıcı 10 adet makine hesabı oluşturabilir (RBCD saldırıları için önemlidir).

---

**T95 — AD Recycle Bin durumunu kontrol et**
```powershell
# PowerView
# Uygulanamaz (N/A)

# ADModule
Get-ADOptionalFeature -Filter {Name -eq "Recycle Bin Feature"} | select Name, EnabledScopes
```
> Recycle Bin etkinse silinmiş AD nesneleri geri yüklenebilir.

---

**T96 — Silinmiş AD nesnelerini bul**
```powershell
# PowerView
# Uygulanamaz (N/A)

# ADModule
Get-ADObject -Filter {Deleted -eq $true} -IncludeDeletedObjects | select Name, Deleted, WhenChanged
```
> Geri getirilebilecek silinmiş hesaplar ve nesneler.

---

**T97 — Shadow Credentials özniteliğini kontrol et**
```powershell
# PowerView
Get-NetUser | select name, "msDS-KeyCredentialLink"

# ADModule
Get-ADUser -Filter * -Properties msDS-KeyCredentialLink | ? {$_."msDS-KeyCredentialLink" -ne $null}
```
> Shadow Credentials saldırısı için yapılandırma kontrolü.

---

**T98 — BloodHound için veri topla**
```powershell
# PowerView / SharpHound
Invoke-BloodHound -CollectionMethod All -OutputDirectory C:\temp\

# ADModule
# BloodHound collector aracı ayrıca gereklidir
```
> Saldırı yolu (attack path) analizi için BloodHound verisi toplar.

---

**T99 — Ayrıcalıklı hesapların son aktif tarihini kontrol et**
```powershell
# PowerView
Get-NetUser -AdminCount 1 | select name, lastlogon | sort lastlogon

# ADModule
Get-ADUser -Filter {AdminCount -eq 1} -Properties LastLogonDate | select Name, LastLogonDate | sort LastLogonDate
```
> Uzun süredir kullanılmayan ayrıcalıklı (privileged) hesapları tespit eder.

---

**T100 — Tüm domain'in genel istatistiklerini çıkar**
```powershell
# PowerView
@{
    Users     = (Get-NetUser).Count
    Groups    = (Get-NetGroup).Count
    Computers = (Get-NetComputer).Count
    DAs       = (Get-NetGroupMember "Domain Admins").Count
}

# ADModule
[PSCustomObject]@{
    Users     = (Get-ADUser -Filter *).Count
    Groups    = (Get-ADGroup -Filter *).Count
    Computers = (Get-ADComputer -Filter *).Count
    DAs       = (Get-ADGroupMember "Domain Admins").Count
}
```
> Domain'in genel durumunun anlık özeti (snapshot).

---

## Kurulum Hatırlatması

**PowerView yükleme:**
```powershell
IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')
# veya yerel dosyadan
Import-Module .\PowerView.ps1
```

**ADModule yükleme:**
```powershell
Import-Module .\Microsoft.ActiveDirectory.Management.dll
Import-Module .\ActiveDirectory\ActiveDirectory.psd1
```

> ⚠️ Bu görevler **yalnızca yetkili laboratuvar ve eğitim ortamlarında** (lab, TryHackMe, HackTheBox, CRTE/CRTO) kullanılmak üzere hazırlanmıştır.
