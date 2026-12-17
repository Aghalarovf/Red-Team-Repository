# ESC13 — Gruba Bağlı Sertifika Yayınlama İlkesi (`Issuance Policy` ve `msDS-OIDToGroupLink`)

---

## Genel Bakış ve Teknik Mekanizma

**ESC13**, Active Directory Certificate Services (AD CS) içindeki bir sertifika şablonunun, **Kimlik Doğrulama Mekanizması Güvencesi (Authentication Mechanism Assurance — AMA)** özelliği aracılığıyla ayrıcalıklı bir Active Directory Evrensel Güvenlik Grubuna (Universal Security Group) bağlı bir **Yayınlama İlkesi (Issuance Policy)** içermesi durumundan kaynaklanan yetki yükseltme riskidir.

Microsoft, AMA özelliğini akıllı kart veya yüksek güvenceli sertifikalarla oturum açan kullanıcılara dinamik olarak ek grup üyeliği (ve dolayısıyla ek erişim yetkisi) kazandırmak için tasarlamıştır. Ancak gruba bağlı bu yayınlama ilkesini içeren bir sertifika şablonuna düşük yetkili kullanıcıların kayıt (enrollment) yapabilmesi halinde, ilgili kullanıcılar **Active Directory'de o grubun statik üyesi olmasalar bile**, Kerberos PKINIT kimlik doğrulaması sırasında o grubun SID'ini Kerberos biletlerine (TGT PAC) dahil ettirebilirler.

### Teknik İşleyiş Zinciri (AMA & `msDS-OIDToGroupLink`)

```text
[1] Sertifika Şablonu (pKICertificateTemplate)
    ├── nTSecurityDescriptor      : Düşük yetkili kullanıcıya Enroll izni
    ├── pKIExtendedKeyUsage       : Client Authentication / PKINIT destekli
    └── msPKI-Certificate-Policy  : OID (örn. 1.3.6.1.4.1.311.21.8.xxx)
                                       |
                                       v
[2] OID Nesnesi (CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=...)
    ├── objectClass               : msPKI-Enterprise-Oid
    ├── flags                     : 2 (Issuance Policy)
    ├── msPKI-Cert-Template-OID   : 1.3.6.1.4.1.311.21.8.xxx
    └── msDS-OIDToGroupLink       : CN=AMA-Privileged-Group,OU=Groups,DC=corp,DC=local
                                       |
                                       v
[3] Hedef Evrensel Güvenlik Grubu (Universal Security Group)
    ├── groupType                 : -2147483640 (Universal Security Group)
    ├── member                    : (Boş — AD şema kısıtı gereği)
    ├── msDS-OIDToGroupLinkBl     : (Geri bağlantı / Backlink)
    └── memberOf / ACL'ler        : Ayrıcalıklı bir gruba üye veya kritik AD/sunucu yetkileri var
                                       |
                                       v
[4] Kerberos PKINIT Oturum Açma (KDC)
    └── Kullanıcı sertifika ile TGT talep eder -> KDC sertifikadaki Certificate Policies
        (2.5.29.32) OID'sini okur -> msDS-OIDToGroupLink grubunun SID'ini kullanıcının
        TGT PAC (Privilege Attribute Certificate) yapısına dinamik olarak ekler.
```

### Önemli Mimari Ayrıntılar

- **Yalnızca Kerberos (PKINIT) İçin Geçerlidir:** `msDS-OIDToGroupLink` çözümlemesi ve PAC içerisine grup SID'i enjeksiyonu **KDC** tarafından Kerberos PKINIT kimlik doğrulaması sırasında gerçekleştirilir. Schannel (LDAPS/TLS) tabanlı sertifika doğrulamalarında bu dinamik grup SID'i eklenmez.
- **Evrensel Grup ve Boş `member` Kısıtı:** Active Directory, `msDS-OIDToGroupLink` özniteliğinin yalnızca **Evrensel Güvenlik Gruplarına (Universal Security Group)** bağlanmasına ve bu grubun `member` özniteliğinin **boş** olmasına izin verir. Ancak bu boş Evrensel Grup:
  - Doğrudan AD nesneleri, GPO'lar, CA veya sunucular üzerinde yüksek yetkili ACL'lere sahip olabilir, **veya**
  - `memberOf` özniteliği üzerinden başka bir ayrıcalıklı güvenlik grubuna (örneğin `Enterprise Admins` veya özel bir Tier-0 yönetici grubuna) üye yapılmış olabilir.
- **İkincil Risk (ACL Zayıflığı):** Düşük yetkili bir kullanıcının `CN=OID,CN=Public Key Services,...` kapsayıcısı veya belirli bir `msPKI-Enterprise-Oid` nesnesi üzerinde `WriteProperty` / `GenericWrite` iznine sahip olması durumunda, mevcut zararsız bir yayınlama ilkesi sonradan ayrıcalıklı bir Evrensel Gruba bağlanabilir.

---

## Zafiyet Koşulları ve Kritik Öznitelikler / Yapılandırmalar

ESC13 koşulunun oluşması için hem **sertifika şablonu** hem de **OID/Grup bağlantısı** tarafında aşağıdaki şartların bir arada sağlanması gerekir:

### 1. Sertifika Şablonu Koşulları

| Öznitelik | Zafiyet Koşulu |
| :--- | :--- |
| **Yayınlama Durumu** | Şablon, etkin bir Enterprise CA'nın (`pKIEnrollmentService`) `certificateTemplates` listesinde yayınlanmış olmalıdır. |
| **`nTSecurityDescriptor`** | Düşük yetkili bir kullanıcı veya grup (ör. `Domain Users`, `Authenticated Users`) şablon üzerinde `Enroll` (GUID: `0e10c968-78fb-11d2-90d4-00c04f79dc55`) veya `AutoEnroll` iznine sahip olmalıdır. |
| **`pKIExtendedKeyUsage` / `msPKI-Certificate-Application-Policy`** | Kerberos PKINIT kimlik doğrulamasına izin veren EKU'lardan en az biri bulunmalıdır: Client Authentication (`1.3.6.1.5.5.7.3.2`), PKINIT Client Authentication (`1.3.6.1.5.2.3.4`), Smart Card Logon (`1.3.6.1.4.1.311.20.2.2`), Any Purpose (`2.5.29.37.0`) veya boş EKU (SubCA). |
| **`msPKI-Enrollment-Flag`** | Yönetici onayı (`CT_FLAG_PEND_ALL_REQUESTS` — `0x00000002`) etkin **olmamalıdır**. |
| **`msPKI-RA-Signature`** | `0` veya tanımsız olmalıdır (kayıt aracısı imzası zorunlu olmamalıdır). |
| **`msPKI-Certificate-Policy`** | `msDS-OIDToGroupLink` özniteliği dolu olan bir `msPKI-Enterprise-Oid` nesnesinin OID değerini içermelidir. |

### 2. OID Nesnesi ve Hedef Grup Koşulları

- **LDAP Kapsayıcı Yolu:**
  `CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=<domain>,DC=<tld>`
- **OID Nesnesi Öznitelikleri:**
  - `objectClass`: `msPKI-Enterprise-Oid`
  - `flags`: `2` (Issuance Policy / Yayınlama İlkesi)
  - `msPKI-Cert-Template-OID`: Şablondaki `msPKI-Certificate-Policy` ile eşleşen OID değeri
  - `msDS-OIDToGroupLink`: Ayrıcalıklı bir Evrensel Güvenlik Grubunun Distinguished Name (DN) değeri
- **Bağlı Grup Öznitelikleri:**
  - `msDS-OIDToGroupLinkBl` (Backlink) özniteliği ilgili OID nesnesini işaret eder.
  - Grup, doğrudan veya iç içe grup üyeliği (`memberOf`) aracılığıyla düşük yetkili kullanıcının normalde sahip olmadığı ayrıcalıklara sahiptir.

---

## Denetim ve Yapılandırma Kontrolü (Auditing)

Aşağıdaki PowerShell ve `certutil` komutları ile Active Directory ortamındaki tüm `msDS-OIDToGroupLink` bağlantıları, ilişkili gruplar ve bu OID'leri kullanan sertifika şablonları denetlenebilir.

### 1. Gruba Bağlı Tüm Yayınlama İlkelerini (Issuance Policy) Listeleme

```powershell
Import-Module ActiveDirectory

$configNC = (Get-ADRootDSE).configurationNamingContext
$oidBase  = "CN=OID,CN=Public Key Services,CN=Services,$configNC"

# msDS-OIDToGroupLink özniteliği dolu olan tüm OID nesnelerini getir
$linkedOids = Get-ADObject -SearchBase $oidBase `
    -LDAPFilter "(&(objectClass=msPKI-Enterprise-Oid)(msDS-OIDToGroupLink=*))" `
    -Properties displayName, msPKI-Cert-Template-OID, msDS-OIDToGroupLink, flags

$linkedOids | Select-Object Name, displayName, msPKI-Cert-Template-OID, msDS-OIDToGroupLink, flags | Format-Table -AutoSize
```

### 2. Bağlı Grupların Ayrıcalıklarını ve Üyeliklerini Kontrol Etme

```powershell
# msDS-OIDToGroupLinkBl (backlink) özniteliği dolu olan tüm grupları bul
Get-ADGroup -LDAPFilter "(msDS-OIDToGroupLinkBl=*)" -Properties msDS-OIDToGroupLinkBl, memberOf, groupScope, groupCategory |
    Select-Object Name, DistinguishedName, groupScope, memberOf, msDS-OIDToGroupLinkBl | Format-List
```

### 3. Gruba Bağlı OID'leri Kullanan Sertifika Şablonlarını Korele Etme

```powershell
$templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
$enrollBase    = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"

# Yayınlanmış şablonların listesini al
$publishedTemplates = (Get-ADObject -SearchBase $enrollBase -LDAPFilter "(objectClass=pKIEnrollmentService)" -Properties certificateTemplates).certificateTemplates | Sort-Object -Unique

$oidMap = @{}
foreach ($oid in $linkedOids) {
    $oidMap[$oid.'msPKI-Cert-Template-OID'] = $oid.'msDS-OIDToGroupLink'
}

# msPKI-Certificate-Policy özniteliği dolu olan şablonları tara
$templates = Get-ADObject -SearchBase $templatesBase `
    -LDAPFilter "(&(objectClass=pKICertificateTemplate)(msPKI-Certificate-Policy=*))" `
    -Properties cn, displayName, msPKI-Certificate-Policy, pKIExtendedKeyUsage, msPKI-Enrollment-Flag, msPKI-RA-Signature

foreach ($tpl in $templates) {
    foreach ($policyOid in $tpl.'msPKI-Certificate-Policy') {
        if ($oidMap.ContainsKey($policyOid)) {
            [PSCustomObject]@{
                TemplateName       = $tpl.cn
                PublishedOnCA      = ($publishedTemplates -contains $tpl.cn)
                PolicyOID          = $policyOid
                LinkedGroupDN      = $oidMap[$policyOid]
                EKUs               = ($tpl.pKIExtendedKeyUsage -join ", ")
                ManagerApproval    = [bool]($tpl.'msPKI-Enrollment-Flag' -band 2)
                RASignatureReq     = $tpl.'msPKI-RA-Signature'
            }
        }
    }
} | Format-Table -AutoSize
```

### 4. `CN=OID` Kapsayıcısı ACL Denetimi ve `certutil` Kontrolü

```powershell
# CN=OID kapsayıcısı ve altındaki OID nesnelerinde standart dışı yazma izinlerini kontrol et
Get-ADObject -SearchBase $oidBase -LDAPFilter "(objectClass=msPKI-Enterprise-Oid)" | ForEach-Object {
    $acl = Get-Acl "AD:\$($_.DistinguishedName)"
    $acl.Access | Where-Object {
        $_.ActiveDirectoryRights -match "GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty" -and
        $_.IdentityReference -notmatch "Domain Admins|Enterprise Admins|SYSTEM|Administrators"
    } | Select-Object @{N='OIDObject';E={$_.Name}}, IdentityReference, ActiveDirectoryRights
}
```

```cmd
:: Komut satırından OID ve şablon bilgilerini hızlı inceleme
certutil -oid
certutil -dstemplate <SablonAdi>
```

---

## Risk ve Etki Analizi

ESC13, özellikle **tespit edilmesi zor (stealth)** bir yetki yükseltme mekanizması olması sebebiyle yüksek risk taşır:

- **Grup Üyeliği Denetimlerini Atlatma:** Saldırgan veya yetkisiz kullanıcı hiçbir zaman ayrıcalıklı grubun `member` listesine eklenmez. Bu nedenle periyodik `Get-ADGroupMember` kontrolleri veya AD grup değişikliği alarmları (Event ID `4728`, `4732`, `4756`) tetiklenmez.
- **Dinamik Yetki Yükseltme:** Ayrıcalıklı grubun SID'i yalnızca sertifika tabanlı Kerberos TGT (PAC) içinde yer alır. Eğer bağlı Evrensel Grup Tier-0 yetkilerine (ör. `Enterprise Admins` üyeliği, DC üzerinde `WriteDACL`/DCSync yetkisi, GPO düzenleme hakkı veya kritik sunucularda yerel yönetici hakkı) sahipse, düşük yetkili bir kullanıcı doğrudan etki alanı veya orman düzeyinde tam kontrol elde edebilir.
- **Gözden Kaçan Eski AMA Yapılandırmaları:** Yıllar önce test amaçlı veya akıllı kart pilot projesi kapsamında yapılandırılıp unutulmuş `msDS-OIDToGroupLink` bağlantıları, ortamda fark edilmeyen gizli yetki yükseltme yolları bırakabilir.

---

## Tespit ve İzleme (Event ID'ler ve Loglama)

| Kaynak / Günlük | Event ID | Açıklama ve Tespit Senaryosu |
| :--- | :---: | :--- |
| **Security (Directory Service)** | `5136` | Bir `msPKI-Enterprise-Oid` nesnesinde `msDS-OIDToGroupLink` özniteliğinin eklenmesi/değiştirilmesi veya bir `pKICertificateTemplate` nesnesinde `msPKI-Certificate-Policy` özniteliğinin güncellenmesi. |
| **Security (AD CS)** | `4886` / `4887` | Gruba bağlı Yayınlama İlkesi içeren kritik şablon üzerinden sertifika talebi ve yayınlanması. |
| **Security (AD CS)** | `4898` / `4899` | CA tarafından şablonun yüklenmesi veya şablon yapılandırmasının güncellenmesi. |
| **Security (KDC)** | `4768` | Kerberos PKINIT (`PreAuthType: 15, 16, 17`) ile TGT talebi. Özellikle normalde akıllı kart kullanmayan standart kullanıcıların PKINIT TGT alması anomali olarak izlenmelidir. |
| **Security (Logon)** | `4624` / `4627` | `4627` (Group Membership Information) olayında, oturum açan kullanıcının erişim belirtecinde (token) bir `msDS-OIDToGroupLink` grubunun SID'inin görünmesi; kullanıcının statik grup üyeliği ile karşılaştırıldığında AMA tabanlı yetki kazanımını doğrudan gösterir. |

---

## Sıkılaştırma ve İyileştirme (Hardening & Remediation)

1. **Gereksiz `msDS-OIDToGroupLink` Bağlantılarını Kaldırma:**
   Aktif olarak kullanılmayan tüm `msDS-OIDToGroupLink` değerlerini ilgili `msPKI-Enterprise-Oid` nesnelerinden temizleyin.

   ```powershell
   # Örnek: Kullanılmayan bir OID üzerindeki msDS-OIDToGroupLink özniteliğini temizleme
   Set-ADObject -Identity "CN=<OID-Nesne-Adi>,CN=OID,CN=Public Key Services,CN=Services,$configNC" -Clear "msDS-OIDToGroupLink"
   ```

2. **Şablon Kayıt (Enrollment) İzinlerini Sıkılaştırma:**
   Gruba bağlı yayınlama ilkesi içeren sertifika şablonlarında `Domain Users` veya `Authenticated Users` gruplarının `Enroll`/`AutoEnroll` izinlerini kaldırın; yalnızca ilgili yüksek güvenceli kimlik doğrulama mekanizmasını (ör. donanımsal akıllı kart) kullanması gereken dar bir kullanıcı grubuna izin verin.
3. **CA Yönetici Onayı veya Kayıt Aracısı Zorunluluğu:**
   Ayrıcalıklı AMA şablonlarında `CT_FLAG_PEND_ALL_REQUESTS` (CA Certificate Manager Approval) bayrağını etkinleştirin veya `msPKI-RA-Signature >= 1` ile yetkili bir Enrollment Agent imzası zorunlu kılın.
4. **`CN=OID` Kapsayıcısı ACL Sıkılaştırması:**
   `CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,...` kapsayıcısı ve altındaki tüm `msPKI-Enterprise-Oid` nesnelerinde yazma (`WriteProperty`, `GenericWrite`, `WriteDACL`, `WriteOwner`) izinlerini yalnızca `Enterprise Admins`, `Domain Admins` (Forest Root) ve `SYSTEM` ile sınırlandırın.
5. **Katmanlama (Tiering) Uyumluluğu:**
   Bir Evrensel Grubun sahip olduğu yetki seviyesi ile o gruba bağlı OID'yi veren sertifika şablonunun kayıt izinleri aynı güvenlik katmanında (Tier) olmalıdır. Tier-0 yetkisine sahip bir grup, asla Tier-1/Tier-2 kullanıcılarının kayıt olabileceği bir şablona bağlanmamalıdır.

---

## Özet Referans Tablosu

| Özellik | Detay |
| :--- | :--- |
| **Zafiyet Kodu** | ESC13 |
| **Hedef Bileşen** | AD CS Sertifika Şablonu + `msPKI-Enterprise-Oid` + Universal Security Group (AMA) |
| **Temel Kök Neden** | Düşük yetkili kullanıcıların, `msDS-OIDToGroupLink` ile ayrıcalıklı bir Evrensel Gruba bağlı Yayınlama İlkesi içeren şablondan sertifika alabilmesi |
| **Kritik LDAP Yolu** | `CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=...` |
| **Kritik Öznitelikler** | `msPKI-Certificate-Policy`, `msDS-OIDToGroupLink`, `msDS-OIDToGroupLinkBl` |
| **Etkilenen Protokol** | Kerberos PKINIT (KDC PAC içerisine dinamik grup SID'i enjeksiyonu) |
| **Kritik Event ID'ler** | `5136`, `4886`, `4887`, `4768`, `4624`, `4627` |
| **Birincil Önlem** | Kullanılmayan `msDS-OIDToGroupLink` bağlarının kaldırılması, şablon `Enroll` ACL'lerinin daraltılması, `CT_FLAG_PEND_ALL_REQUESTS` etkinleştirilmesi ve `CN=OID` ACL sıkılaştırması |
