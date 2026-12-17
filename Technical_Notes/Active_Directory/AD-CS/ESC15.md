# ESC15 (EKUwu / CVE-2024-49019): Şema Sürümü 1 (Schema Version 1) Sertifika Şablonlarında Uygulama İlkesi (Application Policy) Enjeksiyonu

## 1. Genel Bakış ve Teknik Mekanizma

**ESC15** (literatürde **EKUwu** olarak da bilinir ve **CVE-2024-49019** güvenlik açığı ile takip edilir), Active Directory Certificate Services (AD CS) mimarisinde **Şema Sürümü 1 (`msPKI-Template-Schema-Version = 1`)** kullanan sertifika şablonlarının, **Sertifika İmzalama İsteği (CSR)** içerisinde gönderilen **Uygulama İlkeleri (`Application Policies` — OID `1.3.6.1.4.1.311.21.10`)** uzantısını yeterince doğrulamamasından kaynaklanan bir tasarım ve ilke doğrulama zafiyetidir.

### X.509 Uzantıları: EKU ve Application Policies Farkı

AD CS ortamında bir sertifikanın hangi amaçlarla kullanılabileceğini belirleyen iki temel uzantı bulunur:

1. **Extended Key Usage (EKU — OID `2.5.29.37`):** Standart X.509 uzantısıdır. Sertifikanın hangi kriptografik veya kimlik doğrulama amaçlarıyla kullanılabileceğini (örneğin *Client Authentication* `1.3.6.1.5.5.7.3.2`, *Server Authentication* `1.3.6.1.5.5.7.3.1`) belirtir.
2. **Application Policies (OID `1.3.6.1.4.1.311.21.10`):** Microsoft'a özgü (proprietary) bir X.509 uzantısıdır. Yapısal olarak EKU ile aynı OID listesini taşıyabilir ve Windows CryptoAPI (CAPI), Schannel ve KDC (Kerberos PKINIT) doğrulama bileşenleri tarafından sertifika kullanım amacı kontrolünde EKU ile eşdeğer veya öncelikli biçimde değerlendirilir.

### Şema Sürümü 1 Şablonlarında Neden Oluşur?

Windows 2000 döneminden miras kalan **Şema Sürümü 1 (v1)** sertifika şablonları (`WebServer`, `User`, `Administrator`, `SubCA` vb. yerleşik şablonlar), şema sürümü 2 ve üzeri (v2, v3, v4) şablonlardan farklı olarak **`msPKI-Certificate-Application-Policy`** özniteliğini desteklemez; yalnızca **`pKIExtendedKeyUsage`** özniteliğini barındırır.

CVE-2024-49019 yaması öncesindeki AD CS varsayılan ilke modülü (`CertificateAuthority_MicrosoftDefault.Policy`), bir sertifika şablonu:
- **Şema Sürümü 1** ise (`msPKI-Template-Schema-Version = 1`) ve
- **Talep Eden Tarafından Konu Belirleme** bayrağına (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) sahipse,

talep edenin CSR içerisine eklediği `szOID_APPLICATION_CERT_POLICIES` (`1.3.6.1.4.1.311.21.10`) uzantısını şablonun tanımlı `pKIExtendedKeyUsage` listesiyle karşılaştırmadan veya filtrelemeden doğrudan üretilen sertifikaya kopyalayabilir.

```text
[CSR Talebi]
  ├─ Subject / SAN: Kullanıcı tarafından belirlenir (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
  └─ Extension: Application Policies (1.3.6.1.4.1.311.21.10)
       └─ İstenen OID (örn. Client Authentication 1.3.6.1.5.5.7.3.2
          veya Certificate Request Agent 1.3.6.1.4.1.311.20.2.1)
          │
          ▼
[AD CS Policy Module (CVE-2024-49019 Yaması Öncesi)]
  ├─ Şablon Kontrolü: msPKI-Template-Schema-Version == 1
  ├─ Şablonda msPKI-Certificate-Application-Policy özniteliği yok
  └─ CSR içindeki Application Policies uzantısı doğrulanmadan sertifikaya eklenir
          │
          ▼
[Üretilen X.509 Sertifikası]
  ├─ EKU (2.5.29.37): Şablondaki orijinal EKU (örn. yalnızca Server Authentication)
  └─ Application Policies (1.3.6.1.4.1.311.21.10): Talep edenin eklediği OID
```

> **Önemli Mimari Not:** Windows istemci ve etki alanı denetleyicisi (KDC) bileşenleri, `Application Policies` uzantısı mevcut olduğunda kimlik doğrulama ve sertifika zinciri doğrulama kararlarında bu uzantıdaki OID'leri dikkate alır. Bu nedenle şablon yalnızca *Server Authentication* (`1.3.6.1.5.5.7.3.1`) veya kimlik doğrulama dışı bir EKU tanımlamış olsa dahi, üretilen sertifika Kerberos PKINIT veya Certificate Request Agent (Enrollment Agent) gibi amaçlar için geçerli hâle gelebilir.

---

## 2. Zafiyet Koşulları ve Kritik Öznitelikler / Bayraklar

Bir AD CS ortamının ESC15 açısından risk altında olması için aşağıdaki teknik koşulların birlikte sağlanması gerekir:

1. **Yamasız CA Sunucusu:** Sertifika Yetkilisi (CA) sunucusunda **Kasım 2024 güvenlik güncelleştirmesi (CVE-2024-49019)** uygulanmamış olmalıdır.
2. **Şema Sürümü 1 Şablonu:** Şablonun `msPKI-Template-Schema-Version` özniteliği **`1`** değerinde olmalıdır.
3. **Talep Eden Tarafından Konu Belirleme:** `msPKI-Certificate-Name-Flag` özniteliğinde `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x00000001`) bayrağı etkin olmalıdır.
4. **Kayıt Yetkisi (Enrollment Rights):** Düşük yetkili kullanıcılar, bilgisayarlar veya geniş gruplar (ör. `Domain Users`, `Authenticated Users`) şablon üzerinde `Enroll` (veya `Autoenroll`) iznine sahip olmalı ve şablon bir Enterprise CA üzerinde yayımlanmış (published) olmalıdır.
5. **Yönetici Onayı ve Yetkili İmza Kısıtlamasının Bulunmaması:**
   - `msPKI-Enrollment-Flag` içerisinde `CT_FLAG_PEND_ALL_REQUESTS` (`0x00000002` — CA Certificate Manager Approval) etkin olmamalıdır.
   - `msPKI-RA-Signature` değeri `0` olmalıdır (Authorized Signature gereksinimi yok).

### Kritik LDAP Öznitelikleri, Bayraklar ve OID Değerleri

| Öznitelik / Bileşen | Kritik Değer / OID | Açıklama |
| :--- | :--- | :--- |
| `msPKI-Template-Schema-Version` | `1` | Şablonun Windows 2000 (v1) şema sürümünü kullandığını gösterir. |
| `msPKI-Certificate-Name-Flag` | `0x1` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) | Talep edenin CSR içerisinde özel Subject / SAN belirlemesine izin verir. |
| `msPKI-Enrollment-Flag` | `0x2` (`CT_FLAG_PEND_ALL_REQUESTS`) **yok** | Yönetici onayı gerektirmediğini gösterir. |
| `msPKI-RA-Signature` | `0` veya tanımlı değil | Kayıt yetkilisi (Enrollment Agent) imzası gerekmez. |
| `szOID_APPLICATION_CERT_POLICIES` | `1.3.6.1.4.1.311.21.10` | CSR üzerinden enjekte edilen Microsoft Application Policies uzantısı. |
| `szOID_ENHANCED_KEY_USAGE` | `2.5.29.37` | Standart X.509 Extended Key Usage uzantısı. |
| `Client Authentication` EKU | `1.3.6.1.5.5.7.3.2` | Kerberos PKINIT ve TLS istemci kimlik doğrulaması için kullanılan OID. |
| `Smart Card Logon` EKU | `1.3.6.1.4.1.311.20.2.2` | Akıllı kart tabanlı etkileşimli oturum açma OID'si. |
| `Certificate Request Agent` EKU | `1.3.6.1.4.1.311.20.2.1` | Başka kullanıcılar adına sertifika talep etme (Enrollment Agent) OID'si. |

> **Yaygın Örnek:** Yerleşik **`WebServer`** şablonu varsayılan olarak Şema Sürümü 1 (`msPKI-Template-Schema-Version = 1`) ve `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x1`) bayrağına sahiptir. Yalnızca `Server Authentication` (`1.3.6.1.5.5.7.3.1`) EKU'su taşıdığı için klasik ESC1 denetimlerinde güvenli görünebilir; ancak üzerinde geniş kayıt izni verilmişse yamasız bir CA'da ESC15 kapsamında yüksek risk oluşturur.

---

## 3. Denetim ve Yapılandırma Kontrolü (Auditing)

Aşağıdaki yöntemler, ortamda ESC15 koşullarına uyan Şema Sürümü 1 şablonlarını, bunların hangi CA sunucularında yayımlandığını ve CVE-2024-49019 yama durumunu doğrulamak için kullanılır.

### 3.1. PowerShell (ActiveDirectory Modülü) ile Şema v1 Şablon Denetimi

```powershell
Import-Module ActiveDirectory

$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplateContainer = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"
$EnrollmentContainer = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$ConfigNC"

# Hangi şablonların hangi Enterprise CA'larda yayımlandığını topla
$PublishedMap = @{}
Get-ADObject -SearchBase $EnrollmentContainer -LDAPFilter "(objectClass=pKIEnrollmentService)" -Properties certificateTemplates, dNSHostName | ForEach-Object {
    $caName = "$($_.Name) ($($_.dNSHostName))"
    foreach ($tpl in $_.certificateTemplates) {
        if (-not $PublishedMap.ContainsKey($tpl)) { $PublishedMap[$tpl] = @() }
        $PublishedMap[$tpl] += $caName
    }
}

# Schema Version 1 ve CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1) taşıyan şablonları listele
Get-ADObject -SearchBase $TemplateContainer -LDAPFilter "(&(objectClass=pKICertificateTemplate)(msPKI-Template-Schema-Version=1))" `
    -Properties Name, displayName, msPKI-Template-Schema-Version, msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, msPKI-RA-Signature, pKIExtendedKeyUsage |
ForEach-Object {
    $nameFlag = [int]$_.'msPKI-Certificate-Name-Flag'
    $enrollFlag = [int]$_.'msPKI-Enrollment-Flag'
    $enrolleeSuppliesSubject = [bool]($nameFlag -band 0x1)
    $managerApproval = [bool]($enrollFlag -band 0x2)
    $raSig = if ($_.'msPKI-RA-Signature') { [int]$_.'msPKI-RA-Signature' } else { 0 }

    if ($enrolleeSuppliesSubject) {
        [PSCustomObject]@{
            TemplateName        = $_.Name
            DisplayName         = $_.displayName
            SchemaVersion       = $_.'msPKI-Template-Schema-Version'
            EnrolleeSuppliesSAN = $enrolleeSuppliesSubject
            ManagerApproval     = $managerApproval
            RASignatures        = $raSig
            EKUs                = ($_.'pKIExtendedKeyUsage' -join ', ')
            PublishedOnCA       = if ($PublishedMap.ContainsKey($_.Name)) { $PublishedMap[$_.Name] -join '; ' } else { "Yayımlanmamış" }
        }
    }
} | Format-Table -AutoSize
```

### 3.2. Şablon Üzerindeki Kayıt İzinlerinin (ACL) İncelenmesi

Şema v1 ve `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` özellikli bir şablon tespit edildiğinde, hangi güvenlik sorumlularının `Certificate-Enrollment` (`0e10c968-78fb-11d2-90d4-00c04f79dc55`) veya `Certificate-AutoEnrollment` (`a05b8cc2-17bc-4802-a710-e7c15ab866a2`) iznine sahip olduğu kontrol edilmelidir:

```powershell
$TemplateName = "WebServer"
$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplateDN = "CN=$TemplateName,CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"

(Get-Acl "AD:\$TemplateDN").Access | Where-Object {
    $_.ActiveDirectoryRights -match "ExtendedRight|GenericAll|WriteDacl|WriteOwner" -and
    ($_.ObjectType -in @(
        [guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55",
        [guid]"a05b8cc2-17bc-4802-a710-e7c15ab866a2",
        [guid]"00000000-0000-0000-0000-000000000000"
    ))
} | Select-Object IdentityReference, AccessControlType, ActiveDirectoryRights, ObjectType | Format-Table -AutoSize
```

### 3.3. LDAP Sorgusu ile Doğrudan Tespit

Standart bir LDAP istemcisi veya `dsquery` / `ldapsearch` ile tüm Şema v1 şablonlarını ve `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bitini (`LDAP_MATCHING_RULE_BIT_AND`: `1.2.840.113556.1.4.803`) sorgulamak mümkündür:

```text
Base DN:
CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=ornek,DC=local

LDAP Filtresi:
(&(objectClass=pKICertificateTemplate)(msPKI-Template-Schema-Version=1)(msPKI-Certificate-Name-Flag:1.2.840.113556.1.4.803:=1))

İstenecek Öznitelikler:
cn, displayName, msPKI-Template-Schema-Version, msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, msPKI-RA-Signature, pKIExtendedKeyUsage
```

### 3.4. CA Sunucusunda `certutil` ve Yama Durumu Kontrolü

CA sunucusu üzerinde yayımlanan şablonları ve işletim sistemi güvenlik güncelleştirmelerini kontrol etmek için:

```powershell
# CA üzerinde aktif yayımlanan şablonları listele
certutil -catemplates

# CA ilke modülü yapılandırmasını incele
certutil -getreg policy

# CVE-2024-49019 (Kasım 2024 ve sonrası toplu güncelleştirme) kurulumunu doğrula
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID, Description, InstalledOn
```

---

## 4. Risk ve Etki Analizi

ESC15, AD CS ortamlarında **yetki yükseltme (Privilege Escalation)** ve **kimliğe bürünme (Impersonation)** riskini doğrudan artıran kritik bir zafiyettir.

### Temel Etki Senaryoları

1. **İstemci Kimlik Doğrulaması (Client Authentication) Enjeksiyonu:** Şablon yalnızca sunucu sertifikası veya kimlik doğrulama dışı bir EKU tanımlamış olsa bile, CSR içine `Client Authentication` (`1.3.6.1.5.5.7.3.2`) veya `Smart Card Logon` (`1.3.6.1.4.1.311.20.2.2`) uygulama ilkesi eklenerek **Kerberos PKINIT** veya **Schannel TLS** kimlik doğrulamasında geçerli bir sertifika üretilebilir. `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağı sayesinde yüksek yetkili bir hesabın (ör. Domain Admin) UPN veya DNS adı SAN alanına yazılarak etki alanı düzeyinde yetki yükseltme riski doğar.
2. **Enrollment Agent (Kayıt Aracısı) Yetkisi Enjeksiyonu:** `Certificate Request Agent` (`1.3.6.1.4.1.311.20.2.1`) OID'si enjekte edilerek, ortamda ESC3 benzeri bir zincirleme etkiyle başka kullanıcılar adına sertifika talep etme (On-Behalf-Of) kabiliyeti kazanılabilir. Bu senaryo, KDC güçlü sertifika eşleştirme (Strong Certificate Mapping — KB5014754) zorunlu olsa dahi, başka şablonlar üzerinden kimliğe bürünme riskini doğurabilir.
3. **Kod İmzalama ve Diğer İlkeler:** `Code Signing` (`1.3.6.1.5.5.7.3.3`) veya kuruma özgü güvenilen uygulama ilkeleri enjekte edilerek uygulama denetimi (WDAC / AppLocker) mekanizmalarının zayıflatılması riski oluşur.

### ESC15 ile ESC1 Karşılaştırması

| Karşılaştırma Kriteri | ESC1 | ESC15 (EKUwu / CVE-2024-49019) |
| :--- | :--- | :--- |
| **Kök Neden** | Şablon yanlış yapılandırması (SAN kontrolsüz + kimlik doğrulama EKU'su mevcut). | AD CS ilke modülünde Şema v1 şablonları için `Application Policies` doğrulama eksikliği. |
| **Şablon Şema Sürümü** | Herhangi bir şema sürümü (v1, v2, v3, v4). | **Yalnızca Şema Sürümü 1 (`msPKI-Template-Schema-Version = 1`)**. |
| **Şablondaki EKU Gereksinimi** | Şablonun kendisi kimlik doğrulama EKU'su (Client Auth, Smart Card Logon, Any Purpose vb.) içermelidir. | **Gerekmez.** Şablon yalnızca *Server Authentication* veya kimlik doğrulama dışı bir EKU içerse bile etkilenir. |
| **Kullanılan X.509 Uzantısı** | Şablonun tanımladığı standart `EKU` (`2.5.29.37`). | CSR içinden enjekte edilen `Application Policies` (`1.3.6.1.4.1.311.21.10`). |
| **Yama ile Giderim** | Yama ile çözülmez; şablon yapılandırması ve ACL'ler düzeltilmelidir. | **CVE-2024-49019** yaması ile ilke modülü düzeltilir; ek olarak v1 şablonların v2+ sürüme taşınması önerilir. |

---

## 5. Tespit ve İzleme (Event ID'ler ve Loglama)

ESC15 girişimlerini ve ilgili sertifika hareketlerini izleyebilmek için CA sunucusunda **AD CS Denetimi (Audit Certification Services)** etkinleştirilmelidir:

```powershell
# CA üzerinde tüm denetim bayraklarını etkinleştir (ör. 127 = tüm olay kategorileri)
certutil -setreg CA\AuditFilter 127
Restart-Service CertSvc
```

Ayrıca Grup İlkesi (GPO) üzerinden `Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Object Access > Audit Certification Services` ilkesi **Success** ve **Failure** olarak yapılandırılmalıdır.

### Kritik Windows Olay Kimlikleri (Event ID)

| Event ID | Kaynak / Günlük | Anlamı ve İzleme Amacı |
| :--- | :--- | :--- |
| **4886** | Security (CA) | AD CS bir sertifika talebi (CSR) aldı. Talep eden kullanıcı, hedef şablon adı (`WebServer` vb.) ve istek kimliği (`RequestId`) kaydedilir. |
| **4887** | Security (CA) | AD CS bir sertifika talebini onayladı ve sertifikayı yayımladı. Üretilen sertifikanın Subject/SAN bilgileri ile şablon adı korele edilmelidir. |
| **4888** | Security (CA) | AD CS bir sertifika talebini reddetti. CVE-2024-49019 yaması sonrasında `Application Policies` enjeksiyonu denemeleri reddedilerek bu olayla kaydedilir. |
| **4898** | Security (CA) | AD CS bir sertifika şablonunu yükledi. Şema v1 şablonların CA tarafından yüklendiğini doğrulamak için izlenir. |
| **4899** | Security (CA) | Bir sertifika şablonu güncellendi. Yetkisiz şablon değişikliklerinin tespiti için izlenir. |
| **4900** | Security (CA) | Sertifika şablonu güvenlik izinleri (ACL) değiştirildi. Şema v1 şablonlara geniş `Enroll` yetkisi eklenmesini yakalar. |
| **39 / 40 / 41** | System (KDC — DC) | **KB5014754** kapsamındaki KDC güçlü sertifika eşleştirme (Strong Certificate Mapping) uyarı ve hata olayları. Zayıf eşleşme ile yapılan PKINIT oturumlarını işaret eder. |

### Tespit Mühendisliği İpuçları (SIEM / CA Veritabanı Analizi)

- **Şablon–Uzantı Uyumsuzluğu:** CA veritabanında (`certutil -view`) yayımlanan sertifikalar arasında, şablonu yalnızca *Server Authentication* tanımladığı hâlde sertifika uzantılarında **`1.3.6.1.4.1.311.21.10`** (`Application Policies`) içerisinde `1.3.6.1.5.5.7.3.2` (Client Authentication) veya `1.3.6.1.4.1.311.20.2.1` (Certificate Request Agent) barındıran sertifikalar yüksek öncelikli anomali olarak işaretlenmelidir.
- **Event 4886 / 4887 Korelasyonu:** `WebServer` gibi bir Şema v1 şablonu üzerinden standart dışı bir kullanıcı hesabının (ör. bilgisayar hesabı veya yönetici olmayan kullanıcı) sertifika talep etmesi ve ardından kısa süre içinde DC üzerinde Kerberos TGT (Event ID **4768**, `PreAuthType = 15` veya `16` — PKINIT) alması doğrudan alarm üretmelidir.

---

## 6. Sıkılaştırma ve İyileştirme (Hardening & Remediation)

ESC15 riskini kalıcı olarak ortadan kaldırmak için aşağıdaki adımlar sırasıyla uygulanmalıdır:

### 6.1. CVE-2024-49019 Güvenlik Güncelleştirmesinin Uygulanması

- Tüm Enterprise ve Standalone AD CS sunucularına **Kasım 2024** (veya daha yeni) Windows Server toplu güvenlik güncelleştirmeleri uygulanmalıdır.
- Bu yama ile AD CS varsayılan ilke modülü (`CertificateAuthority_MicrosoftDefault.Policy`), Şema Sürümü 1 şablonlarında CSR içinden gelen ve şablon politikasıyla örtüşmeyen `Application Policies` (`1.3.6.1.4.1.311.21.10`) uzantılarını reddedecek veya yoksayacak şekilde güncellenir.

### 6.2. Şema Sürümü 1 Şablonlarının Şema v2+ Sürüme Taşınması

Şema Sürümü 1 şablonlar değiştirilemez (immutable) ve modern güvenlik kontrollerinden yoksundur:

1. Yayımlanmış durumdaki v1 şablonları (özellikle `WebServer` vb.) **Certificate Templates (`certtmpl.msc`)** konsolu üzerinden çoğaltın (**Duplicate Template**).
2. Çoğaltma sırasında uyumluluk düzeyini en az **Windows Server 2008 / 2012 R2 / 2016** (Şema Sürümü 2, 3 veya 4) olarak seçin.
3. Yeni şablonda `Application Policies` ve `Issuance Requirements` ayarlarını açıkça yapılandırın.
4. Eski Şema v1 şablonunu CA üzerindeki **Certificate Templates** listesinden kaldırın (unpublish) ve yeni şablonu yayımlayın.

### 6.3. Kayıt İzinlerinin (ACL) Daraltılması ve Yönetici Onayı

- `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x1`) bayrağına sahip hiçbir şablonda `Domain Users`, `Authenticated Users` veya `Domain Computers` gibi geniş gruplara `Enroll` izni verilmemelidir.
- Sunucu sertifikası talep eden sistemler için özel bir güvenlik grubu (ör. `SG_WebServers_CertEnroll`) oluşturularak yalnızca ilgili sunuculara kayıt yetkisi tanınmalıdır.
- Manuel SAN girişi gerektiren kritik şablonlarda **CA Certificate Manager Approval (`CT_FLAG_PEND_ALL_REQUESTS`)** etkinleştirilmelidir.

### 6.4. Güçlü Sertifika Eşleştirme (Strong Certificate Mapping)

- Tüm Etki Alanı Denetleyicilerinde (DC) **KB5014754** kapsamında `StrongCertificateBindingEnforcement = 2` (Full Enforcement) modunun etkinleştirilmesi, SAN manipülasyonuna dayalı doğrudan kimliğe bürünme riskini önemli ölçüde azaltır. *(Not: Bu kontrol tek başına `Certificate Request Agent` enjeksiyonunu veya CVE-2024-49019 yamasının gerekliliğini ortadan kaldırmaz; katmanlı savunma bileşeni olarak uygulanmalıdır.)*

---

## 7. Özet Referans Tablosu

| Kategori | Detay |
| :--- | :--- |
| **Zafiyet Kodu / CVE** | ESC15 (EKUwu) / **CVE-2024-49019** |
| **Etkilenen Bileşen** | AD CS Varsayılan İlke Modülü (`CertificateAuthority_MicrosoftDefault.Policy`) |
| **Kritik Şablon Koşulu** | `msPKI-Template-Schema-Version = 1` ve `msPKI-Certificate-Name-Flag & 0x1` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) |
| **Hedef Uzantı (OID)** | `szOID_APPLICATION_CERT_POLICIES` (`1.3.6.1.4.1.311.21.10`) |
| **Örnek Riskli Yerleşik Şablon** | `WebServer` (geniş `Enroll` izni verilmişse) |
| **Temel Risk** | Şablonun izin vermediği EKU/Uygulama İlkelerinin (Client Auth, Enrollment Agent vb.) sertifikaya eklenmesiyle yetki yükseltme |
| **İzlenecek Event ID'ler** | CA: `4886`, `4887`, `4888`, `4898`, `4899`, `4900` — DC/KDC: `4768`, `39`, `40`, `41` |
| **Birincil İyileştirme** | Kasım 2024+ güvenlik güncelleştirmesi (CVE-2024-49019 yaması) |
| **Kalıcı Sıkılaştırma** | v1 şablonları v2+ sürüme taşımak, v1 şablonları yayından kaldırmak, ACL'leri daraltmak, CA Manager Approval açmak |
