# ESC7 — Zafiyetli Sertifika Yetkilisi (CA) Erişim Kontrolleri (`ManageCA` ve `ManageCertificates`)

---

## Genel Bakış ve Teknik Mekanizma

Active Directory Certificate Services (AD CS) mimarisinde güvenlik yalnızca Active Directory Configuration Partition altında saklanan sertifika şablonlarının (`pKICertificateTemplate`) erişim kontrol listelerinden (ACL) ibaret değildir. Sertifika Yetkilisi (Certification Authority — CA) sunucusunun kendisi de ayrı bir güvenlik tanımlayıcısına (*Security Descriptor*) sahiptir. Bu güvenlik tanımlayıcısı, CA hizmetini (`CertSvc`) kimin yönetebileceğini, CA yapılandırmasını ve yayınlanan şablonları kimin değiştirebileceğini ve bekleyen sertifika taleplerini kimin onaylayıp iptal edebileceğini belirler.

CA sunucusunun erişim izinleri, doğrudan CA sunucusundaki yerel Windows Kayıt Defteri (Registry) anahtarında ikili (*binary*) bir Security Descriptor olarak saklanır:

```text
HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA-Adı>\Security
```

İstemciler ve yöneticiler, CA sunucusuyla **MS-CSRA** (*Certificate Services Remote Administration Protocol* — `ICertAdminD` ve `ICertAdminD2` DCOM/RPC arayüzleri) ve **MS-ICPR** (*ICertPassage Remote Protocol*) üzerinden haberleşir. `CertSvc` hizmeti, gelen yönetim taleplerinde çağıran kimliğin belirtecini (*access token*) yukarıdaki kayıt defteri anahtarında yer alan DACL ile karşılaştırır.

**ESC7**, standart veya düşük yetkili bir kullanıcının ya da geniş kapsamlı bir grubun (ör. `Domain Users`, `Authenticated Users`, `Everyone` veya yetkisiz bir operasyon/yardım masası grubunun) CA güvenlik tanımlayıcısında aşağıdaki iki kritik yönetim hakkından birine veya her ikisine sahip olmasıyla ortaya çıkan yetki yükseltme zafiyetidir:

1. **`ManageCA` (CA Administrator — Sertifika Yetkilisi Yöneticisi):** CA yapılandırmasını, kayıt defteri ayarlarını (`EditFlags` dahil), yayınlanan sertifika şablonlarını ve CA güvenlik izinlerini değiştirme yetkisi verir.
2. **`ManageCertificates` (Certificate Officer / Certificate Manager — Sertifika Yöneticisi):** CA üzerinde onay bekleyen (*Pending*) sertifika taleplerini onaylama (`Issue`) veya reddetme (`Deny`) ile verilmiş sertifikaları iptal etme (`Revoke`) yetkisi verir.

Varsayılan AD CS kurulumlarında **Rol Ayrımı (*Role Separation*)** özelliği devre dışıdır (`RoleSeparationEnabled = 0`). Bu nedenle `ManageCA` yetkisine sahip bir hesap, kendi hesabına veya başka bir hesaba `ManageCertificates` yetkisini de tanımlayabilir ve hem CA yapılandırmasını hem de sertifika onay sürecini tek başına kontrol edebilir.

---

## Zafiyet Koşulları ve Kritik Bayraklar / İzinler

### 1. CA Erişim Hakları (`[MS-CSRA]` Access Mask Bitleri)

CA güvenlik tanımlayıcısındaki her bir ACE (*Access Control Entry*), aşağıdaki özel erişim maskesi bitlerini kullanır:

| İzin Adı (GUI / MMC) | Teknik Sabit (`[MS-CSRA]`) | Hex Maske | Ondalık | Açıklama ve Güvenlik Etkisi |
| :--- | :--- | :---: | :---: | :--- |
| **Manage CA** | `CA_ACCESS_ADMIN` | `0x00000001` | `1` | **Kritik (ESC7):** CA yapılandırması, `EditFlags`, yayınlanan şablonlar ve CA ACL üzerinde tam yönetim. |
| **Issue and Manage Certificates** | `CA_ACCESS_OFFICER` | `0x00000002` | `2` | **Kritik (ESC7):** Bekleyen (*Pending*) sertifika taleplerini onaylama/reddetme ve sertifika iptal etme. |
| **Audit** | `CA_ACCESS_AUDITOR` | `0x00000004` | `4` | CA denetim filtrelerini ve log ayarlarını yönetme. |
| **Backup / Restore** | `CA_ACCESS_OPERATOR` | `0x00000008` | `8` | CA veritabanı ve anahtar yedekleme/geri yükleme işlemleri. |
| **Read** | `CA_ACCESS_READ` | `0x00000100` | `256` | CA yapılandırmasını ve özelliklerini okuma (genellikle standarttır). |
| **Request Certificates** | `CA_ACCESS_ENROLL` | `0x00000200` | `512` | CA üzerinden sertifika talep edebilme (genellikle `Authenticated Users` için tanımlıdır). |

### 2. Zafiyeti Tetikleyen Yapılandırma ve Şablon Koşulları

ESC7 riskinin oluşması için temel koşul, yetkisiz bir ilkenin (*principal*) CA üzerinde `CA_ACCESS_ADMIN` (`0x1`) veya `CA_ACCESS_OFFICER` (`0x2`) hakkına sahip olmasıdır. Bu hakların etkileşime girdiği kritik CA kayıt defteri ve şablon ayarları şunlardır:

| Bileşen / Öznitelik | Yol / Değer | Güvenlik Açısından Rolü |
| :--- | :--- | :--- |
| **CA Security Descriptor** | `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\Security` | `ManageCA` ve `ManageCertificates` haklarını tutar. |
| **Role Separation** | `...\Configuration\<CA>\RoleSeparationEnabled` (`REG_DWORD`) | `0` (varsayılan) ise bir hesap aynı anda hem `ManageCA` hem `ManageCertificates` rollerini kullanabilir. `1` ise Common Criteria uyumlu rol ayrımı uygulanır. |
| **Officer Rights** | `...\Configuration\<CA>\OfficerRights` | Etkinse, belirli bir Certificate Officer'ın yalnızca belirli şablonlar ve belirli kullanıcı/gruplar için talepleri onaylayabilmesini sınırlar. |
| **Policy Module EditFlags** | `...\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\EditFlags` | `EDITF_ATTRIBUTESUBJECTALTNAME2` (`0x00040000`) bayrağı `ManageCA` yetkisiyle uzaktan açılabilir (ESC6 koşulu oluşturur). |
| **`SubCA` Şablonu** | `CN=SubCA,CN=Certificate Templates,CN=Public Key Services,...` | Varsayılan olarak `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x1`) ve `CT_FLAG_PEND_ALL_REQUESTS` (`0x2`) içerir. `ManageCA` bu şablonu CA'da yayınlayabilir; `ManageCertificates` ise bekleyen talebi onaylayabilir. |
| **Onay Bekleyen Şablonlar** | `msPKI-Enrollment-Flag` içinde `0x00000002` (`CT_FLAG_PEND_ALL_REQUESTS`) | Normalde yönetici onayı gerektirdiği için ESC1'den korunan bir şablon, `ManageCertificates` iznine sahip bir hesap tarafından onaylanabilir. |

> **Önemli Mimari Not:** Active Directory içindeki `CN=<CA-Adı>,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=<domain>,DC=<tld>` (`pKIEnrollmentService`) nesnesinin ACL'i ile CA sunucusundaki yerel `Security` kayıt defteri değeri farklı katmanlardadır. `pKIEnrollmentService` üzerindeki yazma izinleri şablon yayınlama listesini (`certificateTemplates` özniteliği) etkilerken, ESC7 doğrudan CA sunucusunun kendi güvenlik tanımlayıcısındaki `ManageCA` ve `ManageCertificates` izinlerini ifade eder.

---

## Denetim ve Yapılandırma Kontrolü (Auditing)

### 1. `certutil` ile CA Güvenliği ve Politikalarının Denetimi

CA sunucusu üzerinde (veya uzaktan `-config "Sunucu\CA-Adı"` parametresiyle) aşağıdaki komutlar çalıştırılarak mevcut yapılandırma incelenebilir:

```powershell
# CA güvenlik tanımlayıcısını (Security Descriptor) görüntüleme
certutil -getreg CA\Security

# Rol ayrımının (Role Separation) etkin olup olmadığını kontrol etme
certutil -getreg CA\RoleSeparationEnabled

# Certificate Manager (Officer) kısıtlamalarını kontrol etme
certutil -getreg CA\OfficerRights

# Policy Module EditFlags değerlerini kontrol etme (EDITF_ATTRIBUTESUBJECTALTNAME2 kontrolü)
certutil -getreg policy\EditFlags

# CA üzerinde halihazırda yayınlanmış (aktif) şablonları listeleme
certutil -catemplates
```

### 2. PowerShell ile CA ACL'inde `ManageCA` ve `ManageCertificates` Denetimi

Aşağıdaki PowerShell betiği, CA sunucusunun kayıt defterindeki `Security` ikili değerini ayrıştırarak `ManageCA` (`0x1`) ve `ManageCertificates` (`0x2`) izinlerine sahip tüm kullanıcı ve grupları okunabilir biçimde listeler:

```powershell
# CA sunucusunda yönetici yetkisiyle çalıştırılır
$caBasePath = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration"
$caName     = (Get-ItemProperty -Path $caBasePath -Name Active).Active
$caKeyPath  = Join-Path $caBasePath $caName

$rawSD = (Get-ItemProperty -Path $caKeyPath -Name Security).Security
$sd    = New-Object System.Security.AccessControl.RawSecurityDescriptor($rawSD, 0)

$rightsMap = [ordered]@{
    0x00000001 = "ManageCA (CA_ACCESS_ADMIN)"
    0x00000002 = "ManageCertificates (CA_ACCESS_OFFICER)"
    0x00000004 = "Audit (CA_ACCESS_AUDITOR)"
    0x00000008 = "Backup/Restore (CA_ACCESS_OPERATOR)"
    0x00000100 = "Read (CA_ACCESS_READ)"
    0x00000200 = "Enroll (CA_ACCESS_ENROLL)"
}

foreach ($ace in $sd.DiscretionaryAcl) {
    try {
        $account = $ace.SecurityIdentifier.Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        $account = $ace.SecurityIdentifier.Value
    }

    $matchedRights = foreach ($bit in $rightsMap.Keys) {
        if (($ace.AccessMask -band $bit) -ne 0) { $rightsMap[$bit] }
    }

    [PSCustomObject]@{
        Principal  = $account
        AceType    = $ace.AceType
        AccessMask = ("0x{0:X8}" -f $ace.AccessMask)
        Rights     = ($matchedRights -join ", ")
        IsESC7Risk = (($ace.AccessMask -band 0x3) -ne 0) -and ($ace.AceType -eq "AccessAllowed")
    }
} | Format-Table -AutoSize
```

### 3. Active Directory `pKIEnrollmentService` ve Yönetici Onaylı Şablonların Denetimi

Yönetici onayı (`CT_FLAG_PEND_ALL_REQUESTS`) ile korunan ancak `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` taşıyan şablonlar (`SubCA` dahil) `ManageCertificates` izniyle birleştiğinde yüksek risk oluşturur. Bu şablonlar LDAP veya PowerShell ile denetlenebilir:

```powershell
# AD Configuration Partition üzerinden Enrollment Services ve riskli şablonları inceleme
$configNC = (Get-ADRootDSE).configurationNamingContext

# 1. Tüm Enterprise CA nesnelerini ve yayınladıkları şablonları listeleme
Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC" `
    -Filter { objectClass -eq "pKIEnrollmentService" } `
    -Properties dNSHostName, displayName, certificateTemplates |
    Select-Object displayName, dNSHostName, @{N="Templates";E={$_.certificateTemplates -join ", "}}

# 2. ENROLLEE_SUPPLIES_SUBJECT (0x1) + PEND_ALL_REQUESTS (0x2) içeren şablonları bulma
Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC" `
    -LDAPFilter "(&(objectClass=pKICertificateTemplate)(msPKI-Certificate-Name-Flag:1.2.840.113556.1.4.803:=1)(msPKI-Enrollment-Flag:1.2.840.113556.1.4.803:=2))" `
    -Properties displayName, msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, pKIExtendedKeyUsage |
    Select-Object Name, displayName, msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag
```

```bash
# Linux / ldapsearch ile aynı şablon denetimi
ldapsearch -x -H ldap://dc.domain.local \
  -D "auditor@domain.local" -W \
  -b "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local" \
  "(&(objectClass=pKICertificateTemplate)(msPKI-Certificate-Name-Flag:1.2.840.113556.1.4.803:=1)(msPKI-Enrollment-Flag:1.2.840.113556.1.4.803:=2))" \
  name msPKI-Certificate-Name-Flag msPKI-Enrollment-Flag pKIExtendedKeyUsage
```

---

## Risk ve Etki Analizi

ESC7, doğrudan PKI güven kökünün yönetim düzlemini (*control plane*) etkilediği için **Kritik (Tier-0)** seviyede bir zafiyettir. Etki iki ana yetki senaryosunda değerlendirilir:

### 1. `ManageCA` İzninin Kötüye Kullanılma Riski
`ManageCA` hakkına sahip yetkisiz bir kullanıcı, `ICertAdminD2` RPC arayüzü üzerinden CA sunucusunun politikasını değiştirebilir:
- **Öz-Yetkilendirme (Self-Delegation):** Rol ayrımı (`RoleSeparationEnabled`) devre dışıysa, CA yöneticisi kendisini aynı zamanda `ManageCertificates` (Certificate Officer) rolüne ekleyebilir.
- **Şablon Yayınlama Manipülasyonu:** Normalde devre dışı bırakılmış `SubCA` gibi şablonları CA'nın yayınlanan şablon listesine ekleyebilir.
- **Politika Bayrağı Değişikliği (ESC6 Zinciri):** `PolicyModules\...\EditFlags` kayıt defteri değerine `EDITF_ATTRIBUTESUBJECTALTNAME2` (`0x00040000`) bayrağını ekleyerek CA'yı ESC6 zafiyetine açık hale getirebilir (değişikliğin geçerli olması için `CertSvc` hizmetinin yeniden başlatılması gerekir).
- **Sertifika İptal ve Hizmet Kesintisi:** CA yapılandırmasını bozarak veya CRL/AIA yollarını değiştirerek kurumsal kimlik doğrulama altyapısında yaygın kesintilere yol açabilir.

### 2. `ManageCertificates` İzninin Kötüye Kullanılma Riski
`ManageCertificates` izni tek başına CA yapılandırmasını değiştiremese de onay sürecini (*approval gate*) devre dışı bırakabilir:
- `SubCA` gibi `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` içeren ancak normalde **CA Certificate Manager Approval** (`CT_FLAG_PEND_ALL_REQUESTS`) nedeniyle güvenli kabul edilen bir şablon üzerinden açılan bekleyen (*Pending*) bir talep, `ManageCertificates` iznine sahip hesap tarafından onaylanabilir.
- Onaylanan sertifikada talep eden tarafından belirlenen Subject Alternative Name (SAN — ör. bir `Domain Admin` veya `Enterprise Admin` hesabının UPN/SID değeri) yer alırsa, bu sertifika Kerberos PKINIT veya Schannel kimlik doğrulamasında kullanılarak yüksek ayrıcalıklı hesapların kimliğine bürünülebilir (*impersonation*).

### 3. Kurumsal Etki Özeti
- **Tam Etki Alanı ve Orman Ele Geçirme (Domain / Forest Compromise):** Ayrıcalıklı hesaplar adına geçerli kimlik doğrulama sertifikası üretilmesi, `Domain Admins` ve `Enterprise Admins` yetkisine yükselme ile sonuçlanır.
- **Kalıcılık (Persistence):** Uzun geçerlilik süreli bir alt CA veya kullanıcı sertifikası düzenlenmesi, parola sıfırlansa dahi erişimin devam etmesine yol açabilir.

---

## Tespit ve İzleme (Event ID'ler ve Loglama)

ESC7 faaliyetlerinin güvenilir şekilde tespit edilebilmesi için CA sunucusunda **Certification Services** denetim alt kategorisinin (*Audit Certification Services* — Başarı ve Başarısızlık) GPO üzerinden etkinleştirilmesi ve CA `AuditFilter` değerinin tam denetime (`127`) ayarlanması gerekir.

### Kritik Windows Güvenlik Olay Kimlikleri (Event ID)

| Event ID | Kaynak / Günlük | Olay Açıklaması | ESC7 Açısından Önemi |
| :---: | :--- | :--- | :--- |
| **`4882`** | Security (AD CS) | Sertifika Hizmetleri için güvenlik izinleri değiştirildi. | **Birincil Gösterge:** CA ACL'ine `ManageCA` veya `ManageCertificates` eklendiğinde/değiştirildiğinde tetiklenir. |
| **`4890`** | Security (AD CS) | CA Sertifika Yöneticisi (*Certificate Manager*) ayarları değiştirildi. | `OfficerRights` kısıtlamalarının gevşetilmesi veya kaldırılması durumunda oluşur. |
| **`4891`** | Security (AD CS) | CA yapılandırma girdisi değiştirildi. | `EditFlags` (`EDITF_ATTRIBUTESUBJECTALTNAME2` gibi) veya `RoleSeparationEnabled` değişikliği tespit edilir. |
| **`4892`** | Security (AD CS) | Bir CA özelliği değiştirildi. | CA yapılandırma ve politika değişikliklerini gösterir. |
| **`4899`** | Security (AD CS) | CA şablonu güncellendi / şablon listesi değiştirildi. | `SubCA` veya başka bir şablonun CA'ya eklenmesi durumunda tetiklenir. |
| **`4886`** | Security (AD CS) | CA bir sertifika talebi aldı. | Bekleyen talebin kim tarafından (`Requester`) ve hangi şablonla gönderildiğini kaydeder. |
| **`4887`** | Security (AD CS) | CA bir sertifika talebini onayladı ve sertifikayı düzenledi. | `SubCA` veya SAN içeren bekleyen talebin onaylandığını gösterir. |
| **`4888`** | Security (AD CS) | CA bir sertifika talebini reddetti. | Başarısız veya yetkisiz talep denemelerini izlemek için önemlidir. |
| **`4896`** | Security (AD CS) | Sertifika veritabanından bir veya daha fazla satır silindi. | İzinleri kötüye kullanan bir aktörün iz silme girişimini gösterebilir. |
| **`4768`** | Security (DC / Kerberos) | Kerberos kimlik doğrulama bileti (TGT) talep edildi. | PKINIT (`CertIssuerName`, `CertSerialNumber`, `CertThumbprint` alanları dolu) ile ayrıcalıklı hesap oturumlarını korele eder. |

### SIEM Korelasyon ve Alarm Kuralları İçin Öneriler
1. **Yetkisiz CA ACL Değişikliği:** `Event ID 4882` tetiklendiğinde değişikliği yapan hesabın onaylı PKI Tier-0 yönetici listesinde olmaması halinde **Kritik** alarm üretilmelidir.
2. **Kritik Yapılandırma ve Şablon Değişimi:** `Event ID 4891` (`EditFlags` içinde `0x40000` artışı) veya `Event ID 4899` (`SubCA` şablonunun eklenmesi) olayları yüksek öncelikli izlenmelidir.
3. **Kısa Süreli Zincir Korelasyonu:** Aynı hesap veya kısa zaman aralığı içinde `4882` / `4899` → `4886` → `4887` → DC üzerinde `4768` (ayrıcalıklı hedef hesap için sertifika tabanlı TGT) dizisi doğrudan ESC7 istismar şüphesi olarak değerlendirilmelidir.

---

## Sıkılaştırma ve İyileştirme (Hardening & Remediation)

### 1. CA Erişim İzinlerini En Az Ayrıcalık İlkesine Göre Temizleme
- CA sunucusunda **Certification Authority** (`certsrv.msc`) konsolunu açın → CA adına sağ tıklayın → **Properties** → **Security** sekmesine gidin.
- `Manage CA` ve `Issue and Manage Certificates` izinlerini yalnızca onaylı Tier-0 PKI yönetim grupları (`Enterprise Admins`, `Domain Admins` veya ayrılmış `PKI-Admins` / `PKI-Officers` grupları) ile sınırlandırın.
- `Authenticated Users`, `Domain Users`, `Everyone`, servis hesapları ve yetkisiz destek gruplarından tüm yönetim (`ManageCA`, `ManageCertificates`) izinlerini kaldırın; bu gruplara yalnızca ihtiyaç varsa `Request Certificates` (`Enroll`) izni bırakın.

### 2. Rol Ayrımını (Role Separation) Etkinleştirme
CA Yöneticisi (`ManageCA`) ile Sertifika Yöneticisi (`ManageCertificates`) rollerinin aynı hesapta birleşmesini engellemek için:

```powershell
# Rol ayrımını etkinleştirme (Öncesinde ayrı AD grupları oluşturulduğundan emin olun)
certutil -setreg CA\RoleSeparationEnabled 1

# Değişikliğin uygulanması için CertSvc hizmetini yeniden başlatma
Restart-Service -Name CertSvc -Force
```

> **Dikkat:** `RoleSeparationEnabled 1` yapıldığında hem `ManageCA` hem `ManageCertificates` iznine sahip olan mevcut yönetici hesapları CA üzerinde işlem yapamaz hale gelebilir. Bu ayarı etkinleştirmeden önce CA yönetimi ve sertifika onay rolleri için birbirinden ayrık iki ayrı Tier-0 güvenlik grubu tanımlanmalıdır.

### 3. Certificate Manager Kısıtlamalarını (`OfficerRights`) Yapılandırma
- `certsrv.msc` → CA **Properties** → **Certificate Managers** sekmesinden **Restrict certificate managers** seçeneğini etkinleştirin.
- Her bir Sertifika Yöneticisi grubunun yalnızca yetkili olduğu belirli sertifika şablonları ve belirli kullanıcı/grup kapsamı için onay verebilmesini sağlayın.

### 4. Gereksiz Şablonları ve Tehlikeli `EditFlags` Bayraklarını Kaldırma

```powershell
# SubCA şablonu aktif olarak alt CA kurulumu için kullanılmıyorsa CA'dan kaldırın
certutil -SetCATemplates -SubCA

# EDITF_ATTRIBUTESUBJECTALTNAME2 bayrağının kapalı olduğundan emin olun
certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2

# Hizmeti yeniden başlatın
Restart-Service -Name CertSvc -Force
```

### 5. CA Denetim (Auditing) Yapılandırmasını Zorunlu Kılma

```powershell
# Tüm CA denetim kategorilerini etkinleştirme (0x7F = 127)
certutil -setreg CA\AuditFilter 127
Restart-Service -Name CertSvc -Force
```

Ayrıca CA sunucusuna uygulanan GPO üzerinde:
`Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Object Access → Audit Certification Services` → **Success** ve **Failure** etkinleştirilmelidir.

### 6. Tier-0 İzolasyonu ve Güçlü Sertifika Eşleştirme (KB5014754)
- CA sunucusu bir **Tier-0** varlık olarak sınıflandırılmalı; yerel `Administrators` grubu sınırlandırılmalı ve Domain Controller'larla eşdeğer güvenlik politikalarına tabi tutulmalıdır.
- Tüm Domain Controller'larda **KB5014754** kapsamında `StrongCertificateBindingEnforcement = 2` (Full Enforcement) moduna geçilerek zayıf SAN/UPN eşleştirmelerine dayalı kimlik taklidi riski azaltılmalıdır.

---

## Özet Referans Tablosu

| Kategori | Değer / Referans |
| :--- | :--- |
| **Zafiyet Kodu** | ESC7 — Zafiyetli CA Erişim Kontrolleri |
| **Etkilenen Bileşen** | AD CS Certification Authority (`CertSvc`) Güvenlik Tanımlayıcısı |
| **Kritik İzinler** | `ManageCA` (`CA_ACCESS_ADMIN` / `0x1`), `ManageCertificates` (`CA_ACCESS_OFFICER` / `0x2`) |
| **Kayıt Defteri Yolu** | `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA-Adı>\Security` |
| **İlgili CA Ayarları** | `RoleSeparationEnabled`, `OfficerRights`, `PolicyModules\...\EditFlags`, `AuditFilter` |
| **İlgili Şablonlar** | `SubCA` ve `CT_FLAG_PEND_ALL_REQUESTS` (`0x2`) + `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x1`) içeren şablonlar |
| **Temel Denetim Komutları** | `certutil -getreg CA\Security`, `certutil -getreg CA\RoleSeparationEnabled`, `certutil -catemplates` |
| **Kritik Event ID'ler** | `4882` (CA ACL değişimi), `4890`, `4891`, `4899`, `4886`, `4887`, `4888`, `4896`, `4768` |
| **Temel İyileştirme** | CA ACL temizliği, `RoleSeparationEnabled = 1`, `OfficerRights` kısıtlaması, `SubCA` kaldırma, `AuditFilter = 127` |
