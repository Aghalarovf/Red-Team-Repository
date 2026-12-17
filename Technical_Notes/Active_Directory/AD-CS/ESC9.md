# ESC9: Güvenlik Uzantısı Eksikliği (`CT_FLAG_NO_SECURITY_EXTENSION` — OID `1.3.6.1.4.1.311.25.2`)

## 1. Genel Bakış ve Teknik Mekanizma

Active Directory Certificate Services (AD CS) ortamlarında sertifika tabanlı kimlik doğrulama (PKINIT / Kerberos ve Schannel / TLS), verilen bir X.509 sertifikasının Active Directory içerisindeki doğru güvenlik sorumlusuna (kullanıcı veya bilgisayar hesabı) güvenli biçimde eşlenmesine dayanır.

Microsoft, Mayıs 2022 tarihli **KB5014754** (*Certificate-based authentication changes on Windows domain controllers*) güvenlik güncelleştirmesi ile sertifika-hesap eşleme (certificate-to-account mapping) mekanizmasını sertleştirmiştir. Bu güncelleştirme öncesinde Etki Alanı Denetleyicileri (Domain Controller — DC), bir sertifikayı hesaba eşlerken çoğunlukla **Subject Alternative Name (SAN)** alanındaki `userPrincipalName` (UPN) veya `dNSName` gibi değiştirilebilir özniteliklere güveniyordu.

### `szOID_NTDS_CA_SECURITY_EXT` (`1.3.6.1.4.1.311.25.2`) Uzantısı

KB5014754 ile birlikte AD CS Sertifika Yetkilileri (CA), yayımladıkları sertifikaların içine yeni bir X.509 uzantısı eklemeye başlamıştır:

- **Uzantı Adı:** `szOID_NTDS_CA_SECURITY_EXT` (NTDS CA Security Extension)
- **OID:** `1.3.6.1.4.1.311.25.2`
- **İçerik:** Sertifikayı talep eden Active Directory nesnesinin değişmez güvenlik tanımlayıcısı (**ObjectSID**, örn. `S-1-5-21-...-1105`).

Bir kullanıcı veya bilgisayar hesabı Kerberos PKINIT (`AS-REQ`) ile kimlik doğrulama yaptığında, KDC (Key Distribution Center) sertifika içindeki `1.3.6.1.4.1.311.25.2` uzantısında bulunan `ObjectSID` değerini okur ve bunu Active Directory'deki hedef hesabın gerçek `objectSid` değeriyle doğrudan karşılaştırır. Bu mekanizma **Güçlü Eşleme (Strong Mapping)** olarak adlandırılır. `ObjectSID` özniteliği bir hesap için değişmez olduğundan, yalnızca UPN veya dNSName gibi özniteliklerin değiştirilmesi güçlü eşlemeyi atlatamaz.

### `CT_FLAG_NO_SECURITY_EXTENSION` Bayrağının Rolü

**ESC9**, bir sertifika şablonunun `msPKI-Enrollment-Flag` özniteliğinde **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x00080000` / ondalık `524288`) bayrağının etkinleştirilmiş olması durumunu ifade eder.

Bu bayrak tanımlandığında:
1. Sertifika Yetkilisi (CA), bu şablondan üretilen sertifikalara `1.3.6.1.4.1.311.25.2` (`szOID_NTDS_CA_SECURITY_EXT`) uzantısını **eklemez**.
2. Sertifika, talep eden hesabın `ObjectSID` bilgisini taşımadığı için KDC tarafında güçlü SID eşlemesi yapılamaz.
3. Etki Alanı Denetleyicisi **Uyumluluk Modunda (Compatibility Mode — `StrongCertificateBindingEnforcement = 1`)** çalışıyorsa, KDC bu sertifikayı reddetmek yerine **Zayıf Eşleme (Weak Mapping)** yöntemine geri döner ve kimlik doğrulamayı SAN içindeki UPN/dNSName değerine göre gerçekleştirir.

> [!NOTE]
> `CT_FLAG_NO_SECURITY_EXTENSION` bayrağı normalde yalnızca SID bilgisi taşımayan veya eski uyumluluk gerektiren özel cihaz/ağ ekipmanı sertifikaları için tasarlanmıştır. İstemci kimlik doğrulaması (Client Authentication) yapabilen genel kullanıcı veya bilgisayar şablonlarında etkin bırakılması kritik bir yapılandırma zafiyetidir.

---

## 2. Zafiyet Koşulları ve Kritik Bayraklar / Kayıt Defteri Değerleri

ESC9 yapılandırma zafiyetinin güvenlik riski oluşturabilmesi için aşağıdaki koşulların bir arada bulunması gerekir:

### 2.1. Sertifika Şablonu Koşulları

| Öznitelik / Parametre | Gerekli Değer / Koşul | Açıklama |
|---|---|---|
| `msPKI-Enrollment-Flag` | `0x00080000` (`524288`) bitinin açık olması (`CT_FLAG_NO_SECURITY_EXTENSION`) | CA'nın sertifikaya `1.3.6.1.4.1.311.25.2` (ObjectSID) uzantısını eklemesini engeller. |
| `msPKI-Certificate-Name-Flag` | `CT_FLAG_SUBJECT_ALT_REQUIRE_UPN` (`0x02000000`) veya `CT_FLAG_SUBJECT_ALT_REQUIRE_DNS` (`0x00800000`) | Sertifika SAN alanında UPN veya DNS adı bulunur; zayıf eşleme bu alan üzerinden gerçekleşir. |
| `pKIExtendedKeyUsage` (EKU) | İstemci Kimlik Doğrulaması destekleyen EKU'lar: `1.3.6.1.5.5.7.3.2` (Client Authentication), `1.3.6.1.5.2.3.4` (PKINIT Client Auth), `1.3.6.1.4.1.311.20.2.2` (Smart Card Logon), `2.5.29.37.0` (Any Purpose) veya boş EKU | Sertifikanın Kerberos/Schannel kimlik doğrulamasında kullanılabilmesini sağlar. |
| Kayıt Yetkisi (Enrollment Rights) | Düşük yetkili kullanıcıların veya grupların `Enroll` / `Autoenroll` iznine sahip olması | İlgili şablondan sertifika talep edilebilmesi gerekir. |
| Yönetici Onayı (Manager Approval) | `CT_FLAG_PEND_ALL_REQUESTS` (`0x00000002`) kapalı ve `msPKI-RA-Signature` = `0` | Sertifikanın ek onay olmadan otomatik verilmesi durumu. |

### 2.2. Etki Alanı Denetleyicisi (KDC) Kayıt Defteri Koşulu

KDC'nin güvenlik uzantısı olmayan sertifikaları nasıl işleyeceği şu kayıt defteri anahtarı tarafından belirlenir:

- **Kayıt Defteri Yolu:** `HKLM\SYSTEM\CurrentControlSet\Services\Kdc`
- **Değer Adı:** `StrongCertificateBindingEnforcement` (`REG_DWORD`)

| Değer | Mod Adı | ESC9 Üzerindeki Etkisi |
|---|---|---|
| `0` | Devre Dışı (Disabled) | Güçlü eşleme zorunlu değildir. Sertifikalar zayıf eşleme ile kabul edilir (Ayrıca ESC10 kapsamına girer). |
| `1` | Uyumluluk Modu (Compatibility Mode — KB5014754 sonrası eski varsayılan) | Sertifikada SID uzantısı varsa güçlü eşleme yapılır; **yoksa (ESC9) zayıf eşlemeye düşülür** ve uyarı olayı (Event ID 39) üretilir. |
| `2` | Tam Zorlama Modu (Full Enforcement Mode — Önerilen / Eylül 2025 itibarıyla zorunlu varsayılan) | Güçlü eşleme yapılamayan (SID uzantısı içermeyen veya açık eşlemesi olmayan) tüm sertifikalar **reddedilir** (Event ID 40/41). ESC9 etkisiz hale gelir. |

### 2.3. Hesap Özniteliği Değiştirme Yetkisi (Delegation / ACL)

ESC9'un ayrıcalık yükseltme riskine dönüşebilmesi için ayrıca, düşük yetkili bir hesabın başka bir kullanıcı veya bilgisayar hesabının `userPrincipalName` (veya bilgisayar hesapları için `dNSHostName`) özniteliğini değiştirme yetkisine (`GenericAll`, `GenericWrite`, `WriteProperty` üzerinde `userPrincipalName`) sahip olması gerekir.

---

## 3. Denetim ve Yapılandırma Kontrolü (Auditing)

Aşağıdaki komutlar, Active Directory ortamında `CT_FLAG_NO_SECURITY_EXTENSION` bayrağına sahip şablonları ve Etki Alanı Denetleyicilerindeki `StrongCertificateBindingEnforcement` yapılandırmasını tespit etmek için kullanılır.

### 3.1. PowerShell (ActiveDirectory Modülü) ile Şablon Denetimi

```powershell
# Configuration Naming Context yolunu al
$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplatesDN = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"

# CT_FLAG_NO_SECURITY_EXTENSION = 0x80000 (524288)
$FlagNoSecExt = 0x80000

Get-ADObject -SearchBase $TemplatesDN -Filter 'objectClass -eq "pKICertificateTemplate"' `
    -Properties cn, displayName, 'msPKI-Enrollment-Flag', 'msPKI-Certificate-Name-Flag', pKIExtendedKeyUsage, 'msPKI-RA-Signature' |
Where-Object { ($_.'msPKI-Enrollment-Flag' -band $FlagNoSecExt) -ne 0 } |
Select-Object cn, displayName,
    @{Name='EnrollmentFlagHex'; Expression={'0x{0:X8}' -f $_.'msPKI-Enrollment-Flag'}},
    @{Name='NameFlagHex'; Expression={'0x{0:X8}' -f $_.'msPKI-Certificate-Name-Flag'}},
    @{Name='EKUs'; Expression={($_.pKIExtendedKeyUsage -join ', ')}},
    'msPKI-RA-Signature' |
Format-Table -AutoSize
```

### 3.2. LDAP Bitwise Filtresi ile Hızlı Sorgulama

Active Directory LDAP bitwise AND eşleştirme kuralı (`1.2.840.113556.1.4.803` — `LDAP_MATCHING_RULE_BIT_AND`) kullanılarak doğrudan sorgu çalıştırılabilir:

```powershell
$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplatesDN = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"

# 524288 = 0x00080000 (CT_FLAG_NO_SECURITY_EXTENSION)
Get-ADObject -SearchBase $TemplatesDN `
    -LDAPFilter "(&(objectClass=pKICertificateTemplate)(msPKI-Enrollment-Flag:1.2.840.113556.1.4.803:=524288))" `
    -Properties displayName, 'msPKI-Enrollment-Flag', pKIExtendedKeyUsage |
Select-Object Name, displayName, 'msPKI-Enrollment-Flag', pKIExtendedKeyUsage
```

### 3.3. `certutil` ile Şablon ve Yayımlanmış Şablon Kontrolü

CA sunucusu üzerinde şablon bayraklarını incelemek için:

```cmd
certutil -v -template | findstr /I "TemplatePropCommonName msPKI-Enrollment-Flag CT_FLAG_NO_SECURITY_EXTENSION"
```

Belirli bir şablonun tüm özniteliklerini ve uzantı bayraklarını ayrıntılı incelemek için:

```cmd
certutil -v -template "<SablonAdi>"
```

Şablonun aktif bir CA tarafından yayımlanıp yayımlanmadığını (Published) doğrulamak için:

```cmd
certutil -catemplates
```

### 3.4. Etki Alanı Denetleyicilerinde `StrongCertificateBindingEnforcement` Kontrolü

Yerel bir DC üzerinde `reg query` ile kontrol:

```cmd
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Kdc" /v StrongCertificateBindingEnforcement
```

Tüm Etki Alanı Denetleyicileri üzerinde uzaktan PowerShell denetimi:

```powershell
$DCs = (Get-ADDomainController -Filter *).HostName

Invoke-Command -ComputerName $DCs -ScriptBlock {
    $Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc"
    $Val = (Get-ItemProperty -Path $Path -Name "StrongCertificateBindingEnforcement" -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
    [PSCustomObject]@{
        DomainController = $env:COMPUTERNAME
        Value            = if ($null -eq $Val) { "Tanımlı Değil (OS Varsayılanı)" } else { $Val }
        Status           = switch ($Val) {
            0 { "KRİTİK: Devre Dışı (Disabled)" }
            1 { "RİSKLİ: Uyumluluk Modu (Compatibility)" }
            2 { "GÜVENLİ: Tam Zorlama (Full Enforcement)" }
            default { "Kayıt Defteri Anahtarı Eksik - Yama Seviyesini Kontrol Edin" }
        }
    }
} | Format-Table -AutoSize
```

### 3.5. Verilmiş Bir Sertifikada OID `1.3.6.1.4.1.311.25.2` Varlığının Doğrulanması

Örnek bir `.cer` dosyası incelenerek güvenlik uzantısının mevcut olup olmadığı kontrol edilebilir:

```cmd
certutil -dump ornek_sertifika.cer | findstr /I "1.3.6.1.4.1.311.25.2"
```

Çıktı boş ise sertifika `szOID_NTDS_CA_SECURITY_EXT` uzantısını içermemektedir.

---

## 4. Risk ve Etki Analizi

ESC9, doğrudan tek başına bir kimlik taklidi oluşturmaz; ancak **kimlik doğrulama katmanındaki güçlü SID bağlamasını ortadan kaldırarak** kimlik eşlemesini değiştirilebilir dizin özniteliklerine (`userPrincipalName` veya `dNSHostName`) indirger.

### Kavramsal Etki Akışı

1. **Güçlü Bağlamanın Devre Dışı Kalması:** Normal şartlarda, bir hesabın UPN değeri geçici olarak başka bir yetkili hesabın `sAMAccountName` veya UPN değerine benzer biçimde değiştirilse bile, CA tarafından verilen sertifikada talep eden hesabın kendi `ObjectSID` değeri (`1.3.6.1.4.1.311.25.2`) yer alır. KDC, PKINIT doğrulaması sırasında SID değerini baz aldığı için sertifika yalnızca gerçek sahibine eşlenir.
2. **Zayıf Eşlemeye Geri Dönüş:** Şablonda `CT_FLAG_NO_SECURITY_EXTENSION` etkinleştirildiğinde sertifika SID uzantısı olmadan üretilir.
3. **Kimlik Çakışması ve Yanlış Hesap Eşlemesi:** Eğer DC uyumluluk modundaysa (`StrongCertificateBindingEnforcement = 1`), KDC sertifikadaki SAN UPN alanını Active Directory'de arar. `userPrincipalName` üzerinde yazma yetkisi bulunan bir güvenlik sorumlusu, kontrol ettiği bir hesabın UPN değerini yetkili bir hedef hesabın kimliğiyle eşleşecek biçimde geçici olarak değiştirebilir, güvenlik uzantısı olmayan bir sertifika alabilir ve ardından UPN değerini eski haline döndürebilir.
4. **Yetki Yükseltme (Privilege Escalation):** Sertifika artık hedef yüksek yetkili hesabın kimliğini SAN alanında taşır ve içinde orijinal hesabın SID'i bulunmadığı için KDC, zayıf eşleme sırasında bu sertifikayı hedef yetkili hesaba eşleyerek yetkili Kerberos TGT biletleri düzenleyebilir.

**Özet Risk Değerlendirmesi:**
- **Gizlilik / Bütünlük Etkisi:** Yüksek / Kritik (Yetkili hesaplara veya Etki Alanı Yöneticisi düzeyine erişim riski).
- **Ön Koşul Bağımlılığı:** Yayımlanmış zafiyetli şablon + DC Uyumluluk Modu (`1`) + bir hesap üzerinde `userPrincipalName` / `dNSHostName` yazma izni.

---

## 5. Tespit ve İzleme (Event ID'ler ve Loglama)

ESC9 ile ilişkili hem yapılandırma değişikliklerini hem de zayıf sertifika eşleme olaylarını izlemek için **System (KDC)**, **Security (AD CS)** ve **Directory Service** günlükleri korelasyon altına alınmalıdır.

### 5.1. Kritik Windows Olay Kimlikleri (Event ID)

| Event ID | Log Kaynağı | Açıklama ve İzleme Önemi |
|---|---|---|
| **39** | `System` (Kaynak: `Kerberos-Key-Distribution-Center`) | **Kritik Gösterge:** KDC, güçlü eşleme yapılamayan (SID uzantısı eksik) bir sertifikayı **Uyumluluk Modu** nedeniyle kabul etmiştir. Ortamda ESC9 şablonlarının veya eski sertifikaların aktif olarak kullanıldığını gösterir. |
| **40** | `System` (Kaynak: `Kerberos-Key-Distribution-Center`) | KDC, `StrongCertificateBindingEnforcement = 2` (Full Enforcement) nedeniyle güçlü eşlemesi olmayan bir sertifikayı reddetmiştir. |
| **41** | `System` (Kaynak: `Kerberos-Key-Distribution-Center`) | Sertifika `1.3.6.1.4.1.311.25.2` uzantısı taşıyor ancak içindeki SID, Active Directory'deki hedef hesabın `objectSid` değeri ile uyuşmuyor. Olası kimlik taklidi girişimi göstergesidir. |
| **4886** | `Security` (AD CS Auditing) | Sertifika Yetkilisi bir sertifika talebi aldı. Talep eden kullanıcı ve şablon adı incelenmelidir. |
| **4887** | `Security` (AD CS Auditing) | Sertifika Yetkilisi bir sertifikayı onayladı ve yayımladı. `CT_FLAG_NO_SECURITY_EXTENSION` içeren şablonlardan verilen sertifikalar alarmlanmalıdır. |
| **4899** | `Security` (AD CS Auditing) | Bir sertifika şablonu güncellendi. `msPKI-Enrollment-Flag` özniteliğine `0x80000` eklenip eklenmediği izlenmelidir. |
| **5136** | `Security` (Directory Service Changes) | Active Directory nesnesi değiştirildi. Hem `pKICertificateTemplate` nesnelerindeki `msPKI-Enrollment-Flag` değişiklikleri hem de kullanıcı/bilgisayar nesnelerindeki olağandışı `userPrincipalName` / `dNSHostName` değişiklikleri takip edilmelidir. |

### 5.2. Event ID 39 / 40 / 41 İçin PowerShell Sorgusu

Etki Alanı Denetleyicisinde son 7 gündeki KDC sertifika eşleme uyarılarını listelemek için:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'System'
    Id        = 39, 40, 41
    StartTime = (Get-Date).AddDays(-7)
} -ErrorAction SilentlyContinue |
Select-Object TimeCreated, Id, LevelDisplayName, Message |
Format-List
```

---

## 6. Sıkılaştırma ve İyileştirme (Hardening & Remediation)

ESC9 riskini kalıcı olarak ortadan kaldırmak için hem **Etki Alanı Denetleyicisi** seviyesinde hem de **Sertifika Şablonu** seviyesinde sıkılaştırma yapılmalıdır.

### 6.1. KDC Üzerinde Tam Zorlama Modunu (Full Enforcement) Etkinleştirme

Tüm Etki Alanı Denetleyicilerinde `StrongCertificateBindingEnforcement` değerini `2` olarak ayarlayın. Bu işlem, SID uzantısı olmayan veya açık eşleme (`altSecurityIdentities`) tanımlanmamış sertifikaların Kerberos kimlik doğrulamasında kullanılmasını tamamen engeller.

> [!IMPORTANT]
> `StrongCertificateBindingEnforcement = 2` ayarına geçmeden önce tüm DC'lerde **Event ID 39** kayıtlarını en az 14–30 gün izleyerek, eski cihazlardan veya 3. parti CA'lardan gelen meşru zayıf eşlemeli sertifikaları tespit edin ve bunları güçlü eşlemeye (veya `X509:<SKI>` / `X509:<SHA1-PUKEY>` / `X509:<I>...<SR>...` formatında açık eşlemeye) geçirin.

```cmd
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Kdc" /v StrongCertificateBindingEnforcement /t REG_DWORD /d 2 /f
```

Değişiklik KDC tarafından dinamik olarak okunur; ancak tutarlılık açısından planlı bakım penceresinde KDC servisinin yeniden başlatılması (`Restart-Service kdc`) doğrulanabilir.

### 6.2. Şablondan `CT_FLAG_NO_SECURITY_EXTENSION` Bayrağını Kaldırma

İstemci kimlik doğrulaması için kullanılan şablonlardan `0x00080000` (`524288`) bayrağını kaldırın:

```powershell
$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$TemplateName = "<ZafiyetliSablonCN>"
$TemplateDN = "CN=$TemplateName,CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigNC"

$Template = Get-ADObject -Identity $TemplateDN -Properties 'msPKI-Enrollment-Flag'
$CurrentFlag = [int]$Template.'msPKI-Enrollment-Flag'

# Bitwise AND NOT ile 0x00080000 bayrağını temizle
$NewFlag = $CurrentFlag -band (-bnot 0x80000)

Set-ADObject -Identity $TemplateDN -Replace @{'msPKI-Enrollment-Flag' = $NewFlag}
```

Bayrak kaldırıldıktan sonra:
- CA servisinin şablon önbelleğini güncellemesi beklenir veya CA yeniden başlatılır (`Restart-Service certsvc`).
- Önceden bu şablondan verilmiş ve SID uzantısı içermeyen aktif sertifikalar değerlendirilerek yeniden yayımlanır (re-enroll) ve eski sertifikalar iptal edilir (revoke).

### 6.3. Dizin Delegasyonu (ACL) ve En Az Ayrıcalık İlkesi

- Gereksiz hesapların veya grupların başka kullanıcı/bilgisayar nesneleri üzerinde `GenericAll`, `GenericWrite` veya `WriteProperty (userPrincipalName / dNSHostName)` izinlerine sahip olmadığından emin olun.
- Yüksek ayrıcalıklı hesapların (Tier 0) bulunduğu OU'lar üzerinde sıkı ACL denetimi uygulayın.
- Kullanılmayan veya yalnızca eski uyumluluk için oluşturulmuş şablonları CA üzerinden **Yayından Kaldırın (Unpublish)**.

---

## 7. Özet Referans Tablosu

| Bileşen | Detay |
|---|---|
| **Zafiyet Kodu** | ESC9 |
| **Kök Neden** | Şablonda `CT_FLAG_NO_SECURITY_EXTENSION` (`0x00080000`) bayrağının açık olması ve DC'nin `StrongCertificateBindingEnforcement = 1` (Uyumluluk) veya `0` modunda çalışması |
| **İlgili OID** | `1.3.6.1.4.1.311.25.2` (`szOID_NTDS_CA_SECURITY_EXT` — ObjectSID uzantısı) |
| **İlgili Öznitelik** | `msPKI-Enrollment-Flag` (`0x00080000` / `524288`) |
| **Kritik Kayıt Defteri Anahtarı** | `HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement` |
| **Güvenli Değer** | `StrongCertificateBindingEnforcement = 2` (Full Enforcement) ve şablonda `0x00080000` kapalı |
| **İlgili KB Güncelleştirmesi** | Microsoft KB5014754 |
| **İzlenecek Event ID'ler** | KDC: `39`, `40`, `41` \| AD CS: `4886`, `4887`, `4899` \| AD: `5136` |
| **Temel Savunma** | Tüm DC'lerde `StrongCertificateBindingEnforcement = 2` zorlaması, şablondan `CT_FLAG_NO_SECURITY_EXTENSION` kaldırılması ve UPN yazma delegasyonlarının sıkılaştırılması |
