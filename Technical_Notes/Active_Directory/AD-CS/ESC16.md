# ESC16: CA Genelinde Güvenlik Uzantısının Devre Dışı Bırakılması (`szOID_NTDS_CA_SECURITY_EXT` — `DisableExtensionList`)

## 1. Genel Bakış ve Teknik Mekanizma

**ESC16**, bir Enterprise Sertifika Yetkilisinin (CA) ilke modülü yapılandırmasında yer alan **`DisableExtensionList`** kayıt defteri değerine **`1.3.6.1.4.1.311.25.2` (`szOID_NTDS_CA_SECURITY_EXT`)** OID'sinin eklenmesiyle ortaya çıkan **CA düzeyinde (global)** bir güvenlik zafiyetidir.

### `szOID_NTDS_CA_SECURITY_EXT` Uzantısı Nedir?

Microsoft, **KB5014754** (Mayıs 2022 güvenlik güncelleştirmesi) ile Active Directory ortamlarındaki sertifika tabanlı kimlik doğrulama (Kerberos PKINIT ve Schannel) süreçlerinde **Güçlü Sertifika Eşleştirme (Strong Certificate Mapping)** mekanizmasını zorunlu hâle getirmek amacıyla **`szOID_NTDS_CA_SECURITY_EXT`** (`1.3.6.1.4.1.311.25.2`) X.509 uzantısını devreye almıştır.

Normal şartlarda bir Enterprise CA, Active Directory'deki bir kullanıcı veya bilgisayar hesabı için sertifika ürettiğinde, bu uzantı içerisine talep eden hesabın benzersiz **Güvenlik Tanımlayıcısını (ObjectSID)** (`tag:microsoft.com,2022-09-14:sid:<S-1-5-21-...>`) otomatik olarak gömer. Etki Alanı Denetleyicisi (KDC), sertifika ile kimlik doğrulama isteği aldığında yalnızca Subject/SAN alanındaki `userPrincipalName` (UPN) veya `dNSHostName` değerine güvenmek yerine bu **SID uzantısını** doğrulayarak kimlik eşleştirmesini kesin biçimde yapar.

### `DisableExtensionList` ile Global Devre Dışı Bırakma Mekanizması

Bazı eski (legacy) uygulamalar, ağ cihazları veya üçüncü taraf doğrulama sistemleriyle yaşanan uyumluluk sorunlarını geçici olarak gidermek amacıyla yöneticiler, CA ilke modülünün **`DisableExtensionList`** ayarına `1.3.6.1.4.1.311.25.2` OID'sini ekleyebilmektedir.

Bu ayar yapıldığında:
- **CA üzerinde yayımlanan TÜM sertifika şablonları** için `szOID_NTDS_CA_SECURITY_EXT` uzantısının üretilmesi küresel olarak engellenir.
- Şablon bazında `CT_FLAG_NO_SECURITY_EXTENSION` (`0x00080000`) bayrağı tanımlı **olmasa dahi**, bu CA tarafından verilen hiçbir yeni sertifika SID güvenlik uzantısını içermez.

```text
[CA İlke Modülü Yapılandırması]
  HKLM\...\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy
    └─ DisableExtensionList (REG_MULTI_SZ):
         └─ 1.3.6.1.4.1.311.25.2  (szOID_NTDS_CA_SECURITY_EXT)
                │
                ▼
[Enterprise CA — Sertifika Üretim Süreci]
  ├─ Şablon: Herhangi bir kimlik doğrulama şablonu (User, Machine, vb.)
  ├─ Şablonda CT_FLAG_NO_SECURITY_EXTENSION yok
  └─ CA global kural gereği SID uzantısını (1.3.6.1.4.1.311.25.2) sertifikadan ÇIKARIR
                │
                ▼
[Üretilen X.509 Sertifikası]
  ├─ SAN (UPN / DNS): Talep anındaki hesap özniteliği
  └─ szOID_NTDS_CA_SECURITY_EXT: YOK (SID bağlaması bulunmuyor)
```

> **Kritik Sonuç:** CA'nın ürettiği sertifikalar SID içermediği için, Etki Alanı Denetleyicisi **Uyumluluk Modunda (`StrongCertificateBindingEnforcement = 1`)** çalışıyorsa zayıf eşleştirmeye (Weak Mapping — UPN/SAN tabanlı eşleştirme) geri düşer. Bu durum, başka bir hesabın UPN veya DNS adını değiştirebilen bir aktörün herhangi bir standart kimlik doğrulama şablonu üzerinden hedef hesabın kimliğine bürünmesine zemin hazırlar.

---

## 2. Zafiyet Koşulları ve Kritik Öznitelikler / Bayraklar

ESC16'nın etki yaratabilmesi için aşağıdaki mimari ve yapılandırma koşullarının bir arada bulunması gerekir:

1. **CA Düzeyinde Güvenlik Uzantısının Devre Dışı Olması:**
   - CA sunucusunda `DisableExtensionList` içerisinde **`1.3.6.1.4.1.311.25.2`** OID'si tanımlı olmalıdır.
2. **Etki Alanı Denetleyicisinde (KDC) Tam Zorunluluğun Etkin Olmaması:**
   - DC üzerindeki `StrongCertificateBindingEnforcement` kayıt defteri değeri **`0` (Disabled)** veya **`1` (Compatibility Mode — varsayılan geçiş modu)** olmalıdır.
   - *(Not: DC üzerinde `StrongCertificateBindingEnforcement = 2` [Full Enforcement] etkinse, SID uzantısı olmayan sertifikalarla yapılan Kerberos PKINIT kimlik doğrulaması KDC tarafından doğrudan reddedilir; ancak bu durum mevcut ortamda meşru sertifikalı kullanıcılar için hizmet kesintisine yol açacağından CA tarafındaki yanlış yapılandırma mutlaka düzeltilmelidir.)*
3. **Kimlik Doğrulama Amaçlı Aktif Şablon:**
   - İlgili CA üzerinde kimlik doğrulamaya izin veren (ör. `Client Authentication` `1.3.6.1.5.5.7.3.2`, `Smart Card Logon` `1.3.6.1.4.1.311.20.2.2` veya `PKINIT Client Authentication` `1.3.6.1.5.2.3.4`) ve Subject/SAN bilgisini Active Directory'den (`CT_FLAG_SUBJECT_ALT_REQUIRE_UPN` veya `CT_FLAG_SUBJECT_ALT_REQUIRE_DNS`) alan en az bir şablon yayımlanmış olmalıdır (ör. yerleşik `User` veya `Machine` şablonları).
4. **Hedef Öznitelik Üzerinde Yazma Yetkisi (İstismar Ön Koşulu):**
   - Bir hesabın `userPrincipalName` (UPN) veya bilgisayar hesabının `dNSHostName` özniteliğini değiştirme yetkisine (`GenericAll`, `GenericWrite`, `WriteProperty`) sahip bir güvenlik sorumlusu bulunmalıdır.

### Kritik Kayıt Defteri Yolları, Değerler ve OID'ler

| Bileşen / Kayıt Defteri Yolu | Değer / OID | Açıklama |
| :--- | :--- | :--- |
| **CA İlke Modülü Kayıt Defteri Yolu** | `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA-Adı>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\DisableExtensionList` | CA genelinde üretilmesi engellenen X.509 uzantılarının `REG_MULTI_SZ` listesi. |
| **Devre Dışı Bırakılan OID** | `1.3.6.1.4.1.311.25.2` (`szOID_NTDS_CA_SECURITY_EXT`) | AD CS tarafından sertifikaya eklenen ObjectSID güvenlik uzantısı. |
| **KDC Güçlü Eşleştirme Anahtarı** | `HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement` | `0`: Kapalı, `1`: Uyumluluk Modu (zayıf eşleştirmeye izin verir), `2`: Tam Zorunluluk (SID zorunlu). |
| **Schannel Sertifika Eşleştirme Anahtarı** | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel\CertificateMappingMethods` | TLS/Schannel tabanlı sertifika eşleştirme yöntemlerini belirleyen bitmask (`0x18` veya `0x1F` vb.). |
| **Şablon SAN Bayrakları (`msPKI-Certificate-Name-Flag`)** | `0x20000000` (`CT_FLAG_SUBJECT_ALT_REQUIRE_UPN`) / `0x08000000` (`CT_FLAG_SUBJECT_ALT_REQUIRE_DNS`) | Sertifika SAN alanının AD üzerindeki UPN veya DNS özniteliğinden doldurulacağını belirtir. |

---

## 3. Denetim ve Yapılandırma Kontrolü (Auditing)

Ortamda ESC16 yapılandırmasının bulunup bulunmadığını doğrulamak için hem **CA sunucusu** hem de **Etki Alanı Denetleyicileri (DC)** üzerinde denetim yapılmalıdır.

### 3.1. CA Sunucusu Üzerinde `certutil` ile Kontrol

CA sunucusunda yerel olarak çalıştırılacak en hızlı doğrulama komutu:

```powershell
# DisableExtensionList içeriğini görüntüle
certutil -getreg policy\DisableExtensionList
```

Çıktıda **`1.3.6.1.4.1.311.25.2`** değeri görünüyorsa ilgili CA sunucusu **ESC16** durumundadır.

### 3.2. PowerShell ile Kayıt Defteri Üzerinden Doğrudan Denetim

Yerel veya uzaktan (`Invoke-Command`) tüm Enterprise CA sunucularında kayıt defteri kontrolü:

```powershell
# CA adını otomatik tespit et ve DisableExtensionList içeriğini denetle
$ActiveCA = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration").Active
$PolicyPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$ActiveCA\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
$DisabledExts = (Get-ItemProperty -Path $PolicyPath -Name "DisableExtensionList" -ErrorAction SilentlyContinue).DisableExtensionList

[PSCustomObject]@{
    CAName                = $ActiveCA
    DisableExtensionList  = ($DisabledExts -join ", ")
    ESC16Vulnerable       = ($DisabledExts -contains "1.3.6.1.4.1.311.25.2")
} | Format-List
```

### 3.3. Active Directory Üzerinden Tüm Enterprise CA Sunucularını Listeleme ve Toplu Denetim

```powershell
Import-Module ActiveDirectory

$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$EnrollmentContainer = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$ConfigNC"

# Ortamdaki tüm Enterprise CA sunucularını bul
$CAs = Get-ADObject -SearchBase $EnrollmentContainer -LDAPFilter "(objectClass=pKIEnrollmentService)" -Properties Name, dNSHostName

foreach ($ca in $CAs) {
    Write-Host "[*] Denetleniyor: $($ca.Name) ($($ca.dNSHostName))" -ForegroundColor Cyan
    Invoke-Command -ComputerName $ca.dNSHostName -ScriptBlock {
        $active = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration").Active
        $path = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$active\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
        $list = (Get-ItemProperty -Path $path -Name "DisableExtensionList" -ErrorAction SilentlyContinue).DisableExtensionList
        [PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            CAName       = $active
            DisabledOIDs = ($list -join ", ")
            HasESC16     = ($list -contains "1.3.6.1.4.1.311.25.2")
        }
    }
}
```

### 3.4. Etki Alanı Denetleyicilerinde (DC) KDC Güçlü Eşleştirme Kontrolü

```powershell
# Tüm DC'lerde StrongCertificateBindingEnforcement değerini denetle
Get-ADDomainController -Filter * | ForEach-Object {
    $dc = $_.HostName
    $val = Invoke-Command -ComputerName $dc -ScriptBlock {
        (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" -Name "StrongCertificateBindingEnforcement" -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
    }
    [PSCustomObject]@{
        DomainController = $dc
        EnforcementValue = if ($null -eq $val) { "Tanımlı Değil (Varsayılan: 1 - Uyumluluk)" } else { $val }
    }
} | Format-Table -AutoSize
```

### 3.5. Üretilen Sertifikalarda SID Uzantısının Doğrulanması

Mevcut bir `.cer` dosyasında `szOID_NTDS_CA_SECURITY_EXT` (`1.3.6.1.4.1.311.25.2`) uzantısının bulunup bulunmadığını kontrol etmek için:

```powershell
certutil -dump ornek_sertifika.cer | Select-String -Pattern "1.3.6.1.4.1.311.25.2|NTDS_CA_SECURITY_EXT"
```

---

## 4. Risk ve Etki Analizi

ESC16, bir CA sunucusunun tüm sertifika yaşam döngüsü boyunca **KB5014754 güçlü sertifika eşleştirme korumasını geçersiz kılmasına** neden olur.

### Temel Etki Mekanizması

1. **Etki Alanı Geneli Zayıf Eşleştirme (Weak Mapping):** CA üzerinden üretilen hiçbir sertifika ObjectSID taşımadığı için, KDC sertifika sahibini yalnızca `userPrincipalName` (UPN) veya `dNSHostName` gibi değiştirilebilir Active Directory öznitelikleri üzerinden eşleştirmek zorunda kalır.
2. **UPN / DNS Manipülasyonu ile Kimliğe Bürünme:** Active Directory'de başka bir kullanıcı veya bilgisayar hesabı üzerinde `GenericWrite` / `WriteProperty` (`userPrincipalName` veya `dNSHostName`) yetkisine sahip bir hesap (örneğin yardım masası operatörleri, delegasyon verilmiş servis hesapları veya ele geçirilmiş bir orta düzey hesap), kontrol ettiği bir hesabın UPN'ini geçici olarak yüksek yetkili bir hedefin (ör. `administrator`) kimliğiyle örtüşecek biçimde değiştirdiğinde, standart `User` veya `Machine` şablonuyla alınan sertifika SID uzantısı içermediği için hedef hesap adına geçerli bir kimlik doğrulama bileti (TGT) alınmasına yol açabilir.
3. **Geniş Saldırı Yüzeyi:** Zafiyet tek bir hatalı şablonla sınırlı değildir; CA üzerinde yayımlanan **tüm kimlik doğrulama şablonları** (`User`, `Machine`, `Workstation Authentication`, `Smartcard Logon` vb.) aynı anda etkilenir.

### ESC16 ile ESC9 Karşılaştırması

ESC16 ve ESC9, her ikisi de sertifikada `szOID_NTDS_CA_SECURITY_EXT` (SID) güvenlik uzantısının bulunmamasına dayanır; ancak etki kapsamı ve kök neden açısından belirgin farklar taşırlar:

| Karşılaştırma Kriteri | ESC9 | ESC16 |
| :--- | :--- | :--- |
| **Yapılandırma Katmanı** | **Şablon düzeyi** (Active Directory LDAP nesnesi). | **CA düzeyi** (CA sunucusu yerel kayıt defteri / ilke modülü). |
| **Kök Neden** | Belirli bir şablonda `msPKI-Enrollment-Flag` içinde `CT_FLAG_NO_SECURITY_EXTENSION` (`0x00080000`) bayrağının tanımlı olması. | CA ilke modülünde `policy\DisableExtensionList` içine `1.3.6.1.4.1.311.25.2` OID'sinin eklenmesi. |
| **Etki Kapsamı** | Yalnızca ilgili bayrağa sahip **tekil şablon(lar)**. | İlgili CA üzerinde yayımlanan **TÜM şablonlar** (yerleşik `User`, `Machine` dâhil). |
| **Tespit Yöntemi** | LDAP üzerinden `pKICertificateTemplate` nesnelerini sorgulamak yeterlidir. | LDAP sorgusuyla **görünmez**; CA sunucusundan `certutil -getreg` veya uzaktan RPC/kayıt defteri sorgusu gerektirir. |
| **İyileştirme** | Şablondan `CT_FLAG_NO_SECURITY_EXTENSION` bayrağını kaldırmak. | CA kayıt defterinden `DisableExtensionList` içindeki `1.3.6.1.4.1.311.25.2` girdisini kaldırıp `CertSvc` hizmetini yeniden başlatmak. |

---

## 5. Tespit ve İzleme (Event ID'ler ve Loglama)

ESC16 yapılandırma değişikliklerini ve zayıf sertifika eşleştirmesiyle yapılan kimlik doğrulama girişimlerini izlemek için hem CA sunucularında hem de Etki Alanı Denetleyicilerinde merkezi günlük toplama (SIEM) yapılandırılmalıdır.

### Kritik Windows Olay Kimlikleri (Event ID)

| Event ID | Kaynak / Günlük | Anlamı ve İzleme Amacı |
| :--- | :--- | :--- |
| **4890** | Security (CA) | AD CS sertifika yöneticisi ayarları değiştirildi (ilke modülü ve CA yapılandırma değişikliklerinin takibi). |
| **4886** | Security (CA) | AD CS bir sertifika talebi aldı. Olağandışı UPN/SAN değerleriyle yapılan talepleri izlemek için kullanılır. |
| **4887** | Security (CA) | AD CS bir sertifika talebini onayladı ve yayımladı. Kısa süre önce UPN'i değişmiş bir hesap için sertifika üretilmesi kritik anomalidir. |
| **4899 / 4900** | Security (CA) | Sertifika şablonu güncelleme ve güvenlik izinleri (ACL) değişiklikleri. |
| **4657** | Security (CA) | Bir kayıt defteri değeri değiştirildi (*Audit Registry* ve SACL etkinse `DisableExtensionList` anahtarındaki değişiklikleri doğrudan yakalar). |
| **5136** | Security (DC) | Bir Active Directory dizin hizmeti nesnesi değiştirildi (`userPrincipalName` veya `dNSHostName` özniteliklerinin değiştirilmesini tespit eder). |
| **39** | System (KDC — DC) | **KB5014754:** Bir kullanıcı veya bilgisayar sertifikası güçlü eşleştirme kurallarına uymadığı için KDC tarafından reddedildi (Full Enforcement modunda). |
| **40** | System (KDC — DC) | **KB5014754:** KDC, güçlü eşleştirme (SID) bilgisi içermeyen bir sertifikayla uyumluluk modunda oturum açılmasına izin verdi (ESC16/ESC9 tespitinde en yüksek değerli olaylardan biridir). |
| **41** | System (KDC — DC) | **KB5014754:** Sertifikadaki SID veya oluşturma tarihi eşleştirme koşullarını sağlamadı / uyarı üretildi. |
| **4768** | Security (DC) | Kerberos Kimlik Doğrulama Bileti (TGT) talep edildi. `CertIssuerName`, `CertSerialNumber` ve `PreAuthType = 15/16` alanları üzerinden sertifika ile alınan biletler izlenir. |

### Tespit Mühendisliği İpuçları (SIEM Korelasyonu)

- **Yüksek Öncelikli Korelasyon Kuralı:**
  1. DC üzerinde bir hesabın `userPrincipalName` veya `dNSHostName` özniteliğinin değiştirilmesi (**Event ID 5136**),
  2. Kısa süre içinde (ör. 1–5 dakika) CA üzerinde aynı hesap adına sertifika yayımlanması (**Event ID 4887**),
  3. Ardından `userPrincipalName` değerinin eski hâline döndürülmesi (**Event ID 5136**) ve DC'de **Event ID 40** (zayıf eşleştirme uyarısı) ile **Event ID 4768** oluşması, doğrudan yüksek öncelikli olay müdahalesi gerektirir.
- **Sürekli Yapılandırma Denetimi:** CA sunucularındaki `DisableExtensionList` anahtarına yönelik kayıt defteri SACL denetimi (Event ID **4657**) etkinleştirilmeli ve zamanlanmış uyum taramalarıyla `1.3.6.1.4.1.311.25.2` değerinin varlığı periyodik olarak kontrol edilmelidir.

---

## 6. Sıkılaştırma ve İyileştirme (Hardening & Remediation)

ESC16 zafiyetini güvenli ve kesintisiz biçimde gidermek için aşağıdaki adımlar uygulanmalıdır:

### 6.1. `DisableExtensionList` İçerisinden `1.3.6.1.4.1.311.25.2` Değerinin Kaldırılması

CA sunucusu üzerinde yükseltilmiş (Administrator) PowerShell veya Komut İstemi ile yalnızca ilgili OID kaldırılır (`-` öneki mevcut listeden sadece bu değeri siler, diğer girdileri korur):

```powershell
# 1. Mevcut durumu yedekleyin / görüntüleyin
certutil -getreg policy\DisableExtensionList

# 2. szOID_NTDS_CA_SECURITY_EXT (1.3.6.1.4.1.311.25.2) OID'sini listeden çıkarın
certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.25.2

# 3. Değişikliğin etkinleşmesi için AD CS hizmetini yeniden başlatın
Restart-Service CertSvc

# 4. Değerin kaldırıldığını doğrulayın
certutil -getreg policy\DisableExtensionList
```

> **Operasyonel Not:** Eğer bu OID geçmişte eski bir ağ cihazı (ör. RADIUS/NPS entegrasyonu veya eski bir VPN geçidi) nedeniyle eklenmişse, global olarak tüm CA'da devre dışı bırakmak yerine:
> - Yalnızca o cihazın kullandığı özel şablon için alternatif uyumluluk/eşleştirme yöntemlerini (`altSecurityIdentities` üzerinden açık güçlü eşleştirme — `X509:<I>...<SR>...`) değerlendirin,
> - Mümkünse ilgili cihaz yazılımını güncelleyerek `szOID_NTDS_CA_SECURITY_EXT` uzantısıyla uyumlu hâle getirin.

### 6.2. Etki Alanı Denetleyicilerinde Tam Zorunluluk (Full Enforcement) Moduna Geçiş

CA tarafında SID uzantısı yeniden etkinleştirildikten ve mevcut istemci/sunucu sertifikaları yenilendikten sonra (Event ID **39/40/41** günlükleri temizlendiğinde), tüm DC'lerde güçlü sertifika eşleştirmesi tam zorunluluk moduna alınmalıdır:

```powershell
# DC üzerinde StrongCertificateBindingEnforcement değerini 2 (Full Enforcement) olarak ayarla
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" `
    -Name "StrongCertificateBindingEnforcement" -Value 2 -Type DWord
```

*(Not: Bu ayar KDC servisini yeniden başlatmadan da kısa sürede okunur; ancak kurumsal standartlar gereği GPO veya planlı bakım penceresinde uygulanması ve Event ID 39 hatalarının izlenmesi önerilir.)*

### 6.3. Active Directory Öznitelik Delegasyonlarının Gözden Geçirilmesi

- Kullanıcıların `userPrincipalName` ve bilgisayarların `dNSHostName` öznitelikleri üzerinde `GenericAll`, `GenericWrite` veya `WriteProperty` yetkisine sahip olan hesap ve gruplar en az yetki (Least Privilege) ilkesiyle sınırlandırılmalıdır.
- Yüksek yetkili hesapların (Tier-0 / Domain Admins) bulunduğu OU'lar üzerinde yetkisiz delegasyon bulunmadığı doğrulanmalıdır.

### 6.4. SID Uzantısı Olmadan Verilmiş Mevcut Sertifikaların İncelenmesi ve Yenilenmesi

- ESC16 etkin olduğu dönemde üretilmiş sertifikalar SID uzantısı içermeyecektir.
- Düzeltme sonrasında `Full Enforcement` (`2`) moduna geçilmeden önce, aktif kimlik doğrulama sertifikalarının otomatik yenileme (Autoenrollment) veya yeniden yayımlama (Re-enrollment) ile SID uzantılı olarak yenilenmesi sağlanmalı; şüpheli görülen eski sertifikalar iptal (Revoke) edilmelidir.

---

## 7. Özet Referans Tablosu

| Kategori | Detay |
| :--- | :--- |
| **Zafiyet Kodu** | ESC16 |
| **Etkilenen Bileşen** | Enterprise CA Varsayılan İlke Modülü (`CertificateAuthority_MicrosoftDefault.Policy`) |
| **Kritik Kayıt Defteri Yolu** | `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\DisableExtensionList` |
| **Kritik OID** | `1.3.6.1.4.1.311.25.2` (`szOID_NTDS_CA_SECURITY_EXT`) |
| **Etki Kapsamı** | İlgili CA üzerinde yayımlanan **tüm sertifika şablonları** (global) |
| **ESC9 ile Temel Farkı** | ESC9 şablon bazlı (`CT_FLAG_NO_SECURITY_EXTENSION`), ESC16 ise CA genelindedir (`DisableExtensionList`). |
| **Hızlı Denetim Komutu** | `certutil -getreg policy\DisableExtensionList` |
| **İzlenecek Event ID'ler** | CA: `4886`, `4887`, `4890`, `4657` — DC/KDC: `39`, `40`, `41`, `4768`, `5136` |
| **Birincil İyileştirme** | `certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.25.2` ardından `Restart-Service CertSvc` |
| **Kalıcı Sıkılaştırma** | Tüm DC'lerde `StrongCertificateBindingEnforcement = 2`, eski sertifikaların yenilenmesi ve UPN/DNS yazma izinlerinin daraltılması |
