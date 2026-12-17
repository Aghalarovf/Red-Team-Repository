# ESC10: Zayıf Sertifika Eşleme Yapılandırması (`StrongCertificateBindingEnforcement` ve `CertificateMappingMethods`)

## 1. Genel Bakış ve Teknik Mekanizma

Active Directory ortamlarında X.509 sertifikaları yalnızca Kerberos (PKINIT) üzerinden değil, aynı zamanda **Schannel** (LDAPS — 636/TCP, HTTPS/TLS istemci kimlik doğrulaması) üzerinden de kullanıcı ve bilgisayar hesaplarına eşlenir. **ESC10**, belirli bir sertifika şablonunun yanlış yapılandırılmasından ziyade, **Etki Alanı Denetleyicilerinin (Domain Controller — DC) sertifika-hesap eşleme (certificate-to-account mapping) kayıt defteri ayarlarının zayıf bırakılması** nedeniyle ortaya çıkan bir mimari yapılandırma zafiyetidir.

ESC9'dan temel farkı şudur: ESC9'da sorun belirli bir şablonda SID güvenlik uzantısının (`1.3.6.1.4.1.311.25.2`) eksik olmasıdır. **ESC10'da ise sertifika `1.3.6.1.4.1.311.25.2` (ObjectSID) uzantısını taşısa dahi**, Etki Alanı Denetleyicisi yapılandırması bu güçlü uzantıyı yok sayar veya zayıf UPN/Subject eşlemesine izin verir.

ESC10 teknik olarak iki ayrı alt senaryoda incelenir:

### 1.1. ESC10a: Kerberos / KDC Katmanında Güçlü Eşlemenin Devre Dışı Bırakılması (`StrongCertificateBindingEnforcement = 0`)

Mayıs 2022 **KB5014754** güncelleştirmesiyle gelen `StrongCertificateBindingEnforcement` kayıt defteri değeri bir DC üzerinde açıkça **`0` (Disabled)** olarak ayarlandığında:
- KDC, PKINIT kimlik doğrulaması sırasında sertifikada bulunan `1.3.6.1.4.1.311.25.2` (`szOID_NTDS_CA_SECURITY_EXT`) uzantısını **hiç kontrol etmez**.
- Sertifika doğrudan zayıf eşleme kurallarına göre (SAN içindeki `UPN` veya `dNSName`) Active Directory hesaplarına eşlenir.
- Bu durum, yalnızca tek bir şablonu değil, etki alanındaki istemci kimlik doğrulaması yapabilen **tüm geçerli sertifika şablonlarını** etkiler.

### 1.2. ESC10b: Schannel Katmanında UPN Tabanlı Zayıf Eşleme (`CertificateMappingMethods` içinde `0x4`)

Schannel (TLS/SSL sağlayıcısı), LDAPS (`636/TCP`) veya IIS/TLS istemci sertifikası doğrulamalarında sertifikayı bir Active Directory hesabına eşlerken `CertificateMappingMethods` bit maskesini kullanır:
- Eğer bu bit maskesinde **`0x4` (UPN Eşleme)** bayrağı etkinse, Schannel gelen sertifikadaki SAN `UPN` değerini Active Directory'de doğrudan `userPrincipalName` (veya UPN bulunamazsa `sAMAccountName` eşleşmesi) üzerinden arar.
- Schannel, KB5014754 ile gelen `StrongCertificateBindingEnforcement` KDC ayarından bağımsız olarak kendi `CertificateMappingMethods` yapılandırmasına göre hareket eder.
- Dolayısıyla KDC üzerinde `StrongCertificateBindingEnforcement = 2` olsa bile, `CertificateMappingMethods` içinde `0x4` (veya diğer zayıf eşleme bayrakları `0x1`, `0x2`) etkin bırakılmışsa, LDAPS gibi Schannel tabanlı servislerde zayıf sertifika eşlemesi devam eder.

---

## 2. Zafiyet Koşulları ve Kritik Bayraklar / Kayıt Defteri Değerleri

### 2.1. KDC Kayıt Defteri Ayarı (`StrongCertificateBindingEnforcement`)

- **Kayıt Defteri Yolu:** `HKLM\SYSTEM\CurrentControlSet\Services\Kdc`
- **Değer Adı:** `StrongCertificateBindingEnforcement` (`REG_DWORD`)

| Değer | Mod | Teknik Davranış | Güvenlik Durumu |
|---|---|---|---|
| **`0`** | **Disabled (Devre Dışı)** | KDC, `1.3.6.1.4.1.311.25.2` SID uzantısını tamamen yok sayar ve tüm sertifikaları zayıf eşleme ile doğrular. | **KRİTİK (ESC10a)** |
| `1` | Compatibility Mode (Uyumluluk) | SID uzantısı varsa güçlü eşleme yapar; yoksa zayıf eşlemeye düşer (ESC9 riski oluşturur). | RİSKLİ |
| **`2`** | **Full Enforcement (Tam Zorlama)** | Yalnızca güçlü eşlemeye (SID uzantısı veya güçlü `altSecurityIdentities` eşlemesi) izin verir; aksi halde reddeder. | **GÜVENLİ (Önerilen)** |

### 2.2. Schannel Kayıt Defteri Ayarı (`CertificateMappingMethods`)

- **Kayıt Defteri Yolu:** `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`
- **Değer Adı:** `CertificateMappingMethods` (`REG_DWORD`)

`CertificateMappingMethods` bir bit maskesidir (birden fazla bayrak toplamsal / bitwise OR ile birleştirilebilir):

| Hex Bayrak | Ondalık | Eşleme Yöntemi | Açıklama ve Güvenlik Değerlendirmesi |
|---|---|---|---|
| `0x0001` | `1` | **Subject/Issuer Mapping** | `altSecurityIdentities` üzerinde `X509:<I>...<S>...` ile eşleme. **Zayıf eşleme** olarak kabul edilir. |
| `0x0002` | `2` | **Issuer Mapping** | Yalnızca yayıncı (Issuer) bilgisine dayalı eşleme. **Zayıf eşleme** olarak kabul edilir. |
| **`0x0004`** | **`4`** | **UPN Mapping** | Sertifika SAN alanındaki `userPrincipalName` değerini AD hesaplarıyla eşler. **KRİTİK (ESC10b)** — `userPrincipalName` çakışması/değişikliği durumunda yanlış hesap eşlemesine yol açar. |
| **`0x0008`** | **`8`** | **S4U2Self Mapping** | Schannel, sertifikayı doğrudan eşlemek yerine **KDC'ye S4U2Self** isteği ile devreder. KDC'nin güçlü eşleme kuralları (`StrongCertificateBindingEnforcement`) devreye girer. **Güvenli**. |
| **`0x0010`** | **`16`** | **S4U2Self Explicit Mapping** | Açık (`altSecurityIdentities`) eşlemelerin de S4U2Self üzerinden KDC kurallarına tabi olmasını sağlar. **Güvenli**. |

**Önemli Kombinasyonlar:**
- **`0x001F` (`31`):** Eski Windows sürümlerinde tüm yöntemlerin (`0x1 | 0x2 | 0x4 | 0x8 | 0x10`) açık olduğu zayıf yapılandırma.
- **`0x0018` (`24`):** Modern ve güvenli varsayılan (`0x8 | 0x10` — yalnızca S4U2Self ve S4U2Self Explicit). KB5014754 sonrası önerilen değerdir.

### 2.3. Destekleyici Koşullar

ESC10 yapılandırma zafiyetinin yüksek etkiye ulaşması için ortamda şu destekleyici koşullar bulunur:
1. İstemci kimlik doğrulaması (`1.3.6.1.5.5.7.3.2`, `1.3.6.1.5.2.3.4`, `1.3.6.1.4.1.311.20.2.2`, `2.5.29.37.0` veya boş EKU) yapabilen herhangi bir yayımlanmış sertifika şablonunun mevcut olması.
2. Düşük yetkili bir güvenlik sorumlusunun başka bir kullanıcı veya bilgisayar nesnesi üzerinde `userPrincipalName` (veya `dNSHostName`) özniteliğini değiştirme yetkisine sahip olması.
3. ESC10b özelinde, Etki Alanı Denetleyicisinde **LDAPS (636/TCP)** veya Schannel tabanlı sertifika doğrulama arayüzlerinin erişilebilir olması.

---

## 3. Denetim ve Yapılandırma Kontrolü (Auditing)

### 3.1. Yerel DC Üzerinde `reg query` ile Hızlı Kontrol

```cmd
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Kdc" /v StrongCertificateBindingEnforcement
reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" /v CertificateMappingMethods
```

### 3.2. Tüm Etki Alanı Denetleyicilerinde Kapsamlı PowerShell Denetimi

Aşağıdaki betik, etki alanındaki tüm DC'lerde hem KDC hem de Schannel sertifika eşleme ayarlarını sorgular ve bit maskesini insan tarafından okunabilir biçimde raporlar:

```powershell
$DCs = (Get-ADDomainController -Filter *).HostName

Invoke-Command -ComputerName $DCs -ScriptBlock {
    $KdcPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc"
    $SchPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL"

    $KdcVal = (Get-ItemProperty -Path $KdcPath -Name "StrongCertificateBindingEnforcement" -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
    $SchVal = (Get-ItemProperty -Path $SchPath -Name "CertificateMappingMethods" -ErrorAction SilentlyContinue).CertificateMappingMethods

    $SchFlags = @()
    if ($null -ne $SchVal) {
        if ($SchVal -band 0x1)  { $SchFlags += "0x1(Subject/Issuer-ZAYIF)" }
        if ($SchVal -band 0x2)  { $SchFlags += "0x2(Issuer-ZAYIF)" }
        if ($SchVal -band 0x4)  { $SchFlags += "0x4(UPN-KRITIK/ESC10b)" }
        if ($SchVal -band 0x8)  { $SchFlags += "0x8(S4U2Self-GUVENLI)" }
        if ($SchVal -band 0x10) { $SchFlags += "0x10(S4U2SelfExplicit-GUVENLI)" }
    }

    [PSCustomObject]@{
        DomainController       = $env:COMPUTERNAME
        KdcStrongBinding       = if ($null -eq $KdcVal) { "Tanımlı Değil (OS Varsayılanı)" } else { "$KdcVal" }
        ESC10a_Risk            = ($KdcVal -eq 0)
        SchannelMappingHex     = if ($null -eq $SchVal) { "Tanımlı Değil (Varsayılan: 0x18)" } else { "0x{0:X4}" -f $SchVal }
        SchannelFlags          = if ($SchFlags.Count -gt 0) { $SchFlags -join " | " } else { "Varsayılan" }
        ESC10b_Risk            = (($null -ne $SchVal) -and (($SchVal -band 0x4) -ne 0))
    }
} | Format-Table -AutoSize
```

### 3.3. Zayıf `altSecurityIdentities` Açık Eşlemelerinin Denetimi

Active Directory nesneleri üzerinde tanımlanmış açık sertifika eşlemelerinin (`altSecurityIdentities`) zayıf formatlarda (`X509:<S>`, `X509:<I>...<S>`, `X509:<RFC822>`) olup olmadığını denetlemek için:

```powershell
Get-ADObject -LDAPFilter "(altSecurityIdentities=*)" -Properties samAccountName, objectClass, altSecurityIdentities |
ForEach-Object {
    foreach ($map in $_.altSecurityIdentities) {
        $IsStrong = ($map -match '^X509:<I>.*<SR>' -or $map -match '^X509:<SKI>' -or $map -match '^X509:<SHA1-PUKEY>')
        [PSCustomObject]@{
            Account   = $_.samAccountName
            Class     = $_.objectClass
            Mapping   = $map
            Strength  = if ($IsStrong) { "GÜÇLÜ" } else { "ZAYIF (Güncellenmeli)" }
        }
    }
} | Format-Table -AutoSize
```

---

## 4. Risk ve Etki Analizi

ESC10, KB5014754 ile getirilen kriptografik kimlik bağlama korumalarını **sunucu (DC) düzeyinde devre dışı bırakan** bir yapılandırma hatasıdır.

### Kavramsal Etki Akışı

1. **ESC10a (KDC — `StrongCertificateBindingEnforcement = 0`):**
   - Sertifika şablonları tamamen güvenli yapılandırılmış ve her sertifika `1.3.6.1.4.1.311.25.2` (ObjectSID) uzantısını içeriyor olsa bile, DC bu uzantıyı doğrulamayı reddeder.
   - Bir hesap üzerinde `userPrincipalName` (veya bilgisayar hesaplarında `dNSHostName`) değiştirme yetkisine sahip bir kullanıcı, kontrolündeki hesabın özniteliğini hedef ayrıcalıklı hesabın kimliğiyle eşleşecek şekilde güncelleyerek geçerli bir istemci sertifikası alabilir.
   - KDC, PKINIT doğrulaması sırasında SID uzantısını yok sayıp yalnızca SAN UPN değerine göre eşleme yaptığı için, sertifikayı hedef ayrıcalıklı hesaba eşler ve yetkili Kerberos biletleri (TGT) üretebilir.

2. **ESC10b (Schannel — `CertificateMappingMethods` içinde `0x4`):**
   - KDC `StrongCertificateBindingEnforcement = 2` modunda sıkılaştırılmış olsa bile, Schannel `0x4` (UPN Mapping) bayrağı açıksa TLS/LDAPS üzerinden sunulan istemci sertifikaları KDC'nin güçlü eşleme kurallarına uğramadan doğrudan Schannel tarafından UPN eşlemesiyle doğrulanır.
   - Bir hesabın `userPrincipalName` değeri geçici olarak hedef hesabın `sAMAccountName` veya UPN değerine benzer şekilde ayarlanıp sertifika alındıktan sonra, bu sertifika LDAPS (`636/TCP`) bağlantısında sunulduğunda Schannel bağlantıyı hedef yetkili hesabın güvenlik bağlamına eşleyebilir.
   - LDAPS üzerinden elde edilen yetkili oturum, dizin nesneleri üzerinde yetkisiz değişikliklere (örneğin RBCD, grup üyeliği veya ACL değişiklikleri) yol açabilir.

**Özet Risk Değerlendirmesi:**
- **Etki Kapsamı:** Etki alanı genelindeki tüm istemci kimlik doğrulama şablonları etkilenir (tek bir şablonla sınırlı değildir).
- **Önem Derecesi:** Kritik (Etki Alanı Yöneticisi düzeyinde yetki yükseltme ve kimlik taklidi riski).

---

## 5. Tespit ve İzleme (Event ID'ler ve Loglama)

ESC10 yapılandırma değişikliklerini ve zayıf eşleme kullanımını izlemek için aşağıdaki olay kimlikleri SIEM kurallarına eklenmelidir:

| Event ID | Log Kaynağı | Açıklama ve İzleme Önemi |
|---|---|---|
| **39** | `System` (`Kerberos-Key-Distribution-Center`) | KDC, uyumluluk modu nedeniyle zayıf eşleme kullandı. |
| **40** | `System` (`Kerberos-Key-Distribution-Center`) | KDC, `StrongCertificateBindingEnforcement = 2` nedeniyle zayıf eşlemeli sertifikayı reddetti. |
| **41** | `System` (`Kerberos-Key-Distribution-Center`) | Sertifikadaki SID uzantısı ile eşlenen hesabın `objectSid` değeri uyuşmadı (yüksek öncelikli alarm). |
| **4657** | `Security` (Object Access — Registry Auditing) | Bir kayıt defteri değeri değiştirildi. `StrongCertificateBindingEnforcement` veya `CertificateMappingMethods` anahtarlarındaki yetkisiz düşürme (downgrade) değişiklikleri mutlaka alarmlanmalıdır. |
| **5136** | `Security` (Directory Service Changes) | Kullanıcı veya bilgisayar nesnelerinin `userPrincipalName`, `dNSHostName` veya `altSecurityIdentities` özniteliklerindeki ani/geçici değişiklikler (özellikle kısa süre içinde değiştirilip geri alınma örüntüsü) izlenmelidir. |
| **4768** | `Security` (Kerberos Authentication Service) | Sertifika tabanlı Kerberos TGT talepleri (`CertIssuerName`, `CertSerialNumber`, `CertThumbprint` alanları dolu olan kayıtlar). |
| **4886 / 4887** | `Security` (AD CS Auditing) | Sertifika talebi ve yayımlanması. Olağandışı UPN değişikliklerinden hemen sonra yapılan sertifika talepleri korelasyonla tespit edilmelidir. |
| **36874 / 36888** | `System` (`Schannel`) | TLS/Schannel el sıkışma hataları ve sertifika doğrulama uyarıları (LDAPS üzerinden başarısız sertifika denemeleri). |

### Kayıt Defteri Değişikliklerini İzleme Önerisi

Tüm Etki Alanı Denetleyicilerinde **Audit Registry** (`Success` ve `Failure`) ilkesi etkinleştirilmeli ve aşağıdaki iki anahtarın SACL (System Access Control List) ayarlarına `Set Value` denetimi eklenmelidir:
- `HKLM\SYSTEM\CurrentControlSet\Services\Kdc`
- `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`

---

## 6. Sıkılaştırma ve İyileştirme (Hardening & Remediation)

### 6.1. KDC Güçlü Sertifika Eşlemesini Zorunlu Kılma (ESC10a Çözümü)

Tüm Etki Alanı Denetleyicilerinde `StrongCertificateBindingEnforcement` değerini `2` (Full Enforcement) olarak yapılandırın:

```cmd
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Kdc" /v StrongCertificateBindingEnforcement /t REG_DWORD /d 2 /f
```

### 6.2. Schannel Sertifika Eşleme Yöntemlerini Sıkılaştırma (ESC10b Çözümü)

Tüm Etki Alanı Denetleyicilerinde (ve istemci sertifikası kabul eden üye sunucularda) `CertificateMappingMethods` değerini yalnızca **S4U2Self (`0x8`)** ve **S4U2Self Explicit (`0x10`)** yöntemlerine izin verecek şekilde **`0x0018` (ondalık `24`)** olarak ayarlayın:

```cmd
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" /v CertificateMappingMethods /t REG_DWORD /d 0x0018 /f
```

> [!WARNING]
> `CertificateMappingMethods` değişikliğinin Schannel tarafından tam olarak devreye alınması için Etki Alanı Denetleyicisinin yeniden başlatılması (reboot) gerekir. Değişikliği önce test/pilot bir DC üzerinde doğrulayıp, üretim ortamında kademeli olarak uygulayın.

### 6.3. Group Policy (GPO) ile Merkezi Zorlama

Tek tek sunuculara müdahale etmek yerine **Default Domain Controllers Policy** (veya özel bir DC Sıkılaştırma GPO'su) içerisinde **Computer Configuration → Preferences → Windows Settings → Registry** yoluyla her iki kayıt defteri değerini `Update` eylemiyle merkezi olarak tanımlayın. Böylece yapılandırma kayması (configuration drift) veya yetkisiz düşürme girişimleri otomatik olarak düzeltilir.

### 6.4. Zayıf `altSecurityIdentities` Eşlemelerinin Güçlü Formata Taşınması

3. parti CA veya özel cihazlar için açık eşleme kullanılıyorsa, zayıf formatlar kaldırılıp KB5014754 uyumlu güçlü formatlara geçilmelidir:

| Format Türü | Örnek | Durum |
|---|---|---|
| `X509:<I>...<SR>...` | `X509:<I>DC=com,DC=contoso,CN=CA<SR>1234567890ABCDEF` | **Güçlü (Önerilen)** |
| `X509:<SKI>...` | `X509:<SKI>a1b2c3d4e5f6...` | **Güçlü (Önerilen)** |
| `X509:<SHA1-PUKEY>...` | `X509:<SHA1-PUKEY>0123456789abcdef...` | **Güçlü (Önerilen)** |
| `X509:<S>...` / `X509:<I>...<S>...` / `X509:<RFC822>...` | `X509:<RFC822>user@contoso.com` | **Zayıf (Kaldırılmalı)** |

---

## 7. Özet Referans Tablosu

| Bileşen | ESC10a (KDC / Kerberos) | ESC10b (Schannel / LDAPS) |
|---|---|---|
| **Kök Neden** | KDC'de güçlü sertifika eşlemesinin devre dışı bırakılması | Schannel'da UPN tabanlı zayıf sertifika eşlemesinin açık olması |
| **Kayıt Defteri Yolu** | `HKLM\SYSTEM\CurrentControlSet\Services\Kdc` | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL` |
| **Değer Adı** | `StrongCertificateBindingEnforcement` (`REG_DWORD`) | `CertificateMappingMethods` (`REG_DWORD`) |
| **Zafiyetli Değer** | `0` (`Disabled`) | `0x0004` bitinin açık olması (örn. `0x001F` veya `0x0004`) |
| **Güvenli Değer** | `2` (`Full Enforcement`) | `0x0018` (`24` — `S4U2Self` + `S4U2Self Explicit`) |
| **Yeniden Başlatma Gereksinimi** | Dinamik okunur (doğrulama için KDC yeniden başlatılabilir) | **Evet** (DC yeniden başlatılmalıdır) |
| **İlgili KB** | Microsoft KB5014754 | Microsoft KB5014754 |
| **İzlenecek Event ID'ler** | `39`, `40`, `41`, `4657`, `4768`, `5136` | `4657`, `5136`, `36874`, `36888`, `4886`, `4887` |
| **Temel Savunma** | GPO ile `StrongCertificateBindingEnforcement = 2` zorlaması | GPO ile `CertificateMappingMethods = 0x18` zorlaması ve ACL sıkılaştırması |
