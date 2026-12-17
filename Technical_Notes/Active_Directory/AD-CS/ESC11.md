# ESC11: Şifrelenmemiş ICPR / RPC Sertifika Kayıt Arayüzü (`IF_ENFORCEENCRYPTICERTREQUEST`)

## 1. Genel Bakış ve Teknik Mekanizma

Active Directory Certificate Services (AD CS), istemcilerin sertifika talep edebilmesi (enrollment) için birden fazla uzaktan iletişim protokolü sunar:
- **MS-WCCE** (*Windows Client Certificate Enrollment Protocol* — DCOM / `ICertRequestD`)
- **MS-ICPR** (*ICertPassage Remote Protocol* — RPC / `ICertPassage`, UUID: `91ae6020-9e3c-11cf-8d7c-00aa00c091be`)
- **HTTP Web Enrollment** (`CertSrv` — ESC8 kapsamı) ve **CES/CEP**

**ESC11**, bir AD CS Sertifika Yetkilisinin (CA) **MS-ICPR (RPC)** sertifika kayıt arayüzünde **paket şifrelemesini (`RPC_C_AUTHN_LEVEL_PKT_PRIVACY`) zorunlu kılmaması** durumunu ifade eder. Bu davranış, CA sunucusundaki `InterfaceFlags` kayıt defteri değerinde yer alan **`IF_ENFORCEENCRYPTICERTREQUEST` (`0x00000200`)** bayrağı ile kontrol edilir.

### MS-ICPR ve RPC Kimlik Doğrulama Düzeyleri

RPC tabanlı bir istemci MS-ICPR üzerinden CA sunucusuna bağlandığında (örneğin dinamik RPC TCP portları veya `\pipe\cert` adlandırılmış kanalı üzerinden), bağlantı belirli bir RPC kimlik doğrulama düzeyinde (*Authentication Level*) kurulur:

- **`RPC_C_AUTHN_LEVEL_CONNECT` (2):** Yalnızca bağlantı kurulurken kimlik doğrulama yapılır; sonraki RPC paketleri imzalanmaz veya şifrelenmez.
- **`RPC_C_AUTHN_LEVEL_PKT_INTEGRITY` (5):** Paketler bütünlük için imzalanır ancak şifrelenmez.
- **`RPC_C_AUTHN_LEVEL_PKT_PRIVACY` (6):** Tüm RPC paketleri hem imzalanır hem de şifrelenir (oturum anahtarı gerektirir).

**`IF_ENFORCEENCRYPTICERTREQUEST` (`0x00000200`)** bayrağı etkinleştirildiğinde, CA hizmeti (`CertSvc`) gelen her `CertServerRequest` (MS-ICPR) çağrısında `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` düzeyini zorunlu kılar. İstemci şifreleme kullanmıyorsa CA isteği `E_ACCESSDENIED` hatasıyla reddeder.

> [!NOTE]
> **ESC8 ile ESC11 Arasındaki Fark:** ESC8, HTTP tabanlı AD CS Web Enrollment (`CertSrv`) arayüzünde HTTPS/EPA eksikliği nedeniyle ortaya çıkan NTLM aktarım (relay) riskini kapsar. **ESC11 ise Web Enrollment (`CertSrv`) hiç kurulu olmasa dahi**, varsayılan AD CS kurulumlarında bulunan **MS-ICPR (RPC)** arayüzünün şifreleme zorlamaması nedeniyle taşıma güvenliğinin zayıflamasını ifade eder.

### NTLM ve Paket Şifreleme İlişkisi

NTLM kimlik doğrulama protokolünde, **RPC paket imzalama veya şifreleme (`PKT_PRIVACY`)** zorunlu tutulduğunda, bağlantıyı kuran istemcinin NTLM oturum anahtarına (*Session Key*) fiilen sahip olması gerekir. Bir aracı (relay) oturumu NTLM oturum anahtarını hesaplayamayacağı için, `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` zorlaması NTLM aktarım girişimlerini protokol düzeyinde engeller. `IF_ENFORCEENCRYPTICERTREQUEST` bayrağı kapalı olduğunda ise CA şifrelenmemiş (`CONNECT` düzeyinde) NTLM tabanlı RPC bağlantılarından sertifika taleplerini kabul eder.

---

## 2. Zafiyet Koşulları ve Kritik Bayraklar / Kayıt Defteri Değerleri

### 2.1. CA `InterfaceFlags` Kayıt Defteri Yapılandırması

- **Kayıt Defteri Yolu:** `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA-Adı>`
- **Değer Adı:** `InterfaceFlags` (`REG_DWORD`)

`InterfaceFlags` özniteliğinin teknik bit maskesi değerleri aşağıdaki gibidir:

| Hex Bayrak | Ondalık | Bayrak Adı | Teknik Açıklama |
|---|---|---|---|
| `0x00000001` | `1` | `IF_LOCKICERTREQUEST` | CA yalnızca yerel veya belirli yönetici isteklerine kilitlenir. |
| `0x00000002` | `2` | `IF_NOREMOTEICERTREQUEST` | Uzaktan sertifika taleplerini (DCOM/RPC) tamamen engeller. |
| `0x00000004` | `4` | `IF_NOLOCALICERTREQUEST` | Yerel sertifika taleplerini engeller. |
| `0x00000008` | `8` | `IF_NORPCICERTREQUEST` | MS-ICPR (RPC) kayıt arayüzünü tamamen devre dışı bırakır. |
| `0x00000010` | `16` | `IF_NOREMOTEICERTADMIN` | Uzaktan CA yönetim (`ICertAdmin`) arayüzünü engeller. |
| `0x00000020` | `32` | `IF_NOLOCALICERTADMIN` | Yerel CA yönetim arayüzünü engeller. |
| `0x00000040` | `64` | `IF_NOREMOTEICERTADMINBACKUP` | Uzaktan yedekleme arayüzünü engeller. |
| `0x00000080` | `128` | `IF_NOLOCALICERTADMINBACKUP` | Yerel yedekleme arayüzünü engeller. |
| `0x00000100` | `256` | `IF_NOSNAPSHOTBACKUP` | Anlık görüntü (snapshot) yedeklemesini devre dışı bırakır. |
| **`0x00000200`** | **`512`** | **`IF_ENFORCEENCRYPTICERTREQUEST`** | **KRİTİK (ESC11):** MS-ICPR (`ICertPassage`) üzerinden gelen sertifika taleplerinde `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` (şifreleme) zorunlu kılar. **Eksikse ESC11 mevcuttur.** |
| `0x00000400` | `1024` | `IF_ENABLEEXITKEYRETRIEVAL` | Çıkış modülü üzerinden anahtar kurtarmayı etkinleştirir. |
| `0x00000800` | `2048` | `IF_ENABLEADMINASAUDITOR` | CA yöneticilerinin denetçi olarak davranmasına izin verir. |
| **`0x00001000`** | **`4096`** | **`IF_ENFORCEENCRYPTICERTADMIN`** | `ICertAdmin` arayüzünde RPC paket şifrelemesini zorunlu kılar (ek sıkılaştırma önerisi). |

### 2.2. ESC11 Zafiyetinin Oluşma Koşulları

Bir AD CS ortamının ESC11 açısından savunmasız kabul edilmesi için şu koşulların bir arada bulunması gerekir:

1. **Şifreleme Bayrağının Eksik Olması:** CA üzerindeki `InterfaceFlags` değerinde `IF_ENFORCEENCRYPTICERTREQUEST` (`0x00000200`) bayrağının **set edilmemiş** olması (ve `IF_NOREMOTEICERTREQUEST` / `IF_NORPCICERTREQUEST` bayraklarının kapalı olması).
2. **NTLM Kimlik Doğrulamasının CA Üzerinde Açık Olması:** CA sunucusu gelen NTLM kimlik doğrulamasını kabul ediyor (GPO ile NTLM kısıtlanmamış).
3. **Kimlik Doğrulama Şablonunun Varlığı:** Hedef hesapların (örneğin Etki Alanı Denetleyicileri veya bilgisayar hesapları için `DomainController`, `Machine`, `Computer` şablonları; kullanıcılar için `User` şablonu) kayıt (`Enroll`) yetkisine sahip olduğu, istemci kimlik doğrulaması (`Client Authentication` EKU) sağlayan en az bir yayımlanmış şablon bulunması.
4. **Ağ Erişilebilirliği:** CA sunucusunun RPC uç noktalarına (TCP 135 + dinamik RPC portları) etki alanı ağından erişilebilmesi.

> [!IMPORTANT]
> Windows Server 2019 ve önceki birçok sürümde `IF_ENFORCEENCRYPTICERTREQUEST` bayrağı varsayılan olarak **etkin değildir** (örneğin `InterfaceFlags` yalnızca `0x00000000` olabilir). Windows Server 2022 ve güncel yamalarda dahi, yükseltilmiş (in-place upgrade) veya eski yapılandırmalı CA'larda bu bayrak eksik kalabilir.

---

## 3. Denetim ve Yapılandırma Kontrolü (Auditing)

### 3.1. CA Sunucusu Üzerinde `certutil` ile Doğrudan Kontrol

En güvenilir yöntem, CA sunucusunda `certutil` komutunu çalıştırmaktır:

```cmd
certutil -getreg CA\InterfaceFlags
```

**Örnek Çıktı (Güvenli Durum):**
```text
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\Contoso-CA\InterfaceFlags:

  InterfaceFlags REG_DWORD = 200 (512)
    IF_ENFORCEENCRYPTICERTREQUEST -- 200 (512)
```

Çıktıda `IF_ENFORCEENCRYPTICERTREQUEST -- 200 (512)` satırı **yer almıyorsa**, CA sunucusu ESC11 açısından zafiyetlidir.

### 3.2. `reg query` ile Kayıt Defteri Kontrolü

```cmd
reg query "HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration" /s /v InterfaceFlags
```

Dönen hexadecimal değerin `0x200` (ondalık `512`) bitini içerip içermediği kontrol edilir.

### 3.3. Active Directory'deki Tüm Enterprise CA'ları PowerShell ile Denetleme

Aşağıdaki PowerShell betiği, Active Directory `pKIEnrollmentService` nesnelerinden tüm Enterprise CA sunucularını otomatik keşfeder ve her birinin `InterfaceFlags` değerini uzaktan denetler:

```powershell
$ConfigNC = (Get-ADRootDSE).configurationNamingContext
$EnrollServicesDN = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$ConfigNC"

$CAs = Get-ADObject -SearchBase $EnrollServicesDN -Filter 'objectClass -eq "pKIEnrollmentService"' `
    -Properties cn, dNSHostName

foreach ($CA in $CAs) {
    $HostName = $CA.dNSHostName
    $CAName   = $CA.cn

    try {
        $Result = Invoke-Command -ComputerName $HostName -ArgumentList $CAName -ScriptBlock {
            param($Name)
            $RegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$Name"
            $Flags = (Get-ItemProperty -Path $RegPath -Name "InterfaceFlags" -ErrorAction SilentlyContinue).InterfaceFlags
            if ($null -eq $Flags) { $Flags = 0 }

            [PSCustomObject]@{
                CAName                 = $Name
                Server                 = $env:COMPUTERNAME
                InterfaceFlagsHex      = "0x{0:X8}" -f $Flags
                EnforceEncryptRequest  = (($Flags -band 0x200) -ne 0)
                EnforceEncryptAdmin    = (($Flags -band 0x1000) -ne 0)
                DisableRpcRequest      = (($Flags -band 0x8) -ne 0)
                ESC11_Status           = if (($Flags -band 0x200) -ne 0 -or ($Flags -band 0x8) -ne 0 -or ($Flags -band 0x2) -ne 0) {
                                             "GÜVENLİ"
                                         } else {
                                             "ZAFİYETLİ (ESC11)"
                                         }
            }
        } -ErrorAction Stop
        $Result
    } catch {
        Write-Warning "CA sunucusuna ($HostName) bağlanılamadı: $($_.Exception.Message)"
    }
}
```

### 3.4. DCOM Sertleştirme Kontrolü (KB5004442 / CVE-2021-26414)

MS-WCCE (DCOM) arayüzünün de paket bütünlüğü zorlaması yaptığından emin olmak için CA sunucusunda şu kayıt defteri değeri de denetlenmelidir:

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Ole\AppCompat" /v RequireIntegrityActivationAuthenticationLevel
```

Güvenli değer `0x1` (veya Mart 2023 sonrası güncellenmiş Windows sistemlerinde varsayılan olarak zorunlu) olmalıdır.

---

## 4. Risk ve Etki Analizi

### Kavramsal Etki Akışı

1. **Taşıma Güvenliğinin Zayıflığı:** `IF_ENFORCEENCRYPTICERTREQUEST` (`0x00000200`) eksik olduğunda, CA'nın MS-ICPR RPC arayüzü şifrelenmemiş ve imzalanmamış (`RPC_C_AUTHN_LEVEL_CONNECT`) bağlantılar üzerinden sertifika talebi kabul eder.
2. **NTLM Kimlik Doğrulama Aktarım (Relay) Riski:** Ağ üzerinde zorlama (coercion) teknikleri veya ortadaki adam konumlandırmasıyla bir etki alanı bilgisayarından (özellikle bir Etki Alanı Denetleyicisinden) gelen NTLM kimlik doğrulama isteği, CA sunucusunun MS-ICPR RPC arayüzüne aktarılabilir.
3. **Yetkisiz Sertifika Edinimi:** Paket şifrelemesi zorunlu olmadığından, aktarılan NTLM oturumu CA tarafından geçerli kabul edilir ve hedef bilgisayar/DC hesabı adına istemci kimlik doğrulama sertifikası (örn. `DomainController` veya `Machine` şablonundan) düzenlenebilir.
4. **Etki Alanı Düzeyinde Ele Geçirme Riski:** Bir Etki Alanı Denetleyicisi hesabı adına elde edilen geçerli bir kimlik doğrulama sertifikası, Kerberos PKINIT üzerinden ilgili DC'nin kimliğiyle TGT alınmasına ve akabinde dizin replikasyonu (DCSync) gibi yüksek ayrıcalıklı işlemlere zemin hazırlayabilir.

**Özet Risk Değerlendirmesi:**
- **Gizlilik / Bütünlük Etkisi:** Kritik (Özellikle DC'lerin veya Tier 0 sunucularının NTLM doğrulamasının CA'ya ulaşabildiği ortamlarda tam etki alanı ele geçirme riski).
- **Görünürlük:** Web Enrollment (`CertSrv`) kapalı olduğu için güvenli sanılan birçok AD CS ortamında gözden kaçabilen bir yapılandırma boşluğudur.

---

## 5. Tespit ve İzleme (Event ID'ler ve Loglama)

ESC11 ile ilişkili şüpheli etkinlikleri ve yapılandırma değişikliklerini tespit etmek için CA sunucusu ve DC günlükleri birlikte izlenmelidir:

| Event ID | Log Kaynağı | Açıklama ve İzleme Önemi |
|---|---|---|
| **4886** | `Security` (AD CS Auditing) | CA yeni bir sertifika talebi aldı. Özellikle bir **Domain Controller** veya yüksek ayrıcalıklı sunucu hesabının beklenmedik bir kaynaktan/zamanda sertifika talep etmesi yüksek öncelikli alarm olmalıdır. |
| **4887** | `Security` (AD CS Auditing) | CA sertifika talebini onayladı ve yayımladı. `DomainController` veya `KerberosAuthentication` şablonlarından planlı yenileme dışı yayımlamalar incelenmelidir. |
| **4899** | `Security` (AD CS Auditing) | Sertifika şablonu veya CA yapılandırması güncellendi. |
| **4900** | `Security` (AD CS Auditing) | CA güvenlik ayarları güncellendi. |
| **4624** | `Security` (CA Sunucusu) | **Logon Type 3 (Network)** ve **`AuthenticationPackageName = NTLM`** olan oturum açmalar. Normal AD CS ortamlarında sertifika kayıtları Kerberos üzerinden gerçekleşmelidir; CA sunucusuna DC veya Tier 0 hesaplardan gelen NTLM oturum açmaları güçlü bir anomali göstergesidir. |
| **4657** | `Security` (Object Access — Registry) | `CertSvc\Configuration\<CA>\InterfaceFlags` kayıt defteri değerinde değişiklik yapıldı (`IF_ENFORCEENCRYPTICERTREQUEST` bayrağının kaldırılması alarmlanmalıdır). |
| **8004** | `Applications and Services Logs\Microsoft\Windows\NTLM\Operational` | Etki alanı genelinde NTLM kimlik doğrulama kullanımını denetler. CA sunucusuna hedeflenen NTLM doğrulamalarını görünür kılar. |

### CA Sunucusunda Şüpheli NTLM Oturumlarını İzleme (PowerShell)

CA sunucusunda son 24 saatte NTLM ile kurulan ağ oturumlarını (Logon Type 3) listelemek için:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4624
    StartTime = (Get-Date).AddHours(-24)
} -ErrorAction SilentlyContinue |
Where-Object {
    $_.Properties[8].Value -eq 3 -and
    $_.Properties[10].Value -like "*NTLM*"
} |
Select-Object TimeCreated,
    @{Name='TargetUser'; Expression={$_.Properties[5].Value}},
    @{Name='SourceIP';   Expression={$_.Properties[18].Value}},
    @{Name='AuthPkg';    Expression={$_.Properties[10].Value}} |
Format-Table -AutoSize
```

---

## 6. Sıkılaştırma ve İyileştirme (Hardening & Remediation)

### 6.1. `IF_ENFORCEENCRYPTICERTREQUEST` Bayrağını Etkinleştirme (Temel Çözüm)

CA sunucusunda yönetici yetkili bir komut isteminde (Administrator CMD/PowerShell) aşağıdaki komutları çalıştırın:

```cmd
certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST
certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTADMIN
net stop certsvc && net start certsvc
```

*(PowerShell ortamında servisi yeniden başlatmak için: `Restart-Service certsvc`)*

> [!TIP]
> `+IF_ENFORCEENCRYPTICERTREQUEST` sözdizimi mevcut diğer bayrakları koruyarak yalnızca `0x00000200` bitini ekler (bitwise OR). Benzer şekilde `+IF_ENFORCEENCRYPTICERTADMIN` (`0x00001000`) bayrağı da yönetim arayüzünde RPC şifrelemesini zorunlu kılar.

Değişikliği doğrulayın:

```cmd
certutil -getreg CA\InterfaceFlags
```

### 6.2. MS-ICPR Arayüzünün Kullanılmıyorsa Kapatılması

Ortamda MS-ICPR (RPC) sertifika kaydına ihtiyaç duyulmuyorsa (örneğin tüm istemciler yalnızca MS-WCCE/DCOM kullanıyorsa), RPC kayıt arayüzü tamamen devre dışı bırakılabilir:

```cmd
certutil -setreg CA\InterfaceFlags +IF_NORPCICERTREQUEST
Restart-Service certsvc
```

*(Not: NDES, bazı Linux/macOS veya 3. parti otomatik kayıt istemcileri MS-ICPR kullanabilir; bu ayarı uygulamadan önce ortam bağımlılıklarını doğrulayın.)*

### 6.3. Derinlemesine Savunma (Defense-in-Depth)

1. **CA Sunucusunda NTLM'i Kısıtlama:** GPO üzerinden `Network security: Restrict NTLM: Incoming NTLM traffic` ilkesini CA sunucusu için **`Deny all domain accounts`** veya **`Deny all accounts`** olarak yapılandırarak (önce Audit modunda test ederek) Kerberos kullanımını zorunlu kılın.
2. **Ağ Segmentasyonu ve Güvenlik Duvarı:** Etki Alanı Denetleyicilerinin (Tier 0) CA sunucusuyla yalnızca gerekli yönetim/kayıt pencerelerinde ve sıkı güvenlik duvarı kuralları altında iletişim kurmasını sağlayın.
3. **Web Enrollment ve EPA (ESC8 Önlemi):** CA üzerinde IIS Web Enrollment (`CertSrv`) veya CES/CEP kuruluysa, mutlaka HTTPS + **Extended Protection for Authentication (EPA)** etkinleştirin veya kullanılmıyorsa bu rolleri kaldırın.
4. **AD CS Denetim Günlüklerini Etkinleştirme:** CA üzerinde `Audit Certification Services` (Success & Failure) ilkesini ve CA özelliklerinde *Auditing* sekmesindeki tüm kritik olayları aktif hale getirin.

---

## 7. Özet Referans Tablosu

| Bileşen | Detay |
|---|---|
| **Zafiyet Kodu** | ESC11 |
| **İlgili Protokol** | MS-ICPR (*ICertPassage Remote Protocol* — RPC, UUID: `91ae6020-9e3c-11cf-8d7c-00aa00c091be`) |
| **Kök Neden** | CA'nın MS-ICPR RPC sertifika taleplerinde `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` (şifreleme) zorunlu kılmaması |
| **Kayıt Defteri Yolu** | `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA-Adı>` |
| **Kritik Değer / Bayrak** | `InterfaceFlags` içinde `IF_ENFORCEENCRYPTICERTREQUEST` (`0x00000200` / ondalık `512`) |
| **Ek Önerilen Bayrak** | `IF_ENFORCEENCRYPTICERTADMIN` (`0x00001000` / ondalık `4096`) |
| **Denetim Komutu** | `certutil -getreg CA\InterfaceFlags` |
| **İyileştirme Komutu** | `certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST` ardından `Restart-Service certsvc` |
| **İzlenecek Event ID'ler** | AD CS: `4886`, `4887`, `4899`, `4900` \| Security: `4624` (Type 3 + NTLM), `4657` \| NTLM Operational: `8004` |
| **Temel Savunma** | `IF_ENFORCEENCRYPTICERTREQUEST` zorlaması, CA'da gelen NTLM trafiğinin kısıtlanması ve ağ segmentasyonu |
