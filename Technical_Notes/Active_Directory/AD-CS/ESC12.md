# ESC12 — Donanım Güvenlik Modülü (YubiHSM2) Kullanan AD CS CA Üzerinde Erişim ve Özel Anahtar Riski

---

## Genel Bakış ve Teknik Mekanizma

**ESC12**, Active Directory Certificate Services (AD CS) Sertifika Yetkilisi (Certification Authority — CA) özel anahtarını korumak amacıyla **YubiHSM 2** gibi bir Donanım Güvenlik Modülü (Hardware Security Module — HSM) kullanan ortamlarda, HSM'nin kendisinin değil, **Windows CA sunucusu ile HSM arasındaki kimlik doğrulama ve entegrasyon katmanının** hatalı yapılandırılması veya CA sunucusunun ele geçirilmesi sonucu CA özel anahtarıyla yetkisiz sertifika imzalanabilmesi riskini tanımlar.

Kurumsal PKI mimarilerinde HSM kullanımının temel amacı, CA özel anahtarının işletim sistemi belleğinden veya Windows Sertifika Deposu'ndan (DPAPI/CNG) dışa aktarılmasını (export) engellemektir. Ancak YubiHSM 2'nin Windows AD CS ile bütünleşme biçimi, CA özel anahtarının fiziksel olarak dışa aktarılamamasına rağmen **imzalama yeteneğinin (signing capability)** kötüye kullanılmasına yol açabilecek kritik bir güvenlik sınırı oluşturur.

### YubiHSM 2 ve AD CS (CNG KSP) Entegrasyon Mimarisi

YubiHSM 2, Windows üzerinde **Cryptography Next Generation (CNG)** mimarisi aracılığıyla **YubiHSM Key Storage Provider (KSP)** üzerinden AD CS ile iletişim kurar. İletişim zinciri şu bileşenlerden oluşur:

```text
+-------------------------------------------------------------------+
|                     AD CS Sunucusu (Windows)                      |
|                                                                   |
|  [CertSvc.exe (AD CS)]                                            |
|         |                                                         |
|         v  (CNG KSP API Çağrısı)                                  |
|  [YubiHSM Key Storage Provider (yubihsm_ksp.dll)]                 |
|         |                                                         |
|         +---> Kayıt Defteri Okuması:                              |
|         |     HKLM\SOFTWARE\Yubico\YubiHSM                        |
|         |       - AuthKeysetID       (örn. 0x0002)                |
|         |       - AuthKeysetPassword (Açık metin / REG_SZ)        |
|         |       - ConnectorURL       (http://127.0.0.1:12345)     |
|         v                                                         |
|  [YubiHSM Connector Servisi (yubihsm-connector)]                  |
|         |  (HTTP / USB Köprüsü — Varsayılan Port: 12345)          |
+---------|---------------------------------------------------------+
          v
  +---------------+
  |  YubiHSM 2    |  --> CA Özel Anahtarı (Dışa aktarılamaz, ancak
  |  (USB HSM)    |      geçerli AuthKey ile imzalama yapar)
  +---------------+
```

### Temel Teknik Sorun

1. **Kayıt Defterinde Açık Metin Kimlik Doğrulama Parolası (`AuthKeysetPassword`):**
   YubiHSM KSP'nin AD CS (`CertSvc`) adına YubiHSM 2 cihazına oturum açabilmesi için bir **Authentication Key (AuthKey)** kimliğine ve parolasına ihtiyacı vardır. Varsayılan kurulumda bu bilgiler Windows Kayıt Defteri'nde (`HKLM\SOFTWARE\Yubico\YubiHSM`) **açık metin (`REG_SZ`)** olarak saklanır.
2. **İmzalama Yeteneğinin Özel Anahtar Sahipliğine Eşdeğer Olması:**
   CA özel anahtarı YubiHSM 2 donanımının dışına çıkarılamasa bile, `AuthKeysetID` + `AuthKeysetPassword` bilgilerine ve `yubihsm-connector` uç noktasına erişebilen herhangi bir süreç veya yetkisiz kullanıcı, HSM'ye doğrudan kriptografik imzalama isteği göndererek **istediği herhangi bir X.509 sertifikasını (Golden Certificate eşdeğeri)** CA adına imzalatabilir.
3. **CA Veritabanını (CertDB) Atlatma:**
   Doğrudan HSM/KSP üzerinden gerçekleştirilen imzalama işlemleri `CertSvc` hizmetinin normal talep/onay (enrollment) hattından geçmediği için, AD CS sertifika veritabanında (`CertDB`) veya standart AD CS yayınlama kayıtlarında hiçbir iz bırakmaz.
4. **HSM'nin Tier-0 Sınırını Ortadan Kaldırmaması:**
   HSM kullanımı CA sunucusunu "güvenli" kılmaz. CA sunucusunda yerel yönetici (`Local Administrator`) veya `SYSTEM` haklarının ele geçirilmesi ya da kayıt defteri/connector izinlerinin zayıf olması, HSM korumasını pratikte etkisiz hale getirir.

---

## Zafiyet Koşulları ve Kritik Öznitelikler / Yapılandırmalar

ESC12 riskinin ortaya çıkması veya etkisinin büyümesi genellikle aşağıdaki yapılandırma hatalarından birine veya birkaçına dayanır:

| Bileşen | Kritik Konum / Parametre | Riskli Yapılandırma |
| :--- | :--- | :--- |
| **Kayıt Defteri Parolası** | `HKLM\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` | Parolanın açık metin saklanması ve kayıt defteri anahtarında `Users` / `Authenticated Users` için Okuma (`Read`) izninin bulunması. |
| **Kayıt Defteri (32-bit)** | `HKLM\SOFTWARE\WOW6432Node\Yubico\YubiHSM` | 32-bit uyumluluk yolunda unutulmuş veya gevşek ACL'li `AuthKeysetPassword` değeri. |
| **YubiHSM Connector** | `yubihsm-connector` (`ConnectorURL`) | Servisin yalnızca `127.0.0.1:12345` yerine `0.0.0.0:12345` üzerinde ağa açık dinlemesi ve güvenlik duvarı izolasyonunun olmaması. |
| **Varsayılan Fabrika Anahtarı** | YubiHSM 2 AuthKey `ID 0x0001` | Varsayılan fabrika kimlik doğrulama anahtarının (`password`) silinmemiş veya devre dışı bırakılmamış olması. |
| **Aşırı Yetkili AuthKey** | KSP tarafından kullanılan AuthKey `capabilities` / `domains` | AD CS KSP anahtarına yalnızca imzalama (`sign-pkcs`, `sign-pss`, `sign-ecdsa`) yerine `export-wrapped`, `put-authentication-key`, `delete-asymmetric-key` gibi yönetim yetkilerinin verilmesi. |
| **CA Sunucu İzolasyonu** | CA Sunucusu Yerel Yöneticileri / Tiering | CA sunucusunun Tier-0 sınırları dışında yönetilmesi, Tier-1/Tier-2 yöneticilerinin veya zayıf servis hesaplarının CA sunucusunda oturum açabilmesi. |

### İlgili Windows Kayıt Defteri Yolları

```text
# YubiHSM KSP Yapılandırma Anahtarı
HKLM\SOFTWARE\Yubico\YubiHSM
  ├── AuthKeysetID        (REG_DWORD) — Kullanılan AuthKey kimliği
  ├── AuthKeysetPassword  (REG_SZ)    — AuthKey parolası (açık metin)
  ├── ConnectorURL        (REG_SZ)    — Genellikle http://127.0.0.1:12345
  └── ProxyServer         (REG_SZ)    — İsteğe bağlı vekil sunucu

# AD CS CSP / KSP Yapılandırma Anahtarı
HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA-Adı>\CSP
  ├── Provider            (REG_SZ)    — "YubiHSM Key Storage Provider"
  ├── CNGHashAlgorithm    (REG_SZ)    — Örn. SHA256
  └── KeyContainer        (REG_SZ)    — HSM içindeki anahtar etiketi
```

---

## Denetim ve Yapılandırma Kontrolü (Auditing)

CA sunucusu üzerinde HSM entegrasyonunun güvenli yapılandırılıp yapılandırılmadığını denetlemek için aşağıdaki komutlar kullanılabilir.

### 1. AD CS KSP Yapılandırmasını Doğrulama (`certutil`)

```powershell
# CA'nın hangi KSP/CSP sağlayıcısını kullandığını görüntüle
certutil -getreg CA\CSP

# Sistemde kayıtlı CNG KSP listesini kontrol et
certutil -csplist | Select-String -Pattern "YubiHSM|Provider Name" -Context 0,1

# CA anahtarının HSM / donanım üzerinde olup olmadığını doğrula
certutil -verifykeys
```

### 2. YubiHSM Kayıt Defteri Değerleri ve ACL Denetimi (PowerShell)

```powershell
$yubiRegPaths = @(
    "HKLM:\SOFTWARE\Yubico\YubiHSM",
    "HKLM:\SOFTWARE\WOW6432Node\Yubico\YubiHSM"
)

foreach ($path in $yubiRegPaths) {
    if (Test-Path $path) {
        Write-Host "`n[+] Bulunan Anahtar: $path" -ForegroundColor Yellow
        # Değer adlarını kontrol et (parolayı ekrana yazdırmadan varlığını doğrula)
        $props = Get-ItemProperty -Path $path
        [PSCustomObject]@{
            Path              = $path
            AuthKeysetID      = $props.AuthKeysetID
            ConnectorURL      = $props.ConnectorURL
            PasswordConfigured = [bool]($props.AuthKeysetPassword)
        } | Format-List

        # Kayıt defteri ACL'lerini listele — Users veya Authenticated Users olmamalı!
        Write-Host "[*] ACL İzinleri:" -ForegroundColor Cyan
        (Get-Acl -Path $path).Access | Select-Object IdentityReference, RegistryRights, AccessControlType, IsInherited | Format-Table -AutoSize
    }
}
```

### 3. `yubihsm-connector` Ağ Dinleme ve Servis Kontrolü

```powershell
# YubiHSM Connector servis durumunu kontrol et
Get-Service -Name "*yubihsm*" -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType

# 12345 portunun yalnızca Loopback (127.0.0.1 / ::1) üzerinde dinlediğini doğrula
Get-NetTCPConnection -LocalPort 12345 -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, State, OwningProcess | Format-Table -AutoSize

# İlgili süreç bilgisi
Get-Process -Name "*yubihsm*" -ErrorAction SilentlyContinue | Select-Object Name, Id, Path
```

### 4. YubiHSM 2 Dahili Nesne, AuthKey ve Yetki Denetimi (`yubihsm-shell`)

Yetkili HSM yöneticisi tarafından `yubihsm-shell` üzerinden cihaz içindeki anahtarlar, etki alanları (`domains`) ve yetkiler (`capabilities`) denetlenmelidir:

```text
# yubihsm-shell içinde (Yönetici AuthKey ile oturum açıldıktan sonra):
yubihsm> session open <AdminAuthKeyID>
yubihsm> list objects 0
yubihsm> get objectinfo 0 0x0001 authentication-key   # Fabrika anahtarı hala var mı?
yubihsm> get objectinfo 0 <KSP_AuthKeyID> authentication-key
yubihsm> get option 0 force-audit                     # Zorunlu denetim günlüğü aktif mi?
```

> [!IMPORTANT]
> `get objectinfo` çıktısında KSP tarafından kullanılan AuthKey'in `capabilities` alanında yalnızca gerekli imzalama yetenekleri (`sign-pkcs`, `sign-pss` veya `sign-ecdsa`) bulunmalıdır. `export-wrapped`, `put-authentication-key`, `delete-asymmetric-key` gibi yetkiler kesinlikle olmamalıdır.

### 5. CA Sunucusu Tier-0 ve Yerel Yönetici Denetimi

```powershell
# CA sunucusundaki yerel Administrators grubu üyelerini denetle
Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize
```

---

## Risk ve Etki Analizi

ESC12 zafiyetinin veya HSM entegrasyon zayıflığının kurum açısından doğurduğu etkiler son derece kritiktir:

- **Yetkisiz Sertifika İmzalama (Golden Certificate Eşdeğeri):** HSM'nin imzalama yeteneğine yetkisiz erişim sağlanması, CA özel anahtarının çalınmasıyla pratikte aynı sonucu doğurur. Herhangi bir kullanıcı (örneğin `Domain Admins` veya `Enterprise Admins` üyesi bir hesap) adına geçerli bir PKINIT veya Schannel kimlik doğrulama sertifikası üretilebilir.
- **Sertifika Veritabanı (CertDB) Dışında Görünmez Kalıcılık:** Doğrudan HSM üzerinden imzalanan sertifikalar AD CS veritabanında kayıtlı değildir. Dolayısıyla `certutil -view` veya Sertifika Yetkilisi MMC konsolundaki "Issued Certificates" listesinde görünmez ve standart iptal (revocation) iş akışlarıyla takip edilemez.
- **Parola Sıfırlamasına Dayanıklı Kalıcılık:** Üretilen geçerli bir sertifika, ilgili kullanıcının parolası değiştirilse veya `krbtgt` hesabı iki kez sıfırlansa dahi CA sertifikası geçerli kaldığı ve kullanıcı hesabı etkin olduğu sürece kimlik doğrulaması için kullanılabilir.
- **HSM Üzerinde Hizmet Aksaklığı (DoS) ve Anahtar Yönetimi Riski:** KSP AuthKey'in aşırı yetkilendirilmiş olması veya varsayılan `0x0001` anahtarının bırakılması halinde, CA özel anahtarı silinebilir veya cihaza yetkisiz yeni AuthKey'ler eklenebilir.

---

## Tespit ve İzleme (Event ID'ler ve Loglama)

ESC12 kapsamındaki yetkisiz erişimleri ve CA veritabanı dışı sertifika kullanımını tespit etmek için hem **Windows Günlükleri** hem de **YubiHSM 2 Dahili Denetim Günlüğü** birlikte izlenmelidir.

### Kritik Windows ve Sysmon Event ID'leri

| Kaynak / Günlük | Event ID | Açıklama ve İzleme Amacı |
| :--- | :---: | :--- |
| **Security** | `4663` | `HKLM\SOFTWARE\Yubico\YubiHSM` kayıt defteri anahtarı üzerinde SACL yapılandırıldığında, `CertSvc.exe` dışındaki süreçlerin okuma/yazma erişimlerini yakalar. |
| **Security** | `4657` | `HKLM\SOFTWARE\Yubico\YubiHSM` kayıt defteri değerinde değişiklik yapıldığını bildirir. |
| **Security / Sysmon** | `4688` / `1` | CA sunucusunda `yubihsm-shell.exe`, `yubihsm-setup.exe` veya yetkisiz özel KSP istemcilerinin çalıştırılmasını tespit eder. |
| **Sysmon** | `3` | `yubihsm-connector` portuna (`TCP/12345`) `CertSvc.exe` dışındaki bir süreçten veya uzak bir IP adresinden yapılan bağlantıları yakalar. |
| **Security (AD CS)** | `4886` / `4887` | Normal AD CS sertifika talebi ve yayınlanması. KDC üzerinden kullanılan sertifikalarla çapraz korelasyon için temel referanstır. |
| **Security (KDC)** | `4768` | Kerberos TGT talebi (`PreAuthType: 15/16/17` — PKINIT). `CertSerialNumber` değerinin AD CS `4887` kayıtlarında **bulunmaması**, CA veritabanı dışı (forged/HSM-bypass) sertifika kullanımının en güçlü göstergesidir. |

### YubiHSM 2 Dahili Denetim Günlüğü (`Audit Log`)

YubiHSM 2, cihaz içinde gerçekleştirilen tüm kriptografik ve yönetim komutlarını (oturum açma, imzalama, nesne silme vb.) dairesel bellekte tutar:
- `force-audit` seçeneği etkinleştirildiğinde, günlük tamponu dolarsa ve yetkili bir denetim toplayıcısı tarafından okunup onaylanmazsa (`set logindex`), cihaz yeni işlemleri durdurur.
- Düzenli aralıklarla YubiHSM 2 günlüklerinin merkezi SIEM sistemine aktarılması ve `CertSvc` dışı imzalama komutlarının (`sign-pkcs`, `sign-pss`, `sign-ecdsa`) sayısının AD CS `4887` olay sayısıyla karşılaştırılması önerilir.

---

## Sıkılaştırma ve İyileştirme (Hardening & Remediation)

1. **Kayıt Defteri ACL Sıkılaştırması (`HKLM\SOFTWARE\Yubico\YubiHSM`):**
   - Anahtar üzerindeki devralmayı (inheritance) devre dışı bırakın.
   - `Users`, `Authenticated Users` ve `Everyone` gruplarının tüm okuma izinlerini kaldırın.
   - Yalnızca `NT AUTHORITY\SYSTEM` ve `BUILTIN\Administrators` (veya CA servis hesabı) için erişim bırakın.
   - `HKLM\SOFTWARE\Yubico\YubiHSM` üzerinde okuma/yazma denetimi için **SACL (Audit Rule)** tanımlayın.

   ```powershell
   # Örnek: HKLM\SOFTWARE\Yubico\YubiHSM üzerindeki Users okuma iznini kaldırma (Öncesinde yedek alın)
   $regPath = "HKLM:\SOFTWARE\Yubico\YubiHSM"
   $acl = Get-Acl -Path $regPath
   $acl.SetAccessRuleProtection($true, $true) # Devralmayı kapat, mevcut kuralları kopyala
   $acl.Access | Where-Object { $_.IdentityReference -match "Users|Everyone" } | ForEach-Object {
       $acl.RemoveAccessRule($_) | Out-Null
   }
   Set-Acl -Path $regPath -AclObject $acl
   ```

2. **Varsayılan Fabrika AuthKey (`0x0001`) Kaldırılması:**
   - YubiHSM 2 kurulumu tamamlandıktan ve yedekli yönetici AuthKey'leri oluşturulduktan sonra, varsayılan `0x0001` anahtarını mutlaka silin.

3. **En Az Yetki İlkesi (Least Privilege) ile KSP AuthKey Yapılandırması:**
   - AD CS KSP için özel bir AuthKey oluşturun ve bu anahtarı yalnızca CA özel anahtarının bulunduğu `domain` ile sınırlandırın.
   - `capabilities` alanını yalnızca gerekli imzalama algoritmasıyla (örneğin `sign-pkcs` veya `sign-ecdsa`) kısıtlayın; `export-wrapped`, `generate-asymmetric-key`, `delete-*` ve `put-authentication-key` yetkilerini kaldırın.

4. **`yubihsm-connector` Ağ İzolasyonu:**
   - `yubihsm-connector` yapılandırma dosyasında (`yubihsm-connector.yaml`) dinleme adresini kesinlikle `listen: 127.0.0.1:12345` olarak sabitleyin.
   - Windows Defender Firewall üzerinde `TCP/12345` portuna gelen tüm uzak bağlantıları engelleyin.

5. **CA Sunucusunun Tier-0 İzolasyonu:**
   - CA sunucusunu Domain Controller'lar ile eşdeğer **Tier-0** varlığı olarak sınıflandırın.
   - CA sunucusuna yalnızca PAW (Privileged Access Workstation) üzerinden, ayrıcalıklı Tier-0 hesaplarıyla erişim sağlayın; Credential Guard ve Windows Defender Application Control (WDAC) uygulayın.
   - Kök CA'yı (Root CA) mutlaka **çevrimdışı (Offline)** tutun.

6. **Yüksek Güvenceli Ortamlar İçin Kurumsal HSM Değerlendirmesi:**
   - Çok yüksek güvenlik gereksinimi olan ortamlarda, açık metin kayıt defteri parolası yerine M-of-N (quorum) kart seti, ağ tabanlı mTLS ve donanımsal politika zorlaması sunan kurumsal sınıf (FIPS 140-2/3 Level 3) HSM çözümlerini değerlendirin.

---

## Özet Referans Tablosu

| Özellik | Detay |
| :--- | :--- |
| **Zafiyet Kodu** | ESC12 |
| **Hedef Bileşen** | YubiHSM 2 + YubiHSM KSP + AD CS Enterprise CA Sunucusu |
| **Temel Kök Neden** | `AuthKeysetPassword` değerinin kayıt defterinde açık metin saklanması, zayıf ACL'ler, aşırı yetkili AuthKey veya CA sunucusunun Tier-0 izolasyon eksikliği |
| **Kritik Kayıt Defteri Yolu** | `HKLM\SOFTWARE\Yubico\YubiHSM` (`AuthKeysetID`, `AuthKeysetPassword`, `ConnectorURL`) |
| **Kritik Servis / Port** | `yubihsm-connector` (`TCP/12345`) |
| **Temel Güvenlik Etkisi** | CA veritabanı (CertDB) dışında yetkisiz sertifika imzalama (Golden Certificate eşdeğeri) |
| **Kritik Event ID'ler** | `4663`, `4657`, `4688`, `4768`, `4887`, Sysmon `1` & `3`, YubiHSM dahili `Audit Log` |
| **Birincil Önlem** | Kayıt defteri ACL sıkılaştırması, fabrika `0x0001` anahtarının silinmesi, KSP AuthKey yetki daraltması, `127.0.0.1` connector bağlaması ve Tier-0 CA izolasyonu |
