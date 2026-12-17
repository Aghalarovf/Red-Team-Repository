# ESC14 — Zayıf Açık Sertifika Eşleme (`altSecurityIdentities` — `X509IssuerSerialNumber`, `X509SKI`, `X509Subject`, `X509RFC822`, `X509IssuerSubject`)

---

## Genel Bakış ve Teknik Mekanizma

**ESC14**, Active Directory'de sertifika tabanlı kimlik doğrulama sırasında kullanılan **Açık Sertifika Eşleme (Explicit Certificate Mapping)** mekanizmasının (`altSecurityIdentities` özniteliği) zayıf biçimlerle yapılandırılması veya kontrolsüz şekilde düzenlenebilmesi nedeniyle, bir saldırganın hedef ayrıcalıklı hesapla eşleşen bir sertifika elde ederek o hesabın kimliğine bürünebilmesi riskini ifade eder.

Active Directory (KDC / Kerberos PKINIT ve Schannel / LDAPS), gelen bir X.509 istemci sertifikasını bir AD kullanıcı veya bilgisayar hesabıyla iki yöntemden biriyle eşleştirir:

1. **Örtük Eşleme (Implicit Mapping):** Sertifikanın `Subject Alternative Name (SAN)` alanındaki `UPN` / `dNSName` veya Microsoft'un KB5014754 ile zorunlu hale getirdiği güçlü güvenlik uzantısı olan `szOID_NTDS_CA_SECURITY_EXT` (`1.3.6.1.4.1.311.25.2` — Object SID) kullanılarak otomatik eşleme yapılır.
2. **Açık Eşleme (Explicit Mapping):** Yönetici tarafından hedef AD nesnesinin çok değerli `altSecurityIdentities` özniteliğine `X509:...` biçiminde bir eşleme kaydı eklenir. Açık eşleme, özellikle harici/üçüncü taraf CA'lardan alınan sertifikalar, çapraz orman (cross-forest) senaryoları veya UPN içermeyen akıllı kartlar için kullanılır.

### KB5014754: Güçlü ve Zayıf Açık Eşleme Biçimleri

Microsoft, **CVE-2022-26931** ve **CVE-2022-26923** sonrasında yayınladığı **KB5014754** güncellemesiyle `altSecurityIdentities` için desteklenen 6 adet `X509:` biçimini **Güçlü (Strong)** ve **Zayıf (Weak)** olarak iki sınıfa ayırmıştır:

- **Güçlü Eşlemeler (Strong Mappings):** Sertifikayı kriptografik olarak benzersiz bir anahtara veya belirli bir CA'nın benzersiz seri numarasına bağlar (`X509IssuerSerialNumber`, `X509SKI`, `X509SHA1PublicKey`).
- **Zayıf Eşlemeler (Weak Mappings):** Yalnızca sertifikanın `Subject`, `Issuer + Subject` veya `RFC822` (e-posta) gibi kolayca çakıştırılabilen veya yeniden üretilebilen metinsel alanlarına dayanır (`X509IssuerSubject`, `X509Subject`, `X509RFC822`).

```text
                       [İstemci Sertifikası (X.509)]
                                    |
                                    v
                  [KDC (PKINIT) veya Schannel (LDAPS)]
                                    |
                 altSecurityIdentities Eşleme Kontrolü
                 /                                   \
                v                                     v
   [ZAYIF EŞLEMELER (Riskli)]            [GÜÇLÜ EŞLEMELER (Önerilen)]
   - X509:<I>...<S>...                   - X509:<I>...<SR>... (Issuer + Serial)
   - X509:<S>...                         - X509:<SKI>...      (Subject Key ID)
   - X509:<RFC822>...                    - X509:<SHA1-PUKEY>... (PubKey SHA-1)
                |                                     |
                v                                     v
   KDC Modu = 0 veya 1 ise               KDC Modu = 2 (Full Enforcement)
   eşleşen Subject / Email               altında güvenli şekilde kabul edilir.
   içeren sertifika ile
   kimlik taklidi (ESC14) riski!
```

### ESC14 Senaryoları

1. **Zayıf Açık Eşleme + Kontrollü Sertifika Alanı (Klasik ESC14):**
   Ayrıcalıklı bir hesapta `X509:<RFC822>admin@corp.local`, `X509:<S>CN=Admin,...` veya `X509:<I>...<S>...` şeklinde zayıf bir `altSecurityIdentities` kaydı bulunur. Düşük yetkili bir kullanıcı, kontrol ettiği bir hesabın `mail` veya `cn` özniteliğini hedefle eşleşecek şekilde düzenleyerek (veya `CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL` / konu özelleştirmesine izin veren bir şablondan yararlanarak) aynı `rfc822Name` veya `Subject` değerine sahip geçerli bir sertifika aldığında, KDC Uyumluluk Modunda (`1`) veya Schannel zayıf eşleme etkinse hedef hesap olarak kimlik doğrulaması yapabilir.
2. **`altSecurityIdentities` Üzerinde Yetkisiz Yazma Erişimi:**
   Bir kullanıcı hedef AD nesnesinin `altSecurityIdentities` özniteliği üzerinde `WriteProperty` (GUID: `00fbf30c-91fe-11d1-aebc-0000f80367c1`), `GenericWrite` veya `GenericAll` iznine sahipse, elindeki herhangi bir geçerli sertifikanın güçlü (`X509IssuerSerialNumber`, `X509SKI`, `X509SHA1PublicKey`) veya zayıf eşleme dizesini doğrudan hedef hesaba yazarak tam kimlik taklidi gerçekleştirebilir.

---

## Zafiyet Koşulları ve Kritik Öznitelikler / Yapılandırmalar

### `altSecurityIdentities` Etiket Karşılaştırma Tablosu (KB5014754)

| Eşleme Adı | `altSecurityIdentities` Biçimi | KB5014754 Sınıfı | Risk Düzeyi | Teknik Açıklama |
| :--- | :--- | :---: | :---: | :--- |
| **`X509IssuerSerialNumber`** | `X509:<I><IssuerDN><SR><TersBaytSeriNo>` | **Güçlü** | Düşük | CA'nın Issuer DN'i ile sertifikanın seri numarasını eşler. **Önemli:** `<SR>` değeri **little-endian (bayt sırası ters çevrilmiş)** hex biçimindedir. |
| **`X509SKI`** | `X509:<SKI><SubjectKeyIdentifierHex>` | **Güçlü** | Düşük | Sertifikanın açık anahtarından türetilen `Subject Key Identifier` uzantısını eşler. |
| **`X509SHA1PublicKey`** | `X509:<SHA1-PUKEY><PublicKeySHA1Hex>` | **Güçlü** | Düşük | Sertifikanın açık anahtarının SHA-1 özetini eşler. |
| **`X509IssuerSubject`** | `X509:<I><IssuerDN><S><SubjectDN>` | **Zayıf** | Yüksek | Seri numarası veya anahtar doğrulaması yapmaz; aynı CA'dan aynı `Subject` ile yeni sertifika üretilebilirse çakışır. |
| **`X509Subject`** | `X509:<S><SubjectDN>` | **Zayıf** | Çok Yüksek | Veren CA'yı (`Issuer`) dahi doğrulamaz; güvenilen herhangi bir CA'dan eşleşen `Subject` ile alınan sertifika kabul edilir. |
| **`X509RFC822`** | `X509:<RFC822><EpostaAdresi>` | **Zayıf** | Çok Yüksek | Yalnızca SAN içindeki `rfc822Name` e-posta adresine bakar; `mail` özniteliğinden sertifika üreten şablonlarla kolayca çakıştırılabilir. |

### Kritik Kayıt Defteri Yapılandırmaları (Domain Controller)

1. **KDC Güçlü Sertifika Bağlama Zorlaması (`StrongCertificateBindingEnforcement`):**
   - Yol: `HKLM\SYSTEM\CurrentControlSet\Services\Kdc`
   - Değerler:
     - `0` — **Disabled (Devre Dışı):** Güçlü eşleme zorlanmaz; tüm zayıf eşlemeler kabul edilir.
     - `1` — **Compatibility Mode (Uyumluluk Modu):** Güçlü eşleme önceliklidir; ancak sertifikanın `NotBefore` tarihi hesabın `whenCreated` tarihinden eski değilse zayıf eşlemelere de izin verilir ve Sistem günlüğüne Event ID `39` uyarısı yazılır.
     - `2` — **Full Enforcement Mode (Tam Zorlama Modu):** Yalnızca güçlü eşlemeler (`szOID_NTDS_CA_SECURITY_EXT` SID uzantısı veya 3 güçlü `altSecurityIdentities` biçimi) kabul edilir; tüm zayıf eşlemeler reddedilir (Event ID `39`/`41`).

2. **Schannel Sertifika Eşleme Yöntemleri (`CertificateMappingMethods`):**
   - Yol: `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`
   - Bitmask Değerleri:
     - `0x0001`: Subject/Issuer eşlemesi (Zayıf)
     - `0x0002`: Issuer eşlemesi (Zayıf)
     - `0x0004`: UPN eşlemesi (Zayıf — SID uzantısı olmadan)
     - `0x0008`: S4U2Self eşlemesi
     - `0x0010`: S4U2Self Explicit (Güçlü açık eşleme)
     - **Sıkılaştırılmış Değer:** `0x0018` (`24` onluk — yalnızca güçlü S4U2Self/Explicit eşlemeler).

### İlişkili Sertifika Şablonu Bayrakları

- `CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL` (`0x04000000`): SAN alanına kullanıcının AD `mail` özniteliğini (`rfc822Name`) ekler — `X509RFC822` ile etkileşime girer.
- `CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME` (`0x40000000`) / `CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH` (`0x80000000`): `Subject` alanını AD özniteliklerinden oluşturur.
- `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x00000001`): Talep edenin kendi Subject/SAN bilgisini belirlemesine izin verir.

---

## Denetim ve Yapılandırma Kontrolü (Auditing)

### 1. Active Directory'deki Tüm Zayıf ve Güçlü `altSecurityIdentities` Kayıtlarını Denetleme

```powershell
Import-Module ActiveDirectory

# altSecurityIdentities özniteliği dolu olan tüm kullanıcı ve bilgisayar nesnelerini tara
$objects = Get-ADObject -LDAPFilter "(altSecurityIdentities=*)" `
    -Properties SamAccountName, ObjectClass, altSecurityIdentities, AdminCount

$results = foreach ($obj in $objects) {
    foreach ($mapping in $obj.altSecurityIdentities) {
        $type = switch -Regex ($mapping) {
            '^X509:<I>.*<SR>'       { 'Strong (X509IssuerSerialNumber)' }
            '^X509:<SKI>'           { 'Strong (X509SKI)' }
            '^X509:<SHA1-PUKEY>'    { 'Strong (X509SHA1PublicKey)' }
            '^X509:<I>.*<S>'        { 'WEAK (X509IssuerSubject)' }
            '^X509:<S>'             { 'WEAK (X509Subject)' }
            '^X509:<RFC822>'        { 'WEAK (X509RFC822)' }
            default                 { 'Other / Non-X509' }
        }
        [PSCustomObject]@{
            SamAccountName = $obj.SamAccountName
            ObjectClass    = $obj.ObjectClass
            AdminCount     = $obj.AdminCount
            MappingClass   = $type
            RawMapping     = $mapping
        }
    }
}

# Önce zayıf eşlemeleri listele
$results | Where-Object { $_.MappingClass -like "WEAK*" } | Format-Table -AutoSize
```

### 2. Tüm Domain Controller'larda KB5014754 ve Schannel Modlarını Kontrol Etme

```powershell
$dcs = (Get-ADDomainController -Filter *).HostName

Invoke-Command -ComputerName $dcs -ScriptBlock {
    $kdcVal = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" -Name "StrongCertificateBindingEnforcement" -ErrorAction SilentlyContinue).StrongCertificateBindingEnforcement
    $schVal = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" -Name "CertificateMappingMethods" -ErrorAction SilentlyContinue).CertificateMappingMethods

    [PSCustomObject]@{
        DomainController                  = $env:COMPUTERNAME
        StrongCertificateBindingEnforce   = if ($null -eq $kdcVal) { "Varsayılan (OS Yamasına Bağlı)" } else { $kdcVal }
        SchannelCertificateMappingMethods = if ($null -eq $schVal) { "Varsayılan (0x1F)" } else { "0x{0:X4}" -f $schVal }
    }
} | Format-Table -AutoSize
```

### 3. `CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL` İçeren Şablonları Denetleme

```powershell
$configNC = (Get-ADRootDSE).configurationNamingContext
$tplBase  = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"

Get-ADObject -SearchBase $tplBase -LDAPFilter "(objectClass=pKICertificateTemplate)" `
    -Properties cn, msPKI-Certificate-Name-Flag, pKIExtendedKeyUsage |
    Where-Object { $_.'msPKI-Certificate-Name-Flag' -band 0x04000000 } |
    Select-Object cn, @{N='NameFlagHex';E={"0x{0:X8}" -f $_.'msPKI-Certificate-Name-Flag'}}, pKIExtendedKeyUsage |
    Format-Table -AutoSize
```

### 4. `altSecurityIdentities` Üzerindeki Yazma İzinlerini (ACL) Denetleme

```powershell
# Ayrıcalıklı hesaplarda (AdminCount=1) altSecurityIdentities (GUID: 00fbf30c-91fe-11d1-aebc-0000f80367c1) yazma izni kontrolü
$altSecGuid = [Guid]"00fbf30c-91fe-11d1-aebc-0000f80367c1"
Get-ADUser -LDAPFilter "(adminCount=1)" | ForEach-Object {
    $acl = Get-Acl "AD:\$($_.DistinguishedName)"
    $acl.Access | Where-Object {
        $_.ActiveDirectoryRights -match "WriteProperty|GenericWrite|GenericAll" -and
        ($_.ObjectType -eq $altSecGuid -or $_.ObjectType -eq [Guid]::Empty) -and
        $_.IdentityReference -notmatch "Domain Admins|Enterprise Admins|SYSTEM|Administrators|SELF"
    } | Select-Object @{N='TargetUser';E={$_.SamAccountName}}, IdentityReference, ActiveDirectoryRights
}
```

---

## Risk ve Etki Analizi

- **ESC1 Olmadan Hesap Taklidi:** Ortamda `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (ESC1) içeren bir şablon bulunmasa bile, `X509RFC822` veya `X509Subject` kullanan ayrıcalıklı bir hesap, `mail` veya `cn` gibi öznitelikleri sertifikaya yansıtan standart şablonlar üzerinden hedef alınabilir.
- **CA Sınırlarının Aşılması (`X509Subject` ve `X509RFC822`):** Bu iki zayıf biçim, sertifikayı veren CA'yı (`Issuer`) doğrulamaz. Kurumun `NTAuthCertificates` deposunda yer alan herhangi bir CA'dan eşleşen konu/e-posta ile alınan bir sertifika, hedeflenen hesapla eşleşebilir.
- **Schannel / LDAPS Üzerinden Kalıcı Zafiyet:** KDC tarafında `StrongCertificateBindingEnforcement = 2` uygulanmış olsa bile, Domain Controller'lar veya LDAPS sunucularında Schannel `CertificateMappingMethods` varsayılan (`0x001F`) bırakıldıysa, TLS/LDAPS katmanında zayıf açık eşleme riski devam edebilir.
- **Hızlı Yetki Yükseltme (ACL Tabanlı):** `altSecurityIdentities` üzerinde yazma hakkı olan bir hesap, hedef hesabın parolasını değiştirmeden veya hesabın normal kullanımını bozmadan (sessizce) kendi sertifikasını hedef hesaba bağlayabilir.

---

## Tespit ve İzleme (Event ID'ler ve Loglama)

| Kaynak / Günlük | Event ID | Açıklama ve İzleme Amacı |
| :--- | :---: | :--- |
| **System (KDC)** | `39` | KB5014754 kapsamında zayıf sertifika eşlemesi kullanıldığını bildirir. Uyumluluk Modunda (`1`) uyarı, Tam Zorlama Modunda (`2`) hata olarak kaydedilir. **Tam Zorlama Moduna geçmeden önce bu olay sıfırlanmalıdır.** |
| **System (KDC)** | `40` | Sertifikanın hiçbir Active Directory hesabıyla eşleştirilemediğini gösterir. |
| **System (KDC)** | `41` | KDC'nin Tam Zorlama Modu (`2`) nedeniyle zayıf eşlemeli sertifika oturum açma talebini reddettiğini bildirir. |
| **Security (Directory Service)** | `5136` | Herhangi bir kullanıcı veya bilgisayar nesnesinde `altSecurityIdentities` özniteliğinin eklenmesi veya değiştirilmesi. Özellikle Tier-0 hesaplarında kritik alarm olarak yapılandırılmalıdır. |
| **Security (KDC)** | `4768` | PKINIT (`PreAuthType: 15/16/17`) ile TGT talebi; sertifika seri numarası ve istemci IP korelasyonu için kullanılır. |
| **System (Schannel)** | `36888` / `36871` | Schannel katmanında sertifika doğrulama veya eşleme hatası. |

---

## Sıkılaştırma ve İyileştirme (Hardening & Remediation)

### 1. Zayıf Açık Eşlemeleri Güçlü Biçimlere Geçirme (`X509IssuerSerialNumber`, `X509SKI`, `X509SHA1PublicKey`)

Mevcut tüm `X509IssuerSubject`, `X509Subject` ve `X509RFC822` kayıtları, kullanıcıların geçerli `.cer` sertifikaları kullanılarak **güçlü eşleme biçimlerine** dönüştürülmelidir.

Aşağıdaki PowerShell işlevi, bir X.509 sertifika dosyasından Microsoft KB5014754 uyumlu 3 güçlü eşleme dizesini otomatik olarak üretir (seri numarasının bayt sırasını doğru biçimde ters çevirir):

```powershell
function Get-StrongAltSecurityIdentities {
    param([Parameter(Mandatory)][string]$CertPath)

    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertPath)

    # 1. X509IssuerSerialNumber (Seri numarası little-endian / bayt ters çevrilmiş)
    $serialBytes = $cert.GetSerialNumber() # .NET GetSerialNumber() zaten little-endian bayt dizisi döner
    $reversedSerialHex = ($serialBytes | ForEach-Object { $_.ToString("x2") }) -join ""
    $issuerX500 = $cert.IssuerName.Format($false) -replace ", ", ","
    $issuerSerialMapping = "X509:<I>$issuerX500<SR>$reversedSerialHex"

    # 2. X509SKI (Subject Key Identifier uzantısı varsa)
    $skiExt = $cert.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.14" }
    $skiMapping = if ($skiExt) {
        $skiObj = [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]$skiExt
        "X509:<SKI>$($skiObj.SubjectKeyIdentifier.ToLower())"
    } else { $null }

    # 3. X509SHA1PublicKey (Açık anahtarın SHA-1 özeti)
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    $pubKeyHash = ($sha1.ComputeHash($cert.GetPublicKey()) | ForEach-Object { $_.ToString("x2") }) -join ""
    $sha1PubKeyMapping = "X509:<SHA1-PUKEY>$pubKeyHash"

    [PSCustomObject]@{
        X509IssuerSerialNumber = $issuerSerialMapping
        X509SKI                = $skiMapping
        X509SHA1PublicKey      = $sha1PubKeyMapping
    }
}

# Kullanım örneği:
# Get-StrongAltSecurityIdentities -CertPath "C:\Temp\user.cer" | Format-List
```

### 2. KB5014754 Tam Zorlama Modunu (`Full Enforcement`) Etkinleştirme

1. Tüm Domain Controller'larda System günlüğündeki **Event ID `39`** kayıtlarını en az 1–2 hafta izleyin ve tüm zayıf eşlemeleri güçlü biçimlere geçirin.
2. Event ID `39` kayıtları sıfırlandıktan sonra tüm DC'lerde KDC tam zorlama modunu etkinleştirin:

```powershell
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" `
    -Name "StrongCertificateBindingEnforcement" -Value 2 -Type DWord
```

### 3. Schannel `CertificateMappingMethods` Sıkılaştırması

Zayıf Schannel eşlemelerine bağımlı eski uygulamalar temizlendikten sonra, Domain Controller'larda ve LDAPS sunucularında Schannel eşleme yöntemlerini yalnızca güçlü S4U2Self / Explicit eşlemelerle (`0x0018`) sınırlandırın:

```powershell
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" `
    -Name "CertificateMappingMethods" -Value 0x0018 -Type DWord
```

### 4. ACL ve Şablon Sıkılaştırması

- `altSecurityIdentities` ve `mail` öznitelikleri üzerindeki yazma izinlerini (`WriteProperty`) sıkılaştırın; standart kullanıcıların kendi veya başkalarının `altSecurityIdentities` değerini değiştiremediğinden emin olun.
- Sertifika şablonlarında gereksiz yere `CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL` kullanmayın; tüm Enterprise CA'ların yeni sertifikalara `szOID_NTDS_CA_SECURITY_EXT` (`1.3.6.1.4.1.311.25.2`) SID uzantısını eklediğinden emin olun.

---

## Özet Referans Tablosu

| Özellik | Detay |
| :--- | :--- |
| **Zafiyet Kodu** | ESC14 |
| **Hedef Bileşen** | AD `altSecurityIdentities` Özniteliği + KDC (PKINIT) / Schannel (LDAPS) |
| **Temel Kök Neden** | Zayıf açık eşleme biçimlerinin (`X509IssuerSubject`, `X509Subject`, `X509RFC822`) kullanımı veya `altSecurityIdentities` üzerinde yetkisiz yazma izni |
| **Güçlü Eşleme Biçimleri** | `X509IssuerSerialNumber` (`<I>...<SR>...`), `X509SKI` (`<SKI>...`), `X509SHA1PublicKey` (`<SHA1-PUKEY>...`) |
| **Zayıf Eşleme Biçimleri** | `X509IssuerSubject` (`<I>...<S>...`), `X509Subject` (`<S>...`), `X509RFC822` (`<RFC822>...`) |
| **Kritik Kayıt Defteri Anahtarları** | `Kdc\StrongCertificateBindingEnforcement` (`2`), `SCHANNEL\CertificateMappingMethods` (`0x0018`) |
| **Kritik Event ID'ler** | KDC `39`, `40`, `41`; Directory Service `5136`; Kerberos `4768`; Schannel `36888` |
| **Birincil Önlem** | Zayıf eşlemelerin `X509IssuerSerialNumber` / `X509SKI` / `X509SHA1PublicKey` biçimlerine taşınması, KB5014754 Tam Zorlama Modu (`2`) ve `altSecurityIdentities` ACL sıkılaştırması |
