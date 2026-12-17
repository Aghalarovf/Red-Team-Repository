# Active Directory Sızma Testi Rehberi

Active Directory ortamlarında yürütülen iç ağ sızma testleri için düzenlenmiş kapsamlı Türkçe teknik notlar ve komut referansları.

---

## Kategori Yapısı

| Klasör | Açıklama | Dosya Sayısı |
| :--- | :--- | :-: |
| [Recon](./Recon/) | Keşif, bilgi toplama, kullanıcı/parola tespiti, LotL, GPP ve LAPS | 6 |
| [Network](./Network/) | LLMNR/NBT-NS/mDNS zehirleme, NTLM Relay, LDAP ve ağ hataları | 5 |
| [Kerberos](./Kerberos/) | Kerberos kimlik doğrulama, Roasting, Delegation, PtH, OtH, PtT, PtC | 9 |
| [Dumping](./Dumping/) | Kimlik bilgisi dökümü (DCSync, NTDS.dit, LSASS, SAM/SYSTEM/SECURITY) | 6 |
| [ACL](./ACL/) | ACL/ACE yetki istismarı, Shadow Credentials ve GPO saldırıları | 10 |
| [AD-CS](./AD-CS/) | Active Directory Sertifika Servisleri (AD CS) ve ESC1–ESC16 rehberleri | 18 |
| [Trust-CVE](./Trust-CVE/) | Domain/Forest Trust saldırıları, noPAC ve kritik CVE'ler | 2 |
| [Tools](./Tools/) | AD sızma testi araçları (BloodHound, NetExec, Impacket, Mimikatz, Rubeus, PowerView vb.) | 11 |

---

## İçindekiler

### Keşif ve Bilgi Toplama (`Recon`)
- [Enumeration.md](./Recon/Enumeration.md) — Active Directory kapsamlı keşif rehberi
- [User-Password-Enum.md](./Recon/User-Password-Enum.md) — Kullanıcı adı ve parola keşfi
- [Living-Off-The-Land.md](./Recon/Living-Off-The-Land.md) — Yerleşik Windows araçlarıyla keşif (LotL)
- [Sensitive-Data.md](./Recon/Sensitive-Data.md) — Paylaşımlarda hassas veri avı (Snaffler vb.)
- [GPP-Password.md](./Recon/GPP-Password.md) — SYSVOL ve Group Policy Preferences (GPP) parolaları
- [LAPS.md](./Recon/LAPS.md) — LAPS keşfi, dökümü ve saldırı teknikleri

### Ağ ve Protokol Saldırıları (`Network`)
- [LLMNR-Poisoning.md](./Network/LLMNR-Poisoning.md) — LLMNR, NBT-NS, mDNS zehirleme ve tetikleme yöntemleri
- [NTLM-Relay.md](./Network/NTLM-Relay.md) — NTLM Relay saldırıları
- [LDAP-Architecture.md](./Network/LDAP-Architecture.md) — LDAP mimarisi ve temel kavramlar
- [LDAP-Injection.md](./Network/LDAP-Injection.md) — LDAP enjeksiyonu
- [Misconfigurations.md](./Network/Misconfigurations.md) — Printer Bug ve diğer AD yapılandırma hataları

### Kerberos ve Kimlik Doğrulama (`Kerberos`)
- [Kerberos-Auth.md](./Kerberos/Kerberos-Auth.md) — Kerberos kimlik doğrulama yöntemleri (CCACHE, Kirbi vb.)
- [AS-REP-Roasting.md](./Kerberos/AS-REP-Roasting.md) — AS-REP Roasting saldırısı
- [Kerberoasting.md](./Kerberos/Kerberoasting.md) — Kerberoasting (SPN bilet kırma)
- [Delegation.md](./Kerberos/Delegation.md) — Unconstrained, Constrained ve RBCD Delegation istismarı
- [Pass-the-Hash.md](./Kerberos/Pass-the-Hash.md) — Pass-the-Hash ve yatay hareket teknikleri
- [Over-the-Hash.md](./Kerberos/Over-the-Hash.md) — Over-the-Hash (Pass-the-Key)
- [Pass-the-Ticket-Linux.md](./Kerberos/Pass-the-Ticket-Linux.md) — Linux üzerinden Pass-the-Ticket
- [Pass-the-Ticket-Windows.md](./Kerberos/Pass-the-Ticket-Windows.md) — Windows üzerinden Pass-the-Ticket
- [Pass-the-Certificate.md](./Kerberos/Pass-the-Certificate.md) — Pass-the-Certificate (PKINIT)

### Kimlik Bilgisi Dökümü (`Dumping`)
- [Credential-Harvesting.md](./Dumping/Credential-Harvesting.md) — Genel kimlik bilgisi toplama yöntemleri
- [DCSync.md](./Dumping/DCSync.md) — DCSync saldırısı
- [NTDS-Dump.md](./Dumping/NTDS-Dump.md) — NTDS.dit veritabanı dökümü
- [LSASS-Dump.md](./Dumping/LSASS-Dump.md) — LSASS bellek dökümü
- [SAM-SYSTEM-Dump.md](./Dumping/SAM-SYSTEM-Dump.md) — SAM, SYSTEM ve SECURITY kayıt defteri dökümü
- [Credential-Manager.md](./Dumping/Credential-Manager.md) — Windows Credential Manager (DPAPI)

### ACL ve GPO İstismarı (`ACL`)
- [ACL-CheatSheet.md](./ACL/ACL-CheatSheet.md) — Uzaktan ACL istismarı hızlı referans rehberi
- [ACL-Abuse.md](./ACL/ACL-Abuse.md) — Kapsamlı ACL/ACE istismar teknikleri
- [GenericAll.md](./ACL/GenericAll.md) — GenericAll yetki istismarı
- [GenericWrite.md](./ACL/GenericWrite.md) — GenericWrite yetki istismarı
- [WriteDACL.md](./ACL/WriteDACL.md) — WriteDACL yetki istismarı
- [WriteOwner.md](./ACL/WriteOwner.md) — WriteOwner yetki istismarı
- [WriteProperty.md](./ACL/WriteProperty.md) — WriteProperty yetki istismarı
- [ForceChangePassword.md](./ACL/ForceChangePassword.md) — User-Force-Change-Password istismarı
- [Shadow-Credentials.md](./ACL/Shadow-Credentials.md) — Shadow Credentials saldırısı
- [GPO-Abuse.md](./ACL/GPO-Abuse.md) — GPO keşfi ve manipülasyon saldırıları

### Sertifika Servisleri (`AD-CS`)
- [AD-CS-Roadmap.md](./AD-CS/AD-CS-Roadmap.md) — Kapsamlı AD CS sızma testi yol haritası
- [AD-CS-CheatSheet.md](./AD-CS/AD-CS-CheatSheet.md) — AD CS tarama ve istismar hızlı referansı
- [ESC1.md](./AD-CS/ESC1.md) — ESC1 (İstemci tarafından belirtilen SAN)
- [ESC2.md](./AD-CS/ESC2.md) — ESC2 (Any Purpose / EKU eksik şablon)
- [ESC3.md](./AD-CS/ESC3.md) — ESC3 (Certificate Request Agent istismarı)
- [ESC4.md](./AD-CS/ESC4.md) — ESC4 (Zafiyetli sertifika şablonu ACL'i)
- [ESC5.md](./AD-CS/ESC5.md) — ESC5 (PKI nesnelerinde hatalı erişim kontrolü)
- [ESC6.md](./AD-CS/ESC6.md) — ESC6 (`EDITF_ATTRIBUTESUBJECTALTNAME2` bayrağı)
- [ESC7.md](./AD-CS/ESC7.md) — ESC7 (Zafiyetli CA erişim kontrolleri — `ManageCA` / `ManageCertificates`)
- [ESC8.md](./AD-CS/ESC8.md) — ESC8 (HTTP Sertifika Kayıt noktasına NTLM Relay)
- [ESC9.md](./AD-CS/ESC9.md) — ESC9 (Güvenlik uzantısı eksikliği — `CT_FLAG_NO_SECURITY_EXTENSION`)
- [ESC10.md](./AD-CS/ESC10.md) — ESC10 (Zayıf sertifika eşleme — `StrongCertificateBindingEnforcement` / `CertificateMappingMethods`)
- [ESC11.md](./AD-CS/ESC11.md) — ESC11 (Şifrelenmemiş ICPR / RPC kayıt arayüzü — `IF_ENFORCEENCRYPTICERTREQUEST`)
- [ESC12.md](./AD-CS/ESC12.md) — ESC12 (YubiHSM2 kullanan AD CS CA erişim ve özel anahtar riski)
- [ESC13.md](./AD-CS/ESC13.md) — ESC13 (Gruba bağlı sertifika yayınlama ilkesi — `msDS-OIDToGroupLink`)
- [ESC14.md](./AD-CS/ESC14.md) — ESC14 (Zayıf açık sertifika eşleme — `altSecurityIdentities`)
- [ESC15.md](./AD-CS/ESC15.md) — ESC15 (EKUwu / CVE-2024-49019 — Şema v1 şablonlarında Application Policy enjeksiyonu)
- [ESC16.md](./AD-CS/ESC16.md) — ESC16 (CA genelinde güvenlik uzantısının devre dışı bırakılması — `DisableExtensionList`)

### Domain Trust ve CVE'ler (`Trust-CVE`)
- [Trust-Attacks.md](./Trust-CVE/Trust-Attacks.md) — Domain ve Forest Trust keşfi ile saldırıları
- [noPAC-CVE.md](./Trust-CVE/noPAC-CVE.md) — noPAC (CVE-2021-42278 / CVE-2021-42287) ve kritik CVE'ler

### Araçlar (`Tools`)
- [BloodHound.md](./Tools/BloodHound.md) — BloodHound kurulum, veri toplama ve sorgular
- [Certipy.md](./Tools/Certipy.md) — Certipy-ad kullanım rehberi
- [CrackMapExec.md](./Tools/CrackMapExec.md) — CrackMapExec (CME) komut referansı
- [Impacket.md](./Tools/Impacket.md) — Impacket araç seti kullanım örnekleri
- [Kerbrute.md](./Tools/Kerbrute.md) — Kerbrute ile kullanıcı keşfi ve parola püskürtme
- [Mimikatz.md](./Tools/Mimikatz.md) — Mimikatz kapsamlı komut rehberi
- [NetExec.md](./Tools/NetExec.md) — NetExec (`nxc`) kapsamlı kullanım rehberi
- [PowerShell.md](./Tools/PowerShell.md) — AD sızma testi için PowerShell komutları
- [PowerView.md](./Tools/PowerView.md) — PowerView keşif ve ACL komutları
- [Responder.md](./Tools/Responder.md) — Responder saldırı rehberi
- [Rubeus.md](./Tools/Rubeus.md) — Rubeus Kerberos saldırı komutları
