# BloodHound Kurulumu

```
cd /opt
sudo mkdir bloodhound
cd bloodhound

sudo apt update
sudo apt install docker.io docker-compose -y

sudo usermod -aG docker $USER
newgrp docker

curl -L https://ghst.ly/getbhce > docker-compose.yml

docker-compose pull && docker-compose up -d

http://localhost:8080/ui/login

bloodhound-python -u USER -p PASS -d domain.local -ns DC_IP -c All
bloodhound-python -u USER -hashes LMHASH:NTHASH -d domain.local -ns DC_IP -c All
SharpHound.exe -c All
```

# BloodHound Kopya Kağıdı

> BloodHound, Active Directory içindeki gizli ilişkileri ortaya çıkarmak için graf teorisini kullanır.
> **SharpHound** (C#) veya **BloodHound.py** (Python) tarafından toplanan verileri işler.

---

## Veri Toplama

### RustHound-CE
```bash
rusthound-ce --domain fluffy.htb -u user -p password
```

### Kerberos ile
```bash
bloodhound-python -d rustykey.htb -u 'IT-Computer3$' -p 'Rusty88!' -c all -ns 10.129.232.127 -k
```

### BloodyAD
```bash
python3 bloodyAD -u user -p password -d domain.local --host 10.10.10.10 add groupMember 'service accounts' user
python3 /home/sako/Tools/bloodyAD/bloodyAD.py --host 10.129.232.167 -d tombwatcher.htb -u SAM -p 'SakoCyberDark2026!' set owner 
```

### SharpHound (Windows)
```powershell
# Her şeyi topla
.\SharpHound.exe -c All

# Tümü + GPO yerel grup eşlemesi
.\SharpHound.exe -c All,GPOLocalGroup

# Gizli mod (daha yavaş, daha az gürültülü)
.\SharpHound.exe -c All --Stealth

# Belirli bir domain'i hedefle
.\SharpHound.exe -c All --Domain target.local

# DC belirt
.\SharpHound.exe -c All --DomainController dc01.domain.local

# Özel çıktı yolu ve ön ek
.\SharpHound.exe -c All --OutputDirectory C:\temp\ --OutputPrefix "lab"

# Döngüsel toplama (her N dakikada bir tekrarla)
.\SharpHound.exe -c All --Loop --LoopDuration 02:00:00 --LoopInterval 00:05:00

# Alternatif kimlik bilgileri kullan
.\SharpHound.exe -c All --LdapUsername user --LdapPassword pass
```

### BloodHound.py (Linux / Uzaktan)
```bash
# Kurulum
pip install bloodhound

# Tüm verileri uzaktan topla
bloodhound-python -u user -p 'password' -d domain.local -ns 192.168.1.1 -c All

# NTLM hash ile
bloodhound-python -u user --hashes :ntlmhash -d domain.local -ns 192.168.1.1 -c All

# Kerberos kimlik doğrulaması (ccache gerekir)
export KRB5CCNAME=user.ccache
bloodhound-python -u user -k --no-pass -d domain.local -ns 192.168.1.1 -c All

# Yalnızca oturumları topla (gizli)
bloodhound-python -u user -p 'password' -d domain.local -ns 192.168.1.1 -c Session

# Çıktıyı belirli bir dizine kaydet
bloodhound-python -u user -p 'password' -d domain.local -ns 192.168.1.1 -c All --zip -o /tmp/bh/
```

### Toplama Yöntemleri
| Yöntem | Ne toplar |
|--------|-----------------|
| `Default` | Oturumlar, Yerel Yöneticiler, Güven İlişkileri |
| `All` | Aşağıdakilerin tamamı |
| `DCOnly` | Kullanıcılar, Gruplar, Bilgisayarlar, Güven İlişkileri, ACL'ler (ajan gerektirmez) |
| `Session` | Makine başına oturum açmış kullanıcılar |
| `LocalAdmin` | Yerel yönetici üyelikleri |
| `DCOM` | DCOM hakları |
| `RDP` | RDP erişim hakları |
| `PSRemote` | WinRM erişim hakları |
| `Trusts` | Domain/forest güven ilişkileri |
| `ACL` | Erişim Kontrol Listeleri (ACL) |
| `ObjectProps` | Nesne özellik ayrıntıları |
| `Container` | OU/kapsayıcı yapısı |
| `GPOLocalGroup` | GPO ile uygulanan yerel grup üyelikleri |

---

## BloodHound'u Başlatma

```bash
# Önce Neo4j'yi başlat
sudo neo4j start
# veya
sudo neo4j console

# BloodHound arayüzünü (GUI) başlat
bloodhound &

# Varsayılan Neo4j kimlik bilgileri (ilk girişte değiştirin)
# URL:  http://localhost:7474
# Kullanıcı: neo4j
# Parola: neo4j
```

### Veri Yükleme
1. BloodHound GUI arayüzünü açın
2. Sağ üstteki **Upload Data** seçeneğine tıklayın
3. SharpHound çıktısından `.zip` veya tekil `.json` dosyalarını seçin
4. Verilerin işlenmesinin tamamlanmasını bekleyin

---

## Hazır Sorgular (GUI)

**Analysis** sekmesinden erişin → bir sorgu seçin.

### Domain Bilgileri
```
Find all Domain Admins
Find Shortest Paths to Domain Admins
Find Principals with DCSync Rights
List all Kerberoastable Accounts
Find AS-REP Roastable Users
Find all unconstrained delegation systems
```

### Saldırı Yolları
```
Shortest Paths to Domain Admins
Shortest Paths to High Value Targets
Shortest Paths from Kerberoastable Users
Shortest Paths from AS-REP Roastable Users
Shortest Paths to Domain Admins from Owned Principals
```

### Tehlikeli İzinler
```
Find Principals with DCSync Rights
Find all Paths from Domain Users to High Value Targets
Transitive Object Control
```

---

## Cypher Sorguları (Ham / Raw)

BloodHound'un alt kısmındaki **Raw Query** çubuğunda çalıştırın.

### Domain ve Ortam
```cypher
// Tüm domain'ler
MATCH (d:Domain) RETURN d.name

// Tüm DC'ler
MATCH (c:Computer {unconstraineddelegation:true})-[:MemberOf*1..]->(g:Group) 
WHERE g.name =~ "(?i)domain controllers.*" 
RETURN c.name

// Tüm nesneleri say
MATCH (n) RETURN labels(n), count(n)
```

### Yüksek Değerli Hedefler
```cypher
// Tüm Domain Admin'leri bul
MATCH (u:User)-[:MemberOf*1..]->(g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}) 
RETURN u.name

// Yüksek değerli grupların tüm üyelerini bul
MATCH (u)-[:MemberOf*1..]->(g:Group) 
WHERE g.highvalue = true 
RETURN u.name, g.name

// Tüm yüksek değerli hedefleri bul
MATCH (n {highvalue:true}) RETURN n.name, labels(n)
```

### Kerberos Saldırıları
```cypher
// Kerberoast yapılabilir hesaplar
MATCH (u:User {hasspn:true}) 
RETURN u.name, u.serviceprincipalnames

// DA yoluna sahip Kerberoast yapılabilir hesaplar
MATCH (u:User {hasspn:true}), (g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}),
p=shortestPath((u)-[*1..]->(g)) 
RETURN p

// AS-REP roast yapılabilir kullanıcılar
MATCH (u:User {dontreqpreauth:true}) 
RETURN u.name

// DA yoluna sahip AS-REP roast yapılabilir kullanıcılar
MATCH (u:User {dontreqpreauth:true}), (g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}),
p=shortestPath((u)-[*1..]->(g)) 
RETURN p
```

### Delegasyon
```cypher
// Kısıtlamasız delegasyon (bilgisayarlar)
MATCH (c:Computer {unconstraineddelegation:true}) 
RETURN c.name, c.operatingsystem

// Kısıtlamasız delegasyon (kullanıcılar)
MATCH (u:User {unconstraineddelegation:true}) 
RETURN u.name

// Kısıtlı delegasyon
MATCH (c:Computer) 
WHERE c.allowedtodelegate IS NOT NULL 
RETURN c.name, c.allowedtodelegate

// RBCD — kaynak tabanlı kısıtlı delegasyon
MATCH p=(u)-[:AllowedToAct]->(c:Computer) 
RETURN u.name, c.name
```

### ACL / İzin İstismarı
```cypher
// DCSync hakları
MATCH p=(u)-[:DCSync|GetChanges|GetChangesAll]->(d:Domain) 
RETURN u.name, d.name

// Herhangi bir nesne üzerinde GenericAll
MATCH p=(u)-[:GenericAll]->(n) 
RETURN u.name, n.name, labels(n)

// Kullanıcılar üzerinde GenericWrite
MATCH p=(u)-[:GenericWrite]->(v:User) 
RETURN u.name, v.name

// Yüksek değerli hedefler üzerinde WriteOwner
MATCH p=(u)-[:WriteOwner]->(n {highvalue:true}) 
RETURN u.name, n.name

// ForceChangePassword
MATCH p=(u)-[:ForceChangePassword]->(v:User) 
RETURN u.name, v.name

// Gruplara AddMember yetkisi
MATCH p=(u)-[:AddMember]->(g:Group) 
RETURN u.name, g.name

// Domain üzerinde WriteDACL
MATCH p=(u)-[:WriteDacl]->(d:Domain) 
RETURN u.name

// DA'ya giden tüm ACL yolları
MATCH p=shortestPath((u:User)-[:GenericAll|GenericWrite|WriteOwner|WriteDacl|AddMember*1..]->(g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"})) 
RETURN p
```

### Oturum ve Erişim
```cypher
// DA'lar nerede oturum açmış?
MATCH (u:User)-[:MemberOf*1..]->(g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}),
(u)-[:HasSession]->(c:Computer) 
RETURN u.name, c.name

// Bir kullanıcının tüm yerel yönetici hakları
MATCH (u:User {name:"JDOE@DOMAIN.LOCAL"})-[:AdminTo]->(c:Computer) 
RETURN c.name

// Herhangi bir yerde yerel yönetici olan tüm kullanıcılar
MATCH (u:User)-[:AdminTo]->(c:Computer) 
RETURN u.name, count(c) ORDER BY count(c) DESC

// En fazla yerel yöneticiye sahip bilgisayarlar
MATCH (u)-[:AdminTo]->(c:Computer) 
RETURN c.name, count(u) ORDER BY count(u) DESC LIMIT 10
```

### En Kısa Yollar
```cypher
// Ele geçirilmiş (owned) kullanıcıdan DA'ya en kısa yol
MATCH (u:User {name:"JDOE@DOMAIN.LOCAL"}), (g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}),
p=shortestPath((u)-[*1..]->(g)) 
RETURN p

// DA'ya giden tüm en kısa yollar
MATCH (u:User), (g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}),
p=shortestPath((u)-[*1..]->(g)) 
RETURN p

// İki belirli düğüm arasındaki en kısa yol
MATCH (a {name:"JDOE@DOMAIN.LOCAL"}), (b {name:"DC01.DOMAIN.LOCAL"}),
p=shortestPath((a)-[*1..]->(b)) 
RETURN p

// Ele geçirilmiş (owned) düğümlerden geçen yollar
MATCH (o {owned:true}), (g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}),
p=shortestPath((o)-[*1..]->(g)) 
RETURN p
```

### Güven İlişkileri (Trusts)
```cypher
// Tüm domain güven ilişkileri
MATCH p=(d:Domain)-[:TrustedBy|Trusts]->(n) RETURN p

// Çift yönlü güven ilişkileri
MATCH p=(d:Domain)-[:TrustedBy]->(n:Domain)-[:TrustedBy]->(d) RETURN p

// Güven sınırları ötesindeki yollar
MATCH p=shortestPath((u:User)-[*1..]->(d:Domain {name:"TARGET.LOCAL"})) 
WHERE u.domain <> "TARGET.LOCAL" 
RETURN p
```

### LAPS
```cypher
// LAPS etkin bilgisayarlar
MATCH (c:Computer {haslaps:true}) RETURN c.name

// LAPS parolalarını kimler okuyabilir?
MATCH p=(u)-[:ReadLAPSPassword]->(c:Computer) 
RETURN u.name, c.name

// LAPS okuma yetkisiyle en kısa yol
MATCH (u)-[:ReadLAPSPassword]->(c:Computer),
(g:Group {name:"DOMAIN ADMINS@DOMAIN.LOCAL"}),
p=shortestPath((c)-[*1..]->(g)) 
RETURN p
```

### GPO
```cypher
// İlginç izinlere sahip GPO'lar
MATCH p=(u)-[:GenericAll|GenericWrite|Owns|WriteDacl|WriteOwner]->(g:GPO) 
RETURN u.name, g.name

// Tüm GPO bağlantıları
MATCH p=(g:GPO)-[:GPLink]->(o) 
RETURN g.name, o.name, labels(o)
```

---

## Düğümleri Owned / High Value Olarak İşaretleme

### GUI Üzerinden
- Bir düğüme sağ tıklayın → **Mark as Owned** (kafatası simgesi ekler)
- Bir düğüme sağ tıklayın → **Mark as High Value** (hedef simgesi ekler)

### Cypher ile
```cypher
// Bir kullanıcıyı owned olarak işaretle
MATCH (u:User {name:"JDOE@DOMAIN.LOCAL"}) SET u.owned = true

// Birden fazla kullanıcıyı owned olarak işaretle
MATCH (u:User) WHERE u.name IN ["USER1@DOMAIN.LOCAL","USER2@DOMAIN.LOCAL"] 
SET u.owned = true

// Bir bilgisayarı owned olarak işaretle
MATCH (c:Computer {name:"WS01.DOMAIN.LOCAL"}) SET c.owned = true

// Bir grubu high value olarak işaretle
MATCH (g:Group {name:"IT ADMINS@DOMAIN.LOCAL"}) SET g.highvalue = true

// Owned işaretini temizle
MATCH (n {owned:true}) SET n.owned = false
```

---

## Veritabanı Yönetimi

```cypher
// Düğümleri türüne göre say
MATCH (n) RETURN labels(n), count(n) ORDER BY count(n) DESC

// İlişkileri türüne göre say
MATCH ()-[r]->() RETURN type(r), count(r) ORDER BY count(r) DESC

// Tüm verileri sil (veritabanını sıfırla)
MATCH (n) DETACH DELETE n

// Belirli bir domain verisini sil
MATCH (n {domain:"DOMAIN.LOCAL"}) DETACH DELETE n

// Hiç ilişkisi olmayan düğümleri (yetim/orphan) bul
MATCH (n) WHERE NOT (n)-[]-() RETURN n.name, labels(n)
```

---

## BloodHound CE (Community Edition)

```bash
# Docker ile çalıştır
curl -L https://ghst.ly/getbhce | docker compose -f - up

# Varsayılan giriş
# URL:  http://localhost:8080
# Kullanıcı: admin
# Parola: (ilk çalıştırmada docker çıktısında gösterilir)

# CLI üzerinden yükleme (bhce)
bhce upload -u admin -p 'password' --url http://localhost:8080 *.json
```

---

## İpuçları ve OPSEC

| İpucu | Ayrıntı |
|-----|--------|
| Önce `DCOnly` kullanın | Yalnızca DC'yi sorgular — makinelere yatay bağlantı yapmaz |
| Üretim ortamında `Session` toplamaktan kaçının | Her bilgisayara bağlanmayı gerektirir |
| `--Stealth` kullanın | AV/EDR tetikleme olasılığı yüksek sistemleri atlar |
| Mesai dışı saatlerde `--Loop` kullanın | Daha az gürültüyle daha fazla oturum verisi yakalar |
| Owned düğümlerle birleştirin | Sonraki sıçrama yollarını bulmak için ele geçirilen hesapları işaretleyin |
| `enabled=true` ile filtreleyin | Devre dışı hesapları saldırı yollarından çıkarır |
| `allShortestPaths` yerine `shortestPath` kullanın | Büyük ortamlarda daha hızlıdır |

---

## Faydalı Kenar Türleri (İlişkiler)

| Kenar (Edge) | Anlamı |
|------|---------|
| `MemberOf` | Kullanıcı/Bilgisayar bir grubun üyesidir |
| `AdminTo` | Yerel yönetici haklarına sahiptir |
| `HasSession` | Kullanıcının bilgisayarda aktif oturumu vardır |
| `GenericAll` | Nesne üzerinde tam kontrol |
| `GenericWrite` | Rastgele öznitelik (attribute) yazabilir |
| `WriteOwner` | Nesnenin sahibini değiştirebilir |
| `WriteDacl` | Nesnenin ACL yapısını değiştirebilir |
| `ForceChangePassword` | Parola sıfırlayabilir |
| `AddMember` | Bir gruba üye ekleyebilir |
| `DCSync` | Domain gizli verilerini çoğaltabilir (replicate) |
| `AllowedToDelegate` | Kısıtlı delegasyon |
| `AllowedToAct` | Kaynak tabanlı kısıtlı delegasyon (RBCD) |
| `ReadLAPSPassword` | LAPS yerel yönetici parolasını okuyabilir |
| `GPLink` | GPO bir OU/Site'a bağlıdır |
| `TrustedBy` | Domain güven ilişkisi yönü |
| `Owns` | Nesnenin sahibidir |
| `GetChanges` / `GetChangesAll` | DCSync ile ilgili genişletilmiş haklar |
