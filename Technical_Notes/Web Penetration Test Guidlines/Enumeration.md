# Enumeration

---

## Passive Enumeration

### Archive & JS Endpoint Extraction
```powershell
# Arxivlənmiş JS fayllarının toplanması
waybackurls target.com | grep "\.js"
```
- `LinkFinder` ilə JS fayllarından endpoint-lərin çıxarılması
- `waybackurls`, `gau`, `waymore` çıxışlarından köhnə endpoint və parametrlərin analizi

### Client-Side & Source Map Analysis
- Source map faylları: `.js.map` — orijinal frontend kod strukturu
- SPA route-ları: React / Vue / Angular router konfiqurasiyalarından gizli səhifə yolları
- Client-side yaddaş: `localStorage`, `sessionStorage`, `IndexedDB` və `window` obyekti
- Konsol xəta mesajları: path, stack trace və daxili konfiqurasiya məlumatları

### Client-Side Secret Analysis
```powershell
# Yüklənmiş JS fayllarında hardcode olunmuş açar və konfiqurasiya yoxlaması
# Alətlər: SecretFinder, mantra, trufflehog
trufflehog filesystem ./js_files/
```

### Standard Web Metadata Files
- `/robots.txt` — gizlədilməyə çalışılan path-lər
- `/sitemap.xml` — indekslənmiş URL-lər
- `/.well-known/` — `security.txt`, `openid-configuration`
- `/security.txt` — responsible disclosure kontaktı
- `/crossdomain.xml`, `/clientaccesspolicy.xml` — policy faylları

---

## Active Enumeration

### WAF Detection
```powershell
# WAF və CDN təyini
wafw00f https://target.com
wafw00f -a https://target.com
```

### Port & Service Scan
```powershell
# Açıq portların və web servislərinin (80, 443, 8080, 8443, 3000, 8000, 9000) yoxlanması
naabu -host target.com -top-ports 1000
nmap -sV -sC -p 80,443,8080,8443,8000,3000 target.com
```

### Virtual Host (VHost) Discovery
```powershell
# Eyni IP üzərindəki virtual hostların Host başlığı ilə yoxlanması
ffuf -u http://target.com -H "Host: FUZZ.target.com" -w wordlist.txt -fs <size>
```

### Sensitive Files & API Paths Check
- `/.git/` — açıq repository konfiqurasiyası
- `/.env` — environment variables
- `/backup/`, `/bak/`, `/old/` — köhnə və ehtiyat fayllar
- `/.DS_Store` — metadata və path məlumatı
- `/api/`, `/graphql`, `/swagger.json`, `/openapi.json` — API endpoint və sənədləri

### Directory, File & Extension Fuzzing
```powershell
# Qovluq, fayl və uzantı (.php, .bak, .old, .zip, .json) kəşfi
ffuf -u https://target.com/FUZZ -w wordlist.txt -e .php,.bak,.old,.zip,.json -mc 200,301,302,403
feroxbuster -u https://target.com -w wordlist.txt -x php,bak,old,json
```

### Crawling & Spidering
```powershell
# Tətbiq daxilindəki bütün URL və endpoint-lərin xəritələnməsi (unauthenticated + authenticated)
katana -u https://target.com -jc -d 3
gospider -s https://target.com -c 10 -d 3
# Burp Suite Proxy / Spider ilə oturum açılmış (authenticated) səhifələrin yığılması
```

### Parameter Discovery
```powershell
# GET / POST / JSON sorğularında görünməyən parametrlərin müəyyənləşdirilməsi
arjun -u https://target.com/endpoint
paramspider -d target.com
x8 -u "https://target.com/endpoint" -w params.txt
```

### Authentication, Session & Role Mapping
- **Auth axınları:** Login, Register, Password Reset, MFA, OAuth/SSO axınlarının xəritələnməsi
- **Hesab yoxlaması:** Login / Reset / Register cavab mesajları və cavab müddəti fərqlərinin analizi
- **Session strukturu:** Cookie bayraqları (`HttpOnly`, `Secure`, `SameSite`), JWT header/payload/expiration yoxlaması, logout sonrası token etibarlılığı
- **Rol və icazə matrisi:** Guest, User, Admin və digər rollar üzrə əlçatan endpoint-lərin müqayisəsi

### WebSocket Enumeration
- `ws://` və `wss://` endpoint-lərinin, handshake başlıqlarının və mesaj formatlarının müəyyənləşdirilməsi
