# Reconnaissance

## Whois Domain/IP
```powershell
whois target.com
whois 10.10.10.10
```

## ASN / Owner
```powershell
dig +short hackthebox.com

whois -h whois.cymru.com "109.176.239.69"

curl -s https://ipinfo.io/109.176.239.69/json
```

## Zone Transfer AXFR/IXFR
```powershell
dig NS +short target.com
dig @ns1.target.com target.com AXFR

dig SOA +short target.com --> 2026090301
dig @ns1.target.com IXFR=2026090300 target.com

dnsrecon -d target.com
```

## DNS Enumeration
```powershell
# Standart DNS qeydlərinin yoxlanması (A, AAAA, MX, TXT, CNAME, NS, SOA)
dig target.com ANY +noall +answer
dig target.com MX +short
dig target.com TXT +short       # SPF, DMARC, 3-cü tərəf domain doğrulama qeydləri
dig -x 10.10.10.10 +short       # Reverse DNS (PTR)
```

## Subdomain Discovery
```powershell
# Pasif mənbələr: Certificate Transparency (crt.sh), subfinder, amass, assetfinder
subfinder -d target.com -silent
assetfinder --subs-only target.com
amass enum -passive -d target.com

# Aktiv DNS yoxlaması və canlı hostların filtrlənməsi
dnsx -l subdomains.txt -a -cname -resp
```

## Archive & Passive URL Discovery
```powershell
# Köhnə və indekslənmiş URL-lərin toplanması
waybackurls target.com > wayback.txt
gau target.com > gau.txt
waymore -i target.com -mode U
```

## Cloud & Storage Asset Discovery
```powershell
# Bulud yaddaş resurslarının (S3, Azure Blob, GCP Storage) konfiqurasiya yoxlaması
# Alətlər: cloud_enum, s3scanner
cloud_enum -k target
```

## Whois History
```powershell
https://www.bigdomaindata.com/whois-history/
```

## Dorks
```powershell
39. site:target.com — bütün indekslənmiş səhifələr
40. site:target.com filetype:pdf — sənədlər, hesabatlar
41. site:target.com filetype:xls OR xlsx — spreadsheetlər
42. site:target.com filetype:sql — database dump?
43. site:target.com filetype:log — log faylları
44. site:target.com inurl:admin — admin panelləri
45. site:target.com inurl:login — login səhifələri
46. site:target.com inurl:config — konfiqurasiya faylları
47. site:target.com intext:"password" — credential sızması
48. site:target.com intext:"api_key" OR "secret_key" — API açarları
49. "target.com" inurl:pastebin — pastebinə sızmış məlumat
50. "@target.com" filetype:xls — email siyahıları
```

## Technology Fingerprint
```powershell
whatweb target.com

curl -I target.com — HTTP başlıqları, Server, X-Powered-By

Cookie adları — PHPSESSID=PHP, JSESSIONID=Java, ASP.NET_SessionId=ASP

JavaScript faylları — framework (React/Vue/Angular), version

https://builtwith.com/baku.tv
```

## SSL / TLS Analyze
```powershell
testssl.sh target.com
```

## Web Content
```powershell
75. robots.txt — gizlədilməyə çalışılan path-lər
76. sitemap.xml — bütün indekslənmiş URL-lər
77. /.well-known/ — security.txt, openid-configuration
78. /security.txt — responsible disclosure kontaktı
79. /.git/ açıqdırmı? — source code sızması!
80. /.env açıqdırmı? — environment variables, credentials!
81. /backup/, /bak/, /old/ — köhnə fayllar
82. /.DS_Store — Mac metadata, path disclosure
83. /crossdomain.xml, /clientaccesspolicy.xml — Flash policy
84. /api/, /graphql, /swagger.json — API endpoints
```

## Javascript & Frontend
```powershell
Bütün JS fayllarını yığ: waybackurls target.com | grep "\.js"

LinkFinder ilə JS-dən endpoint-lər çıxart

Source map faylları: .js.map — original source code açılır!

Console-da error mesajları — path, stack, internal info
```

## Email harvesting
```powershell
theHarvester -d target.com -b all — email, subdomain, host
Hunter.io — email format və əməkdaş emailləri
GitHub — org:targetcompany — şirkətin repo-ları
GitHub search: "target.com" password — sızmış credential
Pastebin, Ghostbin, Hastebin — sızmış data axtarışı

```

# Enumeration

## WAF Detection
```powershell
# WAF və CDN təyini
wafw00f https://target.com
wafw00f -a https://target.com
```

## Port & Service Scan
```powershell
# Açıq portların və web servislərinin (80, 443, 8080, 8443, 3000, 8000, 9000) yoxlanması
naabu -host target.com -top-ports 1000
nmap -sV -sC -p 80,443,8080,8443,8000,3000 target.com
```

## Virtual Host (VHost) Discovery
```powershell
# Eyni IP üzərindəki virtual hostların Host başlığı ilə yoxlanması
ffuf -u http://target.com -H "Host: FUZZ.target.com" -w wordlist.txt -fs <size>
```

## Directory, File & Extension Fuzzing
```powershell
# Qovluq, fayl və uzantı (.php, .bak, .old, .zip, .json) kəşfi
ffuf -u https://target.com/FUZZ -w wordlist.txt -e .php,.bak,.old,.zip,.json -mc 200,301,302,403
feroxbuster -u https://target.com -w wordlist.txt -x php,bak,old,json
```


## Crawling & Spidering
```powershell
# Tətbiq daxilindəki bütün URL və endpoint-lərin xəritələnməsi (unauthenticated + authenticated)
katana -u https://target.com -jc -d 3
gospider -s https://target.com -c 10 -d 3
# Burp Suite Proxy / Spider ilə oturum açılmış (authenticated) səhifələrin yığılması
```

## Parameter Discovery
```powershell
# GET / POST / JSON sorğularında görünməyən parametrlərin müəyyənləşdirilməsi
arjun -u https://target.com/endpoint
paramspider -d target.com
x8 -u "https://target.com/endpoint" -w params.txt
```

## Authentication, Session & Role Mapping
- **Auth axınları:** Login, Register, Password Reset, MFA, OAuth/SSO axınlarının xəritələnməsi
- **Hesab yoxlaması:** Login / Reset / Register cavab mesajları və cavab müddəti fərqlərinin analizi
- **Session strukturu:** Cookie bayraqları (`HttpOnly`, `Secure`, `SameSite`), JWT header/payload/expiration yoxlaması, logout sonrası token etibarlılığı
- **Rol və icazə matrisi:** Guest, User, Admin və digər rollar üzrə əlçatan endpoint-lərin müqayisəsi

## Client-Side & Secret Analysis
```powershell
# JS fayllarından endpoint, konfiqurasiya və hardcode olunmuş açarların yoxlanması
# Alətlər: SecretFinder, mantra, trufflehog
trufflehog filesystem ./js_files/
```
- **SPA Route-ları:** React / Vue / Angular router konfiqurasiyalarından gizli səhifə yolları
- **Client-side yaddaş:** `localStorage`, `sessionStorage`, `IndexedDB` və `window` obyektində saxlanan məlumatlar
- **WebSocket:** `ws://` və `wss://` endpoint-lərinin müəyyənləşdirilməsi
