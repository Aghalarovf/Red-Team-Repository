# Reconnaissance

---

## Passive Reconnaissance

### Whois Domain / IP
```powershell
whois target.com
whois 10.10.10.10
```

### Whois History
```powershell
https://www.bigdomaindata.com/whois-history/
```

### ASN / Owner
```powershell
dig +short target.com
whois -h whois.cymru.com "10.10.10.10"
curl -s https://ipinfo.io/10.10.10.10/json
```

### Subdomain Discovery (Passive)
```powershell
# Certificate Transparency (crt.sh) və pasif mənbələr
subfinder -d target.com -silent
assetfinder --subs-only target.com
amass enum -passive -d target.com
```

### Archive & Passive URL Discovery
```powershell
# Köhnə və indekslənmiş URL-lərin toplanması
waybackurls target.com > wayback.txt
gau target.com > gau.txt
waymore -i target.com -mode U
```

### Google Dorks
- `site:target.com` — bütün indekslənmiş səhifələr
- `site:target.com filetype:pdf` — sənədlər, hesabatlar
- `site:target.com filetype:xls OR xlsx` — spreadsheetlər
- `site:target.com filetype:sql` — database faylları
- `site:target.com filetype:log` — log faylları
- `site:target.com inurl:admin` — admin panelləri
- `site:target.com inurl:login` — login səhifələri
- `site:target.com inurl:config` — konfiqurasiya faylları
- `site:target.com intext:"password"` — credential sızması
- `site:target.com intext:"api_key" OR "secret_key"` — API açarları
- `"target.com" inurl:pastebin` — pastebinə sızmış məlumat
- `"@target.com" filetype:xls` — email siyahıları

### Technology Fingerprint (Passive)
- `https://builtwith.com/target.com`

### Email Harvesting & OSINT
- `theHarvester -d target.com -b all` — email, subdomain, host
- `Hunter.io` — email format və əməkdaş emailləri
- GitHub: `org:targetcompany` — şirkətin repo-ları
- GitHub search: `"target.com" password` — açıq qalmış məlumatlar
- Pastebin, Ghostbin, Hastebin — sızmış data axtarışı

### Cloud & Storage Asset Discovery
```powershell
# Bulud yaddaş resurslarının (S3, Azure Blob, GCP Storage) konfiqurasiya yoxlaması
# Alətlər: cloud_enum, s3scanner
cloud_enum -k target
```

---

## Active Reconnaissance

### DNS Enumeration
```powershell
# Standart DNS qeydlərinin yoxlanması (A, AAAA, MX, TXT, CNAME, NS, SOA)
dig target.com ANY +noall +answer
dig target.com MX +short
dig target.com TXT +short       # SPF, DMARC, 3-cü tərəf domain doğrulama qeydləri
dig -x 10.10.10.10 +short       # Reverse DNS (PTR)
```

### Zone Transfer (AXFR / IXFR)
```powershell
dig NS +short target.com
dig @ns1.target.com target.com AXFR

dig SOA +short target.com
dig @ns1.target.com IXFR=2026090300 target.com

dnsrecon -d target.com
```

### Subdomain Resolution & Live Verification
```powershell
# Toplanmış subdomain-lərin aktiv DNS yoxlaması
dnsx -l subdomains.txt -a -cname -resp
```

### Technology Fingerprint (Active)
```powershell
whatweb target.com
curl -I https://target.com      # HTTP başlıqları: Server, X-Powered-By
```
- Cookie adları: `PHPSESSID` (PHP), `JSESSIONID` (Java), `ASP.NET_SessionId` (ASP.NET)
- JavaScript faylları: framework (React / Vue / Angular) və versiya məlumatları

### SSL / TLS Analyze
```powershell
testssl.sh target.com
```
