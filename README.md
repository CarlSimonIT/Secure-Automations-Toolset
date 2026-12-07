# Secure Automations Toolset

### Overview
**Secure Automations Toolset** (SAT) provides PowerShell 7 wrapper functions for the [Bitwarden Password Manager CLI](https://bitwarden.com/help/cli/). 

### Requirements
<details>
  <summary>Bitwarden Account</summary>

  Sign up for an online Bitwarden account with a Bitwarden Vault in the [Free tier](https://bitwarden.com/go/start-free) or above. Paying for Bitwarden is not necessary. 

  Enable 2-factor authentication with your preferred authenticator app. [Authy by Twilio](https://www.authy.com/) and the [Bitwarden Authenticator](https://bitwarden.com/products/authenticator/) are available for Android and iOS. 

  [![Video-New Bitwarden Account](https://github.com/CarlSimonIT/Secure-Automations-Toolset/blob/main/Visuals/YouTube%20Thumbnail_vA%2000%20New%20Bitwarden%20Account.jpg?raw=true)](https://youtu.be/X-x_XVdrgw0)
</details>


<details>
  <summary>PowerShell 7</summary>

  Install with the code below or one of the available alternatives for installing [PowerShell 7 on Windows](https://learn.microsoft.com/en-us/powershell/scripting/install/installing-powershell-on-windows). 

  ```powershell
  Invoke-Expression "& { $(Invoke-RestMethod https://aka.ms/install-powershell.ps1) } -UseMSI"
  ```
</details>





## Start
### PowerShell 7

### Bitwarden Account
### Bitwarden Desktop Application
Download and install the [Bitwarden Desktop Application](https://bitwarden.com/download/). Authenticate with the Bitwarden account created above. 

### Bitwarden Organization
Return to the [web interface](https://vault.bitwarden.com/#/login). Define a Collection and a Project with matching names. Spin up a machine account with an access token. Open your Bitwarden Password Manager desktop app and create a new **Item**. Set the attributes of the **Item** according to the pattern below. 

| Key | Value |
| :-- | :-- |
| Name | Access token name |
| Username | Machine account name |
| Password | Access token value |

Provision your machine account with Read/Write access to your Bitwarden Projects. 

[![Video-Configure Bitwarden Organization](https://img.youtube.com/vi/0_bWK1RH2DE/0.jpg)](https://www.youtube.com/watch?v=0_bWK1RH2DE)

### Install Dependencies (Fast Option)
Import the SAT module into a PowerShell 7 session. 
```powershell
Import-Module Secure-Automations-Toolset.psm1
```

Automatically download & install the four dependencies by running this cmdlet. 
```
Unlock-BwCli
```

Supply your Bitwarden account username, password, and time-sensitive one-time password when prompted. 

### Install Dependencies (Slow Option)
<details>
  <summary>Click to Show</summary>


#### Microsoft Visual C++ 2015 - 2022 Redistributable
Bitwarden Secrets Manager CLI requires the `VCRUNTIME140.dll` file which is provided by both the x86 and x64 versions of the Microsoft Visual C++ 2015 - 2022 Redistributable. Verify the presence of either version. 
```powershell
(Get-CimInstance -ClassName 'Win32_Product').Where({($_.Name -match [regex]::Escape('Microsoft Visual C++ 2022 X64 Minimum Runtime')) -or ($_.Name -match [regex]::Escape('Microsoft Visual C++ 2022 X86 Minimum Runtime'))})
```

Install if necessary. Both versions are compatible but either version is sufficient. 
```powershell
Set-Location -Path $env:UserProfile\Downloads
# 64-bit version
Invoke-WebRequest -Uri "https://aka.ms/vs/17/release/vc_redist.x64.exe" -OutFile "vc_redist.x64.exe"
Start-Process -FilePath "vc_redist.x64.exe" -ArgumentList @("/quiet")
# 32-bit version
Invoke-WebRequest -Uri "https://aka.ms/vs/17/release/vc_redist.x86.exe" -OutFile "vc_redist.x86.exe"
Start-Process -FilePath "vc_redist.x86.exe" -ArgumentList @("/quiet")
```

#### Bitwarden Password Manager CLI
Download the Bitwarden Password Manager CLI. Expand the zip file. Relocate `bw.exe` to a path directory. 
```powershell
Invoke-WebRequest -Uri "https://vault.bitwarden.com/download/?app=cli&platform=windows" -OutFile "bw-windows.zip"
Expand-Archive -Path "bw-windows.zip"
Move-Item -Path ".\bw-windows\bw.exe" -Destination "$env:LocalAppData\Microsoft\WindowsApps"
```

#### jq
Writing to the Bitwarden Password Manager via the Bitwarden Password Manager CLI requires the jq JSON processor. Download and move to a path directory. 
```powershell
Invoke-WebRequest -Uri "https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-windows-amd64.exe" -OutFile "jq-windows-amd64.exe"
Move-Item -Path "jq-windows-amd64.exe" -Destination "$env:LocalAppData\Microsoft\WindowsApps"
```

> [!NOTE]
> Periodically visit the [releases](https://github.com/jqlang/jq/releases) page for the jq JSON processor to confirm the latest version. 

#### Bitwarden Secrets Manager CLI
Download the Bitwarden Secrets Manager CLI. Expand the zip file. Relocate `bws.exe` to a path directory. 
```powershell
Invoke-WebRequest -Uri "https://github.com/bitwarden/sdk/releases/download/bws-v1.0.0/bws-x86_64-pc-windows-msvc-1.0.0.zip" -OutFile "bws-windows.zip"
Expand-Archive -Path "bws-windows.zip"
Move-Item -Path ".\bws-windows\bws.exe" -Destination "$env:LocalAppData\Microsoft\WindowsApps"
```

> [!NOTE]
> Periodically visit the [releases](https://github.com/bitwarden/sdk-sm/releases) page for the Bitwarden Secrets Manager CLI to confirm the latest version. 
</details>

### Local Variables
Open the .psm1 file in a text editor and collapse all code blocks for a clearer view. Find the section containing variables like the AD domain NetBIOS name and the Access Token Name. Input values specific to your setup. 
