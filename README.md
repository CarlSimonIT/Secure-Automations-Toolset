# Secure Automations Toolset

### Overview
**Secure Automations Toolset** is a helper module for the generation and storage of sensitive strings in an online Bitwarden Vault and the offline Windows Credential Manager. 

### Manual Prerequisites
<details>
  <summary>Bitwarden Account</summary>

  Sign up for an online Bitwarden account with a Bitwarden Vault in the [Free tier](https://bitwarden.com/go/start-free) or above. Paying for Bitwarden is not necessary. 

  Enable 2-factor authentication with your preferred authenticator app. [Authy by Twilio](https://www.authy.com/) and the [Bitwarden Authenticator](https://bitwarden.com/products/authenticator/) are available for Android and iOS. 

  Video demonstration:  

  [![Video-New Bitwarden Account](https://github.com/CarlSimonIT/Secure-Automations-Toolset/blob/main/Visuals/YouTube%20Thumbnail_vA%2000%20New%20Bitwarden%20Account.jpg?raw=true)](https://youtu.be/X-x_XVdrgw0)
</details>

<details>
  <summary>PowerShell 7</summary>

  Install by running the Windows PowerShell line below or through one of the [alternatives](https://learn.microsoft.com/en-us/powershell/scripting/install/installing-powershell-on-windows) for installing PowerShell 7 on Windows. 

  ```powershell
  Invoke-Expression "& { $(Invoke-RestMethod https://aka.ms/install-powershell.ps1) } -UseMSI"
  ```
</details>

### Next Steps
Return to the repository that depends on the functions provided by **Secure Automations Toolset**. 