# 02 — Active Directory domain (DC01 + WS01)

## DC01 — promote to a domain controller
1. Set a static IP `10.10.10.10/24`, gateway `10.10.10.40` (SENSOR01), DNS `127.0.0.1`.
2. `Install-WindowsFeature AD-Domain-Services -IncludeManagementTools`
3. Promote:
   ```powershell
   Install-ADDSForest -DomainName "lab.local" -InstallDns -Force
   ```
4. After reboot, create an OU and a few users:
   ```powershell
   New-ADOrganizationalUnit -Name "Lab" -Path "DC=lab,DC=local"
   1..5 | % { New-ADUser -Name "user$_" -SamAccountName "user$_" `
     -AccountPassword (ConvertTo-SecureString "Passw0rd!$_" -AsPlainText -Force) `
     -Enabled $true -Path "OU=Lab,DC=lab,DC=local" }
   ```

## Deliberately weak configuration (so there is something to detect)
- One service account with a weak password + an SPN (Kerberoasting target).
- A GPO that allows PowerShell without Constrained Language Mode.
- Local admin on WS01 shared across the domain (lateral movement).
Document each weakness — an interviewer will ask *why* it is there.

## WS01 — join the domain
1. Static IP `10.10.10.20/24`, gateway `10.10.10.40`, DNS `10.10.10.10` (DC01).
2. `Add-Computer -DomainName lab.local -Credential lab\Administrator -Restart`
3. Log in as a domain user to confirm.

Next: `docs/03` (telemetry) before you attack anything.
