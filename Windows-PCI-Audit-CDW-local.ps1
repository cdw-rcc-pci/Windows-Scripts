$resultslocation = Read-Host "Please enter the filepath to store the results of the script  (e.g. C:\Users\user1\Desktop\windows_script_output)"
# Check against the generic administrator role (language neutral).
$AdministratorRole = [Security.Principal.WindowsBuiltInRole]::Administrator

# Get the current user identity
$CurrentWindowsPrincipal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()

if (-not ($CurrentWindowsPrincipal.IsInRole($AdministratorRole))) {
    throw 'Access denied. Please run this script as an administrator.'
} else {

$hostname = $env:COMPUTERNAME + '_' + (Get-CimInstance WIN32_ComputerSystem).Domain
$filename = $hostname + '_' + (get-date -f MM-dd-yyyy)
mkdir ($resultslocation + "\" + $filename)
$ErrorActionPreference = "SilentlyContinue"
sc.exe query | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_sc_query.txt")
Get-NetTCPConnection | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_netstat_bano.txt")
Get-LocalUser | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_users.txt")
Get-LocalUser -Name "Guest" | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_user_guest.txt")
Get-LocalUser -Name "Administrator" | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_user_administrator.txt")
Get-LocalGroupMember -Group "Administrators" | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_localgroup_adminstrators.txt")
Get-SmbShare | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_share.txt")
Get-CimInstance -ClassName Win32_QuickFixEngineering | Select-Object * | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_wmic_qfe_get_all.txt")
Get-Hotfix | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_get_hotfix_all.txt")
gpresult /scope computer /r /z | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_gpresult_all.txt")
gpresult /scope computer /v | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_gpresult_set.txt")
Get-NetIPConfiguration -All -Detailed | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_ipconfig.txt")
Get-EventLog security -Newest 5 | Where-Object {$_.EventID -eq 4624} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_successful_logon.txt")
Get-EventLog security -Newest 5 | Where-Object {$_.EventID -eq 4625} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_failed_logon.txt")
Get-EventLog security -Newest 5 | Where-Object {$_.EventID -eq 4732} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_admin_action.txt")
Get-Process | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_tasklist.txt")
Get-NetFirewallProfile -All | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_firewall_profiles.txt")
Get-NetFirewallRule -All | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_firewall_rules.txt")
w32tm /dumpreg /subkey:parameters | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_w32tm_reg.txt")
net accounts | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_accounts.txt")
Get-ComputerInfo | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_systeminfo.txt")
secedit /export /cfg C:\_localsecpol.inf
Copy-Item -Path "C:\_localsecpol.inf" -Destination ($resultslocation + "\" + $filename + "\" + $filename + "_localsecpol.inf")
Remove-Item "C:\_localsecpol.inf"
Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet" -Recurse | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_current_control_set.txt")
Get-Item -Path "HKLM:\System\CurrentControlSet\Control\Lsa" | Get-ItemProperty | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_auth_crypto.txt")
Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters" -Recurse | Get-ItemProperty | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_snmp_values.txt")
Get-ChildItem -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer" -Recurse | Get-ItemProperty | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_autorun_hklm.txt")
auditpol /get /category:* | Out-file ($resultslocation + "\" + $filename + "\" + $filename + "_auditpol.txt")
Compress-Archive -Path ($resultslocation + "\" + $filename + "\*") -DestinationPath ($resultslocation + "\" + $filename + ".zip")
Remove-Item -Recurse -Force -Confirm:$false ($resultslocation + "\" + $filename)
Write-Host "Collection complete for $hostname"
$ErrorActionPreference = "Continue"
exit 0
}