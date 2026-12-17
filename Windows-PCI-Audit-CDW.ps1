$listofsystems = Read-host "Please input the full path of the file containing the list of systems to run this script on"
$resultslocation = Read-Host "Please enter the filepath to store the results of the script  (e.g. C:\Users\user1\Desktop\windows_script_output)"
$remoteuser = Read-Host "Please enter the username to log into the remote host"

foreach ($line in Get-Content $listofsystems){
Invoke-Command -Session $session -Command {function Test-AdministratorRole
    {
        [CmdletBinding()]
        param ()

        # Check against the generic administrator role (language neutral).
        $AdministratorRole = [Security.Principal.WindowsBuiltInRole]::Administrator

        # Get the current user identity
        $CurrentWindowsPrincipal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()

        if (-not ($CurrentWindowsPrincipal.IsInRole($AdministratorRole))) {
            throw 'Access denied. Please run this script as an administrator.'
        } else {
            return
        }
    }
}

$remotehost = Read-Host "Please enter the IP address or hostname of the desired remote host to run this script on"
$session = New-PSSession -ComputerName $remotehost -Credential $remoteuser
$hostname = Invoke-Command -Session $session -Command {$env:COMPUTERNAME + '_' + (gwmi WIN32_ComputerSystem).Domain}
$filename = $hostname + '_' + (get-date -f MM-dd-yyyy)
mkdir ($resultslocation + "\" + $filename)
$ErrorActionPreference = "SilentlyContinue"
Invoke-Command -Session $session -Command {Get-Service | Where-Object {$_.Status -eq "Running"}} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_sc_query.txt")
Invoke-Command -Session $session -Command {Get-NetTCPConnection} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_netstat_bano.txt")
Invoke-Command -Session $session -Command {Get-LocalUser} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_users.txt")
Invoke-Command -Session $session -Command {Get-LocalUser -Name "guest"} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_user_guest.txt")
Invoke-Command -Session $session -Command {Get-LocalUser "administrator"} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_user_administrator.txt")
Invoke-Command -Session $session -Command {Get-LocalGroupMember -Group "administrators"} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_localgroup_adminstrators.txt")
Invoke-Command -Session $session -Command {Get-SmbShare} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_share.txt")
Invoke-Command -Session $session -Command {Get-CimInstance -ClassName Win32_QuickFixEngineering | Select-Object * } | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_wmic_qfe_get_all.txt")
Invoke-Command -Session $session -Command {Get-Hotfix} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_get_hotfix_all.txt")
Invoke-Command -Session $session -Command {gpresult /scope computer /r /z} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_gpresult_all.txt")
Invoke-Command -Session $session -Command {gpresult /scope computer /v} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_gpresult_set.txt")
Invoke-Command -Session $session -Command {Get-NetIPConfiguration -All -Detailed} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_ipconfig.txt")
Invoke-Command -Session $session -Command {Get-EventLog security | Where-Object {$_.EventID -eq 4624}} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_successful_logon.txt")
Invoke-Command -Session $session -Command {Get-EventLog security | Where-Object {$_.EventID -eq 4625}} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_failed_logon.txt")
Invoke-Command -Session $session -Command {Get-EventLog security | Where-Object {$_.EventID -eq 4732}} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_admin_action.txt")
Invoke-Command -Session $session -Command {Get-Process} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_tasklist.txt")
Invoke-Command -Session $session -Command {Get-NetFirewallProfile -All} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_firewall_profiles.txt")
Invoke-Command -Session $session -Command {Get-NetFirewallRule -All} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_firewall_rules.txt")
Invoke-Command -Session $session -Command {w32tm /dumpreg /subkey:parameters} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_w32tm_reg.txt")
Invoke-Command -Session $session -Command {net accounts} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_net_accounts.txt")
Invoke-Command -Session $session -Command {Get-ComputerInfo} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_systeminfo.txt")
Invoke-Command -Session $session -Command {secedit /export /cfg C:\_localsecpol.inf}
Copy-Item -FromSession $session C:\_localsecpol.inf -Destination ($resultslocation + "\" + $filename + "\" + $filename + "_localsecpol.inf")
Invoke-Command -Session $session -Command {Remove-Item C:\_localsecpol.inf}
Invoke-Command -Session $session -Command {Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet"} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_current_control_set.txt")
Invoke-Command -Session $session -Command {Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Control\LSA"} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_auth_crypto.txt")
Invoke-Command -Session $session -Command {Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters"} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_snmp_values.txt")
Invoke-Command -Session $session -Command {Get-ChildItem -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer"} | Out-File -FilePath ($resultslocation + "\" + $filename + "\" + $filename + "_autorun_hklm.txt")
Invoke-Command -Session $session -Command {auditpol /get /category:*} | Out-file ($resultslocation + "\" + $filename + "\" + $filename + "_auditpol.txt")
$ErrorActionPreference = "Continue"
Compress-Archive -Path ($resultslocation + "\" + $filename) -DestinationPath ($resultslocation + "\" + $filename)
Remove-Item -Recurse -Force -Confirm:$false ($resultslocation + "\" + $filename)
Remove-PSSession $session
Write-Host "Collection complete for $remotehost"
}

Write-Host "Collection complete for all systems"

exit 0