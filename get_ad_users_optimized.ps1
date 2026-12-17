<#

get_ad_info.ps1

This Windows PowerShell script is utilized to collect data from an Active Directory domain controller for a PCI audit.

Before running the script, you must perform the following steps:

 1) Open PowerShell in administrator mode (right click Windows PowerShell. Choose Run as Administrator.)

 2) Verify PowerShell's execution policy level by entering the command: get-executionpolicy
    Write down the results. Windows PowerShell's default execution policy level is Restricted.
    In order to run the script, the execution policy level must be set to Remotesigned using the following command: set-executionpolicy remotesigned
    Enter Yes when prompted.

 3) Unblock the script
    1. Save the script file on your computer.
    2. Locate the saved script file.
    3. Right-click the script file, and then click Properties.
    4. Click Unblock.

 4) Run the script from inside Administrator:Windows PowerShell

 5) If you changed the execution policy level in step 2, change it back to the original level you saved.
    To reset it to default, enter the command: set-executionpolicy Restricted
    Enter Yes when prompted.

 6) Output is located in C:\$COMPUTERNAME.$USERDNSDOMAIN_ddmmyy_hhmmss\
    Please zip and provide this file to the PCI DSS assessment project manager or upload to samportal.sunera.com   

https://msdn.microsoft.com/en-us/library/windows/desktop/ms675090(v=vs.85).aspx

Please contact cthompson@sunera.com with any questions, comments, concerns, or recommendations
#>

# Import the AD tool dependencies
Import-Module ActiveDirectory

# Create a local directory to store output
$OUTDIR = New-Item -ItemType directory ("C:\" + $Env:COMPUTERNAME + "." + $Env:USERDNSDOMAIN + "_" + (Get-Date -UFormat "%m%d%y_%H%M%S"))

# Export a list of attributes for the domain
$Domain = Get-ADDomain
$DomainOutfileString = $Domain.Name
echo ("Gathering information for " + $DomainOutfileString)
$Domain > $OUTDIR\Get-ADDomain_$DomainOutfileString.txt

# Export a list of all domain users and their attributes
$AllAccounts = Get-ADUser -Filter * -Properties *
$AllAccounts > $OUTDIR\Get-ADUser_$DomainOutfileString.txt

# User Script

# Initialize the output table for User data
$Table = @()

# Create the header row
$Record = @{
  "Name" = ""
  "Enabled" = ""
  # If TRUE, this object has been marked for deletion and cannot be instantiated. After the tombstone period has expired, it will be removed from the system.
  "isDeleted" = ""
  "Deleted" = ""
  "Distinguished Name" = ""
  "CanonicalName" = ""
  "CN" = ""
  # The logon name used to support clients and servers running earlier versions of the operating system, such as Windows NT 4.0, Windows 95, Windows 98, and LAN Manager.
  "SAM Account Name" = ""
  # This attribute contains information about every account type object. You can enumerate a list of account types or you can use the Display Information API to create a list. Because computers, normal user accounts, and trust accounts can also be enumerated as user objects, the values for these accounts must be a contiguous range. 
  "sAMAccountType" = ""
  # The list of classes from which this class is derived.
  "ObjectClass" = ""
  "ObjectCategory" = ""
  "Description" = ""
  # The distinguished name of the groups to which this object belongs.
  "MemberOf" = ""
  "LastLogonDate" = ""
  "AccountExpirationDate" = ""
  # The date when the account expires. This value represents the number of 100-nanosecond intervals since January 1, 1601 (UTC). A value of 0 or 0x7FFFFFFFFFFFFFFF (9223372036854775807) indicates that the account never expires.
  "accountExpires" = ""
  #The last time and date that an attempt to log on to this account was made with a password that is not valid.
  "LastBadPasswordAttempt" = ""
  "LockedOut" = ""
  # The date and time (UTC) that this account was locked out. This value is stored as a large integer that represents the number of 100-nanosecond intervals since January 1, 1601 (UTC). A value of zero means that the account is not currently locked out.
  "AccountLockoutTime" = ""
  # The user cannot change the password
  "CannotChangePassword" = ""
  # Indicates whether the password for the account that this attribute references has expired. True if the password has expired; otherwise, False.
  "PasswordExpired" = ""
  # True if the password expires for this account; otherwise false.
  "PasswordNeverExpires" = ""
  # The date and time that the password for this account was last changed.
  "PasswordLastSet" = ""
  # Indicates whether a password is required for the account that this attribute references. True if a password is not required; otherwise, False.
  "PasswordNotRequired" = ""
  "AllowReversiblePasswordEncryption" = ""

}

# Run Garbage Collection
[System.GC]::Collect()
$gc_count = 0

ForEach ($Account in $AllAccounts) {

  # This will run the garbage collection process every 1000 users to make sure we don't overload the system
  $gc_count++
  if ($gc_count -ge 1000)
    {
    $gc_count = 0
    [System.GC]::Collect()
    }

  echo ("`n" + $Account.Name + " is a member of: ")

  $AccountGroups = Get-ADPrincipalGroupMembership -Identity $Account

  $MemberOf = "" 
  If ($AccountGroups){
    ForEach ($AccountGroup in $AccountGroups) {
      echo ("  " + $AccountGroup)
      $MemberOf += ($AccountGroup.Name + ",")
    }
  }  
  # Create the table row
  $Record."Name" = $Account.Name
  $Record."Enabled" = $Account.Enabled
  $Record."IsDeleted" = $Account.IsDeleted
  $Record."Deleted" = $Account.Deleted
  $Record."Distinguished Name" = $Account
  $Record."CanonicalName" = $Account.CanonicalName
  $Record."CN" = $Account.CN
  $Record."SAM Account Name" = $Account.samaccountname
  $Record."ObjectClass" = $Account.ObjectClass
  $Record."ObjectCategory" = $Account.ObjectCategory
  $Record."Description" = $Account.Description
  $Record."MemberOf" = $MemberOf
  $Record."LastLogonDate" = $Account.LastLogonDate
  $Record."AccountExpirationDate" = $Account.AccountExpirationDate
  $Record."accountExpires" = $Account.accountExpires
  $Record."LastBadPasswordAttempt" = $Account.LastBadPasswordAttempt
  $Record."LockedOut" = $Account.LockedOut
  $Record."AccountLockoutTime" = $Account.AccountLockoutTime
  $Record."CannotChangePassword" = $Account.CannotChangePassword
  $Record."PasswordExpired" = $Account.PasswordExpired
  $Record."PasswordNeverExpires" = $Account.PasswordNeverExpires
  $Record."PasswordLastSet" = $Account.PasswordLastSet
  $Record."PasswordNotRequired" = $Account.PasswordNotRequired
  $Record."AllowReversiblePasswordEncryption" = $Account.AllowReversiblePasswordEncryption

  $objRecord = New-Object PSObject -Property $Record
  $Table += $objRecord | Select-Object "Name","Enabled","isDeleted","Deleted","Distinguished Name","CanonicalName","CN","SAM Account Name","sAMAccountType","ObjectClass","ObjectCategory","Description","MemberOf","LastLogonDate","AccountExpirationDate","accountExpires","LastBadPasswordAttempt","LockedOut","AccountLockoutTime","CannotChangePassword","PasswordExpired","PasswordNeverExpires","PasswordLastSet","PasswordNotRequired","AllowReversiblePasswordEncryption"
}

$Table | Export-Csv $OUTDIR\Get-ADUserInfo_$DomainOutfileString.csv -NoType
