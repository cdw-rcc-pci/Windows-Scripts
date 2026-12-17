This script is utilized to collect Windows data for a PCI audit.
Before running the script, you must perform the following steps:
 1) Open PowerShell in administrator mode (right click Windows PowerShell. Choose Run as Administrator.)
 2) Verify PowerShell's execution policy level by entering the command: get-executionpolicy
    Write down the results. Windows PowerShell's default execution policy level is restricted.
    In order to run the script, the execution policy level must be set to Remotesigned
    set-executionpolicy remotesigned
    Enter Yes when prompted.
 3) Unblock the script
    1. Save the script file on your computer.
    2. Locate the saved script file.
    3. Right-click the script file, and then click Properties.
    4. Click Unblock.
 4) Run the script from inside Administrator:Windows PowerShell
    To be clear, PowerShell should be run as Administrator to ensure the script collects all needed data.
    The script (.bat file) can be run in multiple ways from PowerShell, most commonly via 'Start-Process' or 'Invoke-Item'.
 5) If you changed the execution policy level in step 2, change it back to the original level you saved.
    To reset it to default, enter the command: set-executionpolicy Restricted
    Enter Yes when prompted.