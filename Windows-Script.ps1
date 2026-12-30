#Windows-Script checks the current windows settings in relation to what might have to be changed for proper security

## Params for Version and Help flags
param ([switch]$Version,
       [switch]$Help
)
$ErrorActionPreference = "Stop"
## $report = "report.txt" 
       



if ($Version)
{
    "Windows-Script.ps1 V1.0"
    exit 0
}

if ($Help)
{
    "Windows-Script - Checks Windows security settings"
    "The script scans the current Windows settings and shows the results in the terminal"
    "The results show which settings might need to be changed to optimize security"
    "Usage:"
    ".\Windows-Script.ps1          Runs the script"
    ".\Windows-Script.ps1 -Help    Shows the help output"
    ".\Windows-Script.ps1 -Version Shows the current version"
    exit 0
}

## If condition to check whether the user is executing the script on Windows
if ($env:OS -ne "WINDOWS_NT")
{
    "[ERROR] This script can only be executed on Windows" 
    exit 1
}




$windowsVersion = (Get-CimInstance Win32_OperatingSystem).Caption

## If condition to see if the user is executing the script on a windows 11 or 11

if ($windowsVersion -notlike "*Windows 10*" -and $windowsVersion -notlike "*Windows 11*")
{
    "[ERROR] This script can only be executed on Windows 10/11"
    "$env:USERNAME is using $windowsVersion"
    exit 1
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity 
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInROle]::Administrator)

if ($isAdmin -eq $false) {
    "[ERROR] You need to run this script as Administrator"
    exit 1 
}

try{
$fireWall =  (Get-NetFirewallProfile).Enabled

if ($fireWall -contains "True" -and $fireWall -notcontains "False" -and $fireWall -notcontains "NotConfigured") 
{
  Write-Host -ForegroundColor Green "[OK] All Firewall Profiles are turned on" 
}
else {
    Write-Host -ForegroundColor Red "[WARNING] One or more Firewall Profiles might not be configured or turned OFF"
}
}
catch{
     Write-Host -ForegroundColor Red "[ERROR] Could not check Firewall Profiles status"
}

try{
$rtp = (Get-MpComputerStatus).RealTimeProtectionEnabled

if ($rtp -eq $true)
{
    Write-Host -ForegroundColor Green "[OK] Real-Time Protection is turned ON"
}

else {
    Write-Host -ForegroundColor Red "[WARNING] Real-Time Protection is turned OFF"
}
}
catch{
    Write-Host -ForegroundColor Red "[ERROR] Could not check Real-Time Protection status"
}


try{
$signatureAge = (Get-MpComputerStatus).AntivirusSignatureAge

if ($null -eq $signatureAge)
{
    throw "Defender signature age is unavailable"
}

if ($signatureAge -le 3 )
{
    
    Write-Host -ForegroundColor Green "[OK] Defender virus definitions are up to date"
}

else {
    Write-Host -ForegroundColor Red "[WARNING] Your Windows-Defender needs to update"
}
}
catch{
   Write-Host -ForegroundColor Red "[ERROR] Could not check Signature Age status"
}


## UAC - a popup screen that  asks "If you want this app to make changes"
try{
$uac = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System").EnableLUA

if ($uac -eq 1)
{
    Write-Host -ForegroundColor Green "[OK] User Account Control is turned ON"
}
else {
    Write-Host -ForegroundColor Red "[WARNING] User Account Control is turned OFF"
}
}
catch {
   Write-Host -ForegroundColor Red "[ERROR] Could not check UAC status"
}
## SMBv1 was previously used to share files and printers over a network. 
## It is bad because it does not encrypt what is sent and has many security holes, which WannaCry exploited


try{
$smb1 = (Get-SmbServerConfiguration).EnableSMB1Protocol

if ($smb1 -eq $false)
{
    Write-Host -ForegroundColor Green "[OK] SMBv1 is turned OFF"
}

else {
    Write-Host -ForegroundColor Red "[WARNING] SMBv1 is turned ON"

}
} 
catch {
   Write-Host -ForegroundColor Red "[ERROR] Could not check SMBv1 status"
}


## Hide extensions is simply if Windows hides the end om a file name (Ex) .exe 
## When executing Get-ItemPropert "-----" there can be two values either 1 or 0.
## 0 implies that hide extensions is turned off >> 
try{
$hideExtensions = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced").HideFileExt

if ($hideExtensions -eq 0)
{
   Write-Host -ForegroundColor Green "[OK] Hide Extensions is turned OFF" 
}

else {
    Write-Host -ForegroundColor Red "[WARNING] Hide Extensions are turned ON"
}
}
catch {
    Write-Host -ForegroundColor Red "[ERROR] Could not check Hide Extensions status"
}



## Checks whether CFA (Control Folder Access is on) if its on can only trysed programs make changes to maps
## Ex. Documents

try{
$cfa = (Get-MpPreference).EnableControlledFolderAccess

if ($cfa -eq 1)
{
   Write-Host -ForegroundColor Green "[OK] Controlled Folder Access is turned ON"
}

else {
   Write-Host -ForegroundColor Red "[WARNING] Controlled Folder Access is turned OFF"
}

}

catch {
   Write-Host -ForegroundColor Red "[ERROR] Could not check Controlled Folder Access status"
}
