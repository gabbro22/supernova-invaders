$ErrorActionPreference = 'Continue'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class W {
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int CreateProfile(string sid, string name, StringBuilder path, uint len);
  [DllImport("userenv.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool DeleteProfileW(string sid, string path, string machine);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int RegLoadAppKeyW(string file, out IntPtr key, int sam, int options, int reserved);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int RegSaveKeyExW(IntPtr key, string file, IntPtr sa, int flags);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int RegCopyTreeW(IntPtr src, string subkey, IntPtr dest);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int RegCreateKeyExW(IntPtr key, string sub, int r, string cls, int opt, int sam, IntPtr sa, out IntPtr result, out int disp);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int RegOpenKeyExW(IntPtr key, string sub, int opt, int sam, out IntPtr result);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int RegSetValueExW(IntPtr key, string name, int r, int type, byte[] data, int len);
  [DllImport("advapi32.dll")] public static extern int RegCloseKey(IntPtr key);
  [DllImport("advapi32.dll")] public static extern int RegSetKeySecurity(IntPtr key, uint info, byte[] sd);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool LogonUserW(string user, string domain, string pw, int type, int provider, out IntPtr token);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct PROFILEINFO { public int dwSize; public int dwFlags; public string lpUserName; public string lpProfilePath; public string lpDefaultPath; public string lpServerName; public string lpPolicyPath; public IntPtr hProfile; }
  [DllImport("userenv.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool LoadUserProfileW(IntPtr token, ref PROFILEINFO info);
  [DllImport("userenv.dll", SetLastError=true)] public static extern bool UnloadUserProfile(IntPtr token, IntPtr profile);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint Low; public int High; }
  [StructLayout(LayoutKind.Sequential)] public struct TP { public int Count; public LUID Luid; public int Attr; }
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr p, int access, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool LookupPrivilegeValueW(string sys, string name, out LUID luid);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TP state, int len, IntPtr prev, IntPtr retLen);
  [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
  public static string Enable(string name) {
    IntPtr t; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out t)) return name + " open " + Marshal.GetLastWin32Error();
    LUID l; if (!LookupPrivilegeValueW(null, name, out l)) return name + " lookup " + Marshal.GetLastWin32Error();
    TP tp = new TP(); tp.Count = 1; tp.Luid = l; tp.Attr = 2;
    AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
    int e = Marshal.GetLastWin32Error(); CloseHandle(t);
    return name + " adjust " + e;
  }
}
'@

$HKU = [IntPtr]::new(0x80000003)
$Default = 'C:\Users\Default'
$Hive = Join-Path $Default 'NTUSER.DAT'
New-Item -ItemType Directory -Force C:\probe | Out-Null

function Text-Bytes($text) { [Text.Encoding]::Unicode.GetBytes($text + [char]0) }

function Show-Events($since) {
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-User Profiles Service'; StartTime = $since } -ErrorAction SilentlyContinue |
    Select-Object -First 6 | ForEach-Object { "  event $($_.Id): " + ($_.Message -replace "`r|`n", ' ').Substring(0, [Math]::Min(220, $_.Message.Length)) }
}

function New-ProbeUser($name) {
  $pw = 'Pr0be!' + [guid]::NewGuid().ToString('N').Substring(0, 12)
  New-LocalUser -Name $name -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -PasswordNeverExpires | Out-Null
  $sid = (Get-LocalUser $name).SID.Value
  [pscustomobject]@{ Name = $name; Password = $pw; Sid = $sid }
}

function Try-CreateProfile($user) {
  $path = New-Object Text.StringBuilder 260
  $hr = [W]::CreateProfile($user.Sid, $user.Name, $path, 260)
  "  CreateProfile($($user.Name)) = 0x{0:x8} path='{1}'" -f $hr, $path.ToString()
  $entry = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($user.Sid)" -ErrorAction SilentlyContinue
  "  ProfileList entry: " + ($(if ($entry) { "$($entry.ProfileImagePath) state=$($entry.State)" } else { 'none' }))
}

function Try-Logon($user) {
  $tok = [IntPtr]::Zero
  if (-not [W]::LogonUserW($user.Name, '.', $user.Password, 2, 0, [ref]$tok)) { "  LogonUser failed $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"; return }
  $info = New-Object W+PROFILEINFO
  $info.dwSize = [Runtime.InteropServices.Marshal]::SizeOf($info)
  $info.dwFlags = 1
  $info.lpUserName = $user.Name
  $ok = [W]::LoadUserProfileW($tok, [ref]$info)
  $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  "  LoadUserProfile($($user.Name)) ok=$ok err=$err"
  if ($ok) {
    $entry = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($user.Sid)" -ErrorAction SilentlyContinue
    "  profile folder: $($entry.ProfileImagePath) (temp=$(($entry.ProfileImagePath -like '*\TEMP*')))"
    $root = [Microsoft.Win32.Registry]::Users.OpenSubKey($user.Sid)
    if ($root) {
      "  hive root: " + $root.GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access')
      $envKey = $root.OpenSubKey('Environment')
      if ($envKey) { foreach ($n in $envKey.GetValueNames()) { "  env $n = " + $envKey.GetValue($n, $null, 'DoNotExpandEnvironmentNames') } ; "  env acl: " + $envKey.GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access') }
      $kl = $root.OpenSubKey('Keyboard Layout\Preload'); if ($kl) { "  preload: " + (($kl.GetValueNames() | ForEach-Object { "$_=" + $kl.GetValue($_) }) -join ' ') } else { '  preload: none' }
      $intl = $root.OpenSubKey('Control Panel\International'); if ($intl) { "  locale: " + $intl.GetValue('LocaleName') } else { '  locale: none' }
      "  top keys: " + ($root.GetSubKeyNames() -join ', ')
      $root.Close()
    }
    $safe = New-Object Microsoft.Win32.SafeHandles.SafeAccessTokenHandle($tok)
    $sid = $user.Sid
    $result = [Security.Principal.WindowsIdentity]::RunImpersonated($safe, [Func[string]]{
      try {
        $k = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\Software", $true)
        $made = $k.CreateSubKey('ProbeWrite')
        $made.SetValue('x', 'written')
        $made.Close(); $k.Close()
        'user wrote its own hive: yes'
      } catch { "user wrote its own hive: NO ($($_.Exception.Message))" }
    })
    "  $result"
    [void][W]::UnloadUserProfile($tok, $info.hProfile)
  }
  [void][W]::CloseHandle($tok)
}

function Run-AsUser($user) {
  $out = "C:\probe\$($user.Name).txt"
  $acl = Get-Acl C:\probe; $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule('Everyone', 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))); Set-Acl C:\probe $acl
  $cred = New-Object Management.Automation.PSCredential($user.Name, (ConvertTo-SecureString $user.Password -AsPlainText -Force))
  try {
    $p = Start-Process cmd.exe -ArgumentList "/c whoami > $out & echo TEMP=%TEMP% >> $out & echo PROFILE=%USERPROFILE% >> $out & reg add HKCU\Software\ProbeRun /v y /d 1 /f >> $out 2>&1 & reg query `"HKCU\Keyboard Layout\Preload`" >> $out 2>&1" -Credential $cred -LoadUserProfile -WorkingDirectory C:\probe -PassThru -Wait -WindowStyle Hidden
    "  process as $($user.Name) exit=$($p.ExitCode)"
    Get-Content $out -ErrorAction SilentlyContinue | ForEach-Object { "    $_" }
  } catch { "  Start-Process as $($user.Name) failed: $($_.Exception.Message)" }
}

function Build-Template($final) {
  $temp = "$final.automatoes-new"
  Get-ChildItem $Default -Force -Filter 'NTUSER.DAT.automatoes-new*' | Remove-Item -Force
  $h = [IntPtr]::Zero
  $rc = [W]::RegLoadAppKeyW($temp, [ref]$h, 0xF003F, 0, 0)
  "  RegLoadAppKey rc=$rc"
  if ($rc -ne 0) { return }
  $view = [Microsoft.Win32.RegistryKey]::FromHandle((New-Object Microsoft.Win32.SafeHandles.SafeRegistryHandle($h, $false)))
  "  new root default sd: " + $view.GetAccessControl('Owner,Access').GetSecurityDescriptorSddlForm('All')
  $sd = New-Object Security.AccessControl.RawSecurityDescriptor('D:P(A;CI;KA;;;CO)(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)(A;;KR;;;AC)')
  $bytes = New-Object byte[] $sd.BinaryLength; $sd.GetBinaryForm($bytes, 0)
  "  RegSetKeySecurity rc=" + [W]::RegSetKeySecurity($h, [uint32]0x80000004, $bytes)
  $envKey = [IntPtr]::Zero; $disp = 0
  "  create Environment rc=" + [W]::RegCreateKeyExW($h, 'Environment', 0, $null, 0, 0xF003F, [IntPtr]::Zero, [ref]$envKey, [ref]$disp)
  foreach ($pair in @(@('Path', '%USERPROFILE%\AppData\Local\Microsoft\WindowsApps;'), @('TEMP', '%USERPROFILE%\AppData\Local\Temp'), @('TMP', '%USERPROFILE%\AppData\Local\Temp'))) {
    $data = Text-Bytes $pair[1]
    "  set $($pair[0]) rc=" + [W]::RegSetValueExW($envKey, $pair[0], 0, 2, $data, $data.Length)
  }
  [void][W]::RegCloseKey($envKey)
  foreach ($sub in 'Keyboard Layout', 'Control Panel\International') {
    $src = [IntPtr]::Zero; $dst = [IntPtr]::Zero
    $o = [W]::RegOpenKeyExW($HKU, ".DEFAULT\$sub", 0, 0x20019, [ref]$src)
    $c = [W]::RegCreateKeyExW($h, $sub, 0, $null, 0, 0xF003F, [IntPtr]::Zero, [ref]$dst, [ref]$disp)
    $t = [W]::RegCopyTreeW($src, $null, $dst)
    "  copy $sub open=$o create=$c copy=$t"
    [void][W]::RegCloseKey($src); [void][W]::RegCloseKey($dst)
  }
  $kl = $view.OpenSubKey('Keyboard Layout'); "  copied keyboard acl: " + $kl.GetAccessControl('Owner,Access').GetSecurityDescriptorSddlForm('All'); $kl.Close()
  "  RegSaveKeyEx rc=" + [W]::RegSaveKeyExW($h, $final, [IntPtr]::Zero, 2)
  "  RegSaveKeyEx again (must refuse) rc=" + [W]::RegSaveKeyExW($h, $final, [IntPtr]::Zero, 2)
  $view.Dispose()
  "  RegCloseKey rc=" + [W]::RegCloseKey($h)
  Start-Sleep -Milliseconds 300
  foreach ($f in Get-ChildItem $Default -Force -Filter 'NTUSER.DAT.automatoes-new*') {
    try { Remove-Item $f.FullName -Force -ErrorAction Stop; "  removed $($f.Name)" } catch { "  could not remove $($f.Name): $($_.Exception.Message)" }
  }
}

"== machine"
(Get-CimInstance Win32_OperatingSystem) | ForEach-Object { "$($_.Caption) build $($_.BuildNumber)" }
[W]::Enable('SeBackupPrivilege'); [W]::Enable('SeRestorePrivilege')
Get-ChildItem $Default -Force -Filter 'NTUSER*' | ForEach-Object { "  $($_.Name) $($_.Length)" }

"== baseline: template present"
$since = Get-Date
$a = New-ProbeUser 'probea'
Try-CreateProfile $a
Try-Logon $a

"== break: template hive moved away"
Move-Item $Hive C:\probe\NTUSER.DAT.orig -Force
$since = Get-Date
$b = New-ProbeUser 'probeb'
Try-CreateProfile $b
Try-Logon $b
Show-Events $since
"  leftover folders: " + ((Get-ChildItem C:\Users -Force -Directory | Where-Object { $_.Name -like 'probe*' -or $_.Name -like 'TEMP*' }).Name -join ', ')

"== rebuild template"
Build-Template $Hive
Get-ChildItem $Default -Force -Filter 'NTUSER*' | ForEach-Object { "  $($_.Name) $($_.Length)" }

"== after rebuild: same account that failed (probeb)"
$since = Get-Date
Try-CreateProfile $b
Try-Logon $b
Run-AsUser $b
Show-Events $since

"== after rebuild: new account, sign-in first (probec)"
$since = Get-Date
$c = New-ProbeUser 'probec'
Try-Logon $c
Run-AsUser $c
Show-Events $since

"== after rebuild: new account, CreateProfile first (probed)"
$since = Get-Date
$d = New-ProbeUser 'probed'
Try-CreateProfile $d
Try-Logon $d
Run-AsUser $d
Show-Events $since
