; EduTrace installer (Inno Setup 6)
#define AppName "EduTrace"
#define AppVersion "1.4.0"
#define AppPublisher "EduTrace"

[Setup]
AppId={{B7C2D6E4-3F1A-4E58-9A21-ED07ACE00001}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
OutputDir=Output
OutputBaseFilename=EduTrace-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
UninstallDisplayName={#AppName}
SetupIconFile=..\panel\windows\runner\resources\app_icon.ico

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Masaüstü kısayolu oluştur"; GroupDescription: "Ek görevler:"

[Dirs]
; No extra rights for Users: the elevated engine reads its settings and state from
; here, so a standard user must not be able to write (see the icacls lines in [Run]).
Name: "{commonappdata}\EduTrace"

[Files]
Source: "build\EduTraceEngine\*"; DestDir: "{app}\engine"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\panel\build\windows\x64\runner\Release\*"; DestDir: "{app}\app"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\backend\.env.example"; DestDir: "{commonappdata}\EduTrace"; DestName: ".env"; Flags: onlyifdoesntexist uninsneveruninstall

[Icons]
Name: "{group}\EduTrace"; Filename: "{app}\app\EduTrace.exe"
Name: "{group}\EduTrace Motoru (Yonetici)"; Filename: "{app}\engine\EduTraceEngine.exe"; WorkingDir: "{app}\engine"
Name: "{group}\Ayar dosyasi (.env, duzenlemek icin yonetici)"; Filename: "notepad.exe"; Parameters: """{commonappdata}\EduTrace\.env"""
Name: "{group}\{#AppName} Kaldir"; Filename: "{uninstallexe}"
Name: "{autodesktop}\EduTrace"; Filename: "{app}\app\EduTrace.exe"; Tasks: desktopicon

[Run]
; ProgramData lets every user create files in new folders (inherited WD/AD), and
; 1.0.0 even granted Users "modify". The elevated engine trusts files here (block
; list, license cache, history), so a standard user who plants one first could hide
; an IP from detection. Make Administrators the owner of everything (an owner can
; rewrite the ACL), allow writes only for Administrators and SYSTEM, give Users read,
; then reset the existing files so they inherit that.
Filename: "icacls"; Parameters: """{commonappdata}\EduTrace"" /setowner *S-1-5-32-544 /T /C"; Flags: runhidden
Filename: "icacls"; Parameters: """{commonappdata}\EduTrace"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX"; Flags: runhidden
Filename: "icacls"; Parameters: """{commonappdata}\EduTrace\*"" /reset /T /C"; Flags: runhidden
; .env: Administrators and SYSTEM full control, Users read-only (S-1-5-32-545 = Users).
Filename: "icacls"; Parameters: """{commonappdata}\EduTrace\.env"" /inheritance:r /grant:r *S-1-5-32-544:F *S-1-5-18:F *S-1-5-32-545:R"; Flags: runhidden
; The engine exe runs elevated at every logon (scheduled task), so nobody but Administrators
; and SYSTEM may be able to replace it. Without this, installing to a folder a standard
; user can write to (D:\EduTrace, say) would hand that user an elevation of privilege.
Filename: "icacls"; Parameters: """{app}"" /setowner *S-1-5-32-544 /T /C"; Flags: runhidden
Filename: "icacls"; Parameters: """{app}"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX"; Flags: runhidden
Filename: "icacls"; Parameters: """{app}\*"" /reset /T /C"; Flags: runhidden
; /TR needs the path quoted for schtasks itself ("\"...\""); the previous ""..."" form
; split at the space in "Program Files", so the task was never created.
Filename: "schtasks"; Parameters: "/Create /TN ""EduTraceEngine"" /TR ""\""{app}\engine\EduTraceEngine.exe\"""" /SC ONLOGON /RL HIGHEST /F"; Flags: runhidden
Filename: "https://npcap.com/#download"; Description: "Npcap indir (paket yakalama surucusu)"; Flags: postinstall shellexec skipifsilent; Check: not IsNpcapInstalled
Filename: "{app}\engine\EduTraceEngine.exe"; Description: "EduTrace motorunu baslat"; Flags: postinstall nowait skipifsilent runascurrentuser
Filename: "{app}\app\EduTrace.exe"; Description: "EduTrace panelini ac"; Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "schtasks"; Parameters: "/Delete /TN ""EduTraceEngine"" /F"; Flags: runhidden; RunOnceId: "DeleteEngineTask"
Filename: "taskkill"; Parameters: "/F /IM EduTraceEngine.exe"; Flags: runhidden; RunOnceId: "KillEngine"
; Block rules ("EduTrace Block <ip> (in/out)") outlive the program and would keep those IPs blocked with no way to undo it
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""Get-NetFirewallRule -DisplayName 'EduTrace Block*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"""; Flags: runhidden; RunOnceId: "RemoveFirewallRules"

[Code]
function IsNpcapInstalled(): Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) or 
            FileExists(ExpandConstant('{sys}\wpcap.dll')) or
            RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\npcap');
end;

// Upgrades replace EduTraceEngine.exe, which the running engine keeps locked
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('schtasks', '/End /TN "EduTraceEngine"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill', '/F /IM EduTraceEngine.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ErrorCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if not IsNpcapInstalled() then
    begin
      if MsgBox('EduTrace ağ trafiğini ve tehditleri analiz edebilmek için Npcap sürücüsüne ihtiyaç duyar.' + #13#10 + #13#10 +
                'Bilgisayarınızda Npcap tespit edilemedi. Şimdi resmi indirme sayfasını açmak ister misiniz?', 
                mbConfirmation, MB_YESNO) = IDYES then
      begin
        ShellExec('open', 'https://npcap.com/#download', '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
      end;
    end;
  end;
end;
