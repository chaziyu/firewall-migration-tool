; Inno Setup script for Firewall Migration Tool
; Builds a per-user (or optional all-users) Windows installer from the PyInstaller --onedir output.

#ifndef AppVersion
  #error AppVersion must be supplied by the desktop build
#endif
#ifndef StageDir
  #define StageDir "..\..\installer\dist\FirewallMigrationTool"
#endif
#ifndef OutputDirPath
  #define OutputDirPath "..\..\installer"
#endif
#ifndef AcceptanceBuild
  #define AcceptanceBuild "0"
#endif
#ifndef PrivateCtc
  #define PrivateCtc "0"
#endif
#if Str(PrivateCtc) == "1" && Str(AcceptanceBuild) == "1"
  #error Private CTC and acceptance builds must remain separate
#endif
#ifndef AppId
#if Str(AcceptanceBuild) == "1"
  #define AppId "{{2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1}"
#else
  #define AppId "{{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02}"
#endif
#endif
#ifndef AppDisplayName
#if Str(AcceptanceBuild) == "1"
  #define AppDisplayName "Firewall Migration Tool Acceptance"
#else
  #define AppDisplayName "Firewall Migration Tool"
#endif
#endif

#if Str(AcceptanceBuild) == "1"
  #define AppInstallDir "{localappdata}\Programs\Firewall Migration Tool Acceptance"
#else
  #define AppInstallDir "{autopf}\" + AppDisplayName
#endif

#define AppName AppDisplayName
#define AppPublisher "Firewall Migration Tool"
#define AppExeName "FirewallMigrationTool.exe"

[Setup]
; Stable GUID so newer installers upgrade the existing installation in-place.
AppId={#AppId}
AppName={#AppName}
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}.0
VersionInfoProductVersion={#AppVersion}.0
VersionInfoTextVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={#AppInstallDir}
DefaultGroupName={#AppName}
AllowNoIcons=yes
DisableProgramGroupPage=yes
; Allow standard users to install to %LocalAppData%\Programs without admin rights,
; while still offering an "All users" choice when elevated.
PrivilegesRequired=lowest
#if Str(PrivateCtc) != "1"
PrivilegesRequiredOverridesAllowed=dialog
#endif
CloseApplications=yes
CloseApplicationsFilter={#AppExeName},fwmigrate-server.exe
RestartApplications=no
OutputDir={#OutputDirPath}
#if Str(AcceptanceBuild) == "1"
OutputBaseFilename=FirewallMigrationTool-Acceptance-Setup-{#AppVersion}
#elif Str(PrivateCtc) == "1"
OutputBaseFilename=FirewallMigrationTool-CTC-Private-Setup-{#AppVersion}
#else
OutputBaseFilename=FirewallMigrationTool-Setup-{#AppVersion}
#endif
SetupIconFile=..\..\scripts\assets\app.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2/fast
SolidCompression=no
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
#if Str(AcceptanceBuild) != "1"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
#endif

[InstallDelete]
; Remove stale bundle directories before installing an updated version.
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\backend"
Type: filesandordirs; Name: "{app}\frontend_dist"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
#if Str(PrivateCtc) == "1"
; Seed current-user deployment metadata only; never replace existing settings or store credentials.
Source: "{#OutputDirPath}\build\provider.json"; DestDir: "{localappdata}\FirewallMigrationTool\ai"; DestName: "provider.json"; Flags: onlyifdoesntexist uninsneveruninstall
#endif

[Icons]
#if Str(AcceptanceBuild) != "1"
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon
#endif

[Run]
#if Str(AcceptanceBuild) != "1"
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
#endif

[Code]
const
  WebView2ClientGuid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function HasValidWebView2Version(const RootKey: Integer; const SubKeyName: String): Boolean;
var
  Version: String;
begin
  Result := RegQueryStringValue(RootKey, SubKeyName, 'pv', Version) and
            (Version <> '') and
            (Version <> '0.0.0.0');
end;

function IsWebView2Installed(): Boolean;
begin
  Result :=
    HasValidWebView2Version(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid) or
    HasValidWebView2Version(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid) or
    HasValidWebView2Version(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid);
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if (not IsWebView2Installed()) and (not WizardSilent()) then
  begin
    Result := MsgBox(
      'Microsoft Edge WebView2 Runtime was not detected on this system.' + #13#10 + #13#10 +
      'Firewall Migration Tool requires WebView2 Runtime to run. Do you want to continue the installation anyway?',
      mbConfirmation, MB_YESNO
    ) = IDYES;
  end;
end;
