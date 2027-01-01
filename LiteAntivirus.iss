#define AppExe "lite antivirus 1.1.7.exe"
[Setup]
AppId={{1F29C050-86EF-41CF-B0F1-52D12E19B33A}
AppName=Lite Antivirus
AppVersion=1.1.7
AppPublisher=Lite Antivirus
VersionInfoVersion=1.1.7.0
DefaultDirName={localappdata}\Programs\Lite Antivirus
DefaultGroupName=Lite Antivirus
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
DisableWelcomePage=no
SetupIconFile=cpp\lite.ico
UninstallDisplayIcon={app}\lite antivirus 1.0.exe
OutputDir=.
OutputBaseFilename=Lite Antivirus Setup 1.1.7
Compression=lzma/fast
SolidCompression=yes
CloseApplications=no
RestartApplications=no
[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
[Messages]
ru.WelcomeLabel2=Будут установлены Lite Antivirus 1.1.7 и файлы расширения для Firefox.%n%nЕсли антивирус уже работает, завершите его через меню значка в трее. Программа устанавливается только для текущего пользователя.%n%nЭто тестовая сборка с локальной подписью. Настройки защиты Windows не изменяются.
ru.FinishedLabel=Установка завершена. Расширение нужно подключить в Firefox отдельно.%n%nОткройте about:debugging#/runtime/this-firefox, нажмите «Загрузить временное дополнение» и выберите manifest.json в папке browser. До подписания Mozilla расширение действует до перезапуска Firefox.
[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; Flags: unchecked
[Files]
Source: "ScriptGuard.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "UPDATE-1.1.7.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#AppExe}"; DestDir: "{app}"; DestName: "lite antivirus 1.0.exe"; Flags: ignoreversion
Source: "browser\manifest.json"; DestDir: "{app}\browser"; Flags: ignoreversion
Source: "browser\background.js"; DestDir: "{app}\browser"; Flags: ignoreversion
Source: "browser\rules.js"; DestDir: "{app}\browser"; Flags: ignoreversion
Source: "browser\popup.html"; DestDir: "{app}\browser"; Flags: ignoreversion
Source: "browser\popup.js"; DestDir: "{app}\browser"; Flags: ignoreversion
Source: "JSON-LICENSE.txt"; DestDir: "{app}\licenses"
Source: "DRL.txt"; DestDir: "{app}\licenses"
Source: "databases\LICENSE-SD.txt"; DestDir: "{app}\licenses"
Source: "Lite Antivirus local.cer"; DestDir: "{app}"
[Icons]
Name: "{group}\Lite Antivirus"; Filename: "{app}\lite antivirus 1.0.exe"
Name: "{group}\Расширение для Firefox"; Filename: "{app}\browser"
Name: "{userdesktop}\Lite Antivirus"; Filename: "{app}\lite antivirus 1.0.exe"; Tasks: desktopicon
[Run]
Filename: "{app}\lite antivirus 1.0.exe"; Parameters: "--repair-startup"; Flags: waituntilterminated runasoriginaluser
Filename: "{app}\browser"; Description: "Открыть папку расширения Firefox"; Flags: postinstall shellexec skipifsilent nowait
Filename: "{app}\lite antivirus 1.0.exe"; Description: "Запустить Lite Antivirus"; Flags: postinstall skipifsilent nowait unchecked
[UninstallRun]
Filename: "{app}\lite antivirus 1.0.exe"; Parameters: "--disable-smart"; Flags: skipifdoesntexist waituntilterminated; RunOnceId: "RemoveSmart"
Filename: "{app}\lite antivirus 1.0.exe"; Parameters: "--disable-explorer"; Flags: skipifdoesntexist waituntilterminated; RunOnceId: "RemoveExplorer"
[Code]
procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Shell, Shortcut: Variant;
  LinkPath: String;
begin
  if Step <> usUninstall then exit;
  LinkPath := ExpandConstant('{userstartup}\Lite Antivirus (user).lnk');
  if not FileExists(LinkPath) then exit;
  try
    Shell := CreateOleObject('WScript.Shell');
    Shortcut := Shell.CreateShortcut(LinkPath);
    if (CompareText(Shortcut.TargetPath, ExpandConstant('{app}\lite antivirus 1.0.exe')) = 0)
      and (Shortcut.Arguments = '--tray') then DeleteFile(LinkPath);
  except
    Log('Could not inspect startup shortcut.');
  end;
end;
