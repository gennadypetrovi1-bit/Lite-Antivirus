#include "ui.h"
#include "explorer.h"
#include "smart.h"
#include "watchdog.h"
using namespace ui;
static std::thread scanThread,taskThread;
static NOTIFYICONDATAW tray{};
static WINDOWPLACEMENT saved{sizeof(saved)};
static bool closing=false,shutdownPending=false;
static HFONT editFont;
static UINT trayRestart;
#include "startup.h"
bool startupActive(){return startup::active();}
void setStartup(bool on){
 auto file=startup::shortcut();auto exe=startup::executable();
 auto old=startup::target(file);
 if(!on){
 require(startup::same(old,exe)&&DeleteFileW(file.c_str()),L"Ярлык изменён или недоступен");
 autoStart=false;return;
 }
 if(!startup::same(old,exe)){
 if(!fs::exists(file))startup::save(file,exe,{});
 else require(startup::migrate(file,exe,true),L"Это чужой или повреждённый ярлык. Он сохранён.");
 }
 autoStart=startupActive();
 if(!autoStart)throw W(L"Windows отключила этот ярлык. Проверьте раздел «Автозагрузка» в диспетчере задач.");
}
int ask(W s,UINT flags=MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION){
 return MessageBoxW(window,s.c_str(),L"Lite Antivirus",flags|MB_TOPMOST);
}
void error(W s){ask(s,MB_OK|MB_ICONWARNING);}
void refreshVault(){
 if(busy)return;
 items=vault::list();
}
void expire(){
 bool changed=false;auto time=now();
 for(auto&item:items)if(item.until&&item.until<=time){
 try{vault::purge(item,true);changed=true;}
 catch(...){continue;}
 }
 if(changed){if(busy)items=vault::list();else refreshVault();selection=0;redraw();}
}
void position(){
 RECT r;GetClientRect(window,&r);if(!r.right||!r.bottom)return;
 float s=std::min({r.right/880.f,r.bottom/510.f,1.35f});
 float w=std::min(930.f,r.right/s-268),x=208+(r.right/s-208-w)/2,y=88+std::max(0.f,(r.bottom/s-620)/5);
 for(int i=0;i<2;++i){
 MoveWindow(edits[i],int((x+128)*s),int((y+91+i*56)*s),int((w-136)*s),int(35*s),TRUE);
 ShowWindow(edits[i],page==6?SW_SHOW:SW_HIDE);
 }
}
void go(int p){
 page=p;selection=0;hover=focus=-1;
 if(!busy){Lock l(guard);taskStatus.clear();}
 if(p==3)refreshVault();
 SetFocus(window);position();InvalidateRect(window,nullptr,FALSE);
}
void toggle(){
 if(!full){
 GetWindowPlacement(window,&saved);
 MONITORINFO m{sizeof(m)};GetMonitorInfoW(MonitorFromWindow(window,MONITOR_DEFAULTTONEAREST),&m);
 auto r=m.rcMonitor;
 SetWindowLongPtrW(window,GWL_STYLE,WS_POPUP|WS_VISIBLE|WS_CLIPCHILDREN);
 SetWindowPos(window,HWND_TOPMOST,r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_FRAMECHANGED);
 }else{
 SetWindowLongPtrW(window,GWL_STYLE,WS_OVERLAPPEDWINDOW|WS_VISIBLE|WS_CLIPCHILDREN);
 SetWindowPlacement(window,&saved);SetWindowPos(window,nullptr,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_FRAMECHANGED);
 }
 full=!full;redraw();
}
W pick(bool folder=false){
 IFileOpenDialog* dlg=nullptr;W path;
 if(SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&dlg)))){
 DWORD opts;dlg->GetOptions(&opts);dlg->SetOptions(opts|FOS_FORCEFILESYSTEM|FOS_DONTADDTORECENT|FOS_FILEMUSTEXIST|(folder?FOS_PICKFOLDERS:0));
 dlg->SetTitle(folder?L"Выберите папку":L"Выберите файл");
 if(SUCCEEDED(dlg->Show(window))){IShellItem* item=nullptr;if(SUCCEEDED(dlg->GetResult(&item))){
 PWSTR p=nullptr;if(SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH,&p))){path=p;CoTaskMemFree(p);}item->Release();}}
 dlg->Release();
 }else error(L"Системное окно выбора недоступно.");
 return path;
}
void startScan(int id){
 if(scanning){go(2);return;}
 std::vector<W> roots;
 if(id==11)roots={known(FOLDERID_Downloads),known(FOLDERID_Startup),fs::temp_directory_path().wstring(),known(FOLDERID_Desktop)};
 if(id==12){
 if(ask(L"Проверить все внутренние диски? На HDD это может занять несколько часов.")!=IDYES)return;
 DWORD mask=GetLogicalDrives();for(int i=0;i<26;i++)if(mask&(1u<<i)){
 W root=L"A:\\";root[0]+=i;if(GetDriveTypeW(root.c_str())==DRIVE_FIXED)roots.push_back(root);}
 }
 if(id==13){
 int a=ask(L"Да — выбрать папку или диск.\nНет — выбрать отдельный файл.",MB_YESNOCANCEL|MB_ICONQUESTION);
 if(a==IDCANCEL)return;W p=pick(a==IDYES);if(p.empty())return;roots.push_back(p);
 }
 if(roots.empty()){error(L"Нет доступных дисков.");return;}
 if(scanThread.joinable())scanThread.join();
 suspicious=0;checked=0;skips=0;hits=0;paused=false;cancelled=false;scanning=true;go(2);
 if(!downloads::automatic||!monitor::enabled||cloud::keys[0].empty()||cloud::keys[1].empty())logEvent(L"Нет двойной проверки · проверьте ключи, наблюдение и онлайн-режим");
 scanThread=std::thread(scan,roots,id==11?L"Быстрая":id==12?L"Полная":L"Выборочная");
}
template<typename F>void run(F job){
 if(busy)return;
 if(taskThread.joinable())taskThread.join();
 busy=true;progress=0;
 if(watchdog::state)watchdog::state->writing=1;
 try{taskThread=std::thread([job]{
 SetThreadPriority(GetCurrentThread(),THREAD_MODE_BACKGROUND_BEGIN);
 W msg;
 try{msg=job();}catch(W s){msg=s;}catch(...){msg=L"Не удалось выполнить операцию";}
 {Lock l(guard);taskStatus=msg;}
 if(watchdog::state)watchdog::state->writing=0;
 logEvent(msg);PostMessageW(window,WM_APP+4,0,0);
 });}catch(...){busy=false;if(watchdog::state)watchdog::state->writing=0;throw;}redraw();
}
void runStrict(strict::Action action){
 if(busy)return;
 strict::state=1;
 {Lock l(guard);taskStatus.clear();}
 try{run([action]()->W{
 try{return strict::perform(action);}catch(...){strict::state=-1;throw;}
 });}catch(...){strict::state=-1;throw;}
}
void isolate(W p,W hash){
 if(p.empty())return;
 if(ask(L"Убрать файл в карантин?\n\n"+p+L"\n\nПрограмма может перестать работать. Оригинал будет удалён после проверки копии. Через 15 минут копия удалится навсегда. Если приложение закрыто, удаление произойдёт при следующем запуске.",MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES)return;
 go(3);
 run([p,hash]{
 release(p);
 try{vault::isolate(p,hash);}catch(...){if(guardableScript(p)){try{inspect(p,false);}catch(...){}}
 else if(knownBad(hash))requestReview(p,hash);throw;}
 Lock l(guard);forgetReview(p);matches.erase(std::remove_if(matches.begin(),matches.end(),[&](const Match&m){return m.path==p;}),matches.end());
 return W(L"Файл помещён в карантин");});
}
void manualVault(){
 IFileOpenDialog* dlg=nullptr;
 require(SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&dlg))));
 struct Dialog{IFileOpenDialog*p;~Dialog(){p->Release();}}close{dlg};
 COMDLG_FILTERSPEC types[]={{L"Все файлы",L"*.*"},{L"Библиотеки DLL",L"*.dll"}};
 dlg->SetFileTypes(2,types);dlg->SetTitle(L"Добавить в карантин · Ctrl для выбора нескольких файлов");
 DWORD flags=0;require(SUCCEEDED(dlg->GetOptions(&flags))&&SUCCEEDED(dlg->SetOptions(flags|FOS_NODEREFERENCELINKS|FOS_ALLOWMULTISELECT|FOS_DONTADDTORECENT|FOS_FILEMUSTEXIST|FOS_FORCEFILESYSTEM)));
 if(FAILED(dlg->Show(window)))return;
 IShellItemArray* files=nullptr;require(SUCCEEDED(dlg->GetResults(&files)));
 struct Array{IShellItemArray*p;~Array(){p->Release();}}drop{files};
 DWORD count=0;require(SUCCEEDED(files->GetCount(&count))&&count>0);
 std::vector<W> paths;
 for(DWORD i=0;i<count;i++){
 IShellItem* item=nullptr;require(SUCCEEDED(files->GetItemAt(i,&item)));
 PWSTR value=nullptr;auto hr=item->GetDisplayName(SIGDN_FILESYSPATH,&value);item->Release();
 require(SUCCEEDED(hr));paths.emplace_back(value);CoTaskMemFree(value);
 }
 if(count==1){isolate(paths.front(),L"");return;}
 if(ask(L"Переместить выбранные файлы в карантин? Количество: "+number(count)+L"\nПрограммы могут перестать работать. Оригиналы будут удалены, копии удалятся навсегда через 15 минут.",MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES)return;
 go(3);run([paths]{
 size_t ok=0;
 for(auto&p:paths){
 try{
 if(locked(p)||scriptHeld(p))throw W(L"Заблокирован. Используйте «Разбор файлов»");
 vault::isolate(p,L"");++ok;Lock l(guard);forgetReview(p);
 }catch(W err){logEvent(err+L" · "+p);}catch(...){logEvent(L"Ошибка карантина · "+p);}
 }
 return W(L"В карантине: ")+number(ok)+L" из "+number(paths.size())+(ok==paths.size()?L"":L" · см. журнал");
 });
}
void runIsolated(W path,W expected=L""){
 go(1);
 run([path,expected]{
 auto held=defense::gate(path,expected);
 bool sfx=sandbox::archive(*held);
 auto why=reputation::reason(path,true,held->h);
 W notice=sfx?L"Признаки SFX. Проверить распаковку в изоляции?":L"Запустить EXE в изоляции?";
 if(!why.empty())notice+=L"\nЛокальные признаки: "+why;
 notice+=L"\n\n"+path+L"\n\nДо 2 минут. Без сетевых разрешений и дочерних процессов.\nНе используйте для известных вредоносных файлов. Результаты распаковки не сохраняются.";
 if(ask(notice,MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES)return W(L"Запуск отменён");
 sandbox::stop=false;
 return sandbox::execute(*held,sfx);});
 }

constexpr auto prefs=L"Software\\LiteAntivirus";
DWORD setting(const wchar_t* name,DWORD fallback){
 DWORD value=0,n=sizeof(value);
 return RegGetValueW(HKEY_CURRENT_USER,prefs,name,RRF_RT_REG_DWORD,nullptr,&value,&n)==ERROR_SUCCESS?value:fallback;
}
void saveSetting(const wchar_t* name,DWORD value){
 require(RegSetKeyValueW(HKEY_CURRENT_USER,prefs,name,REG_DWORD,&value,sizeof(value))==ERROR_SUCCESS,L"Не удалось сохранить настройку");
}
void setGame(int mode){
 saveSetting(L"GameMode",mode);gameMode=mode;gameTick();redraw();
}
void acceptStartup(const W&hash){
 require(RegSetKeyValueW(HKEY_CURRENT_USER,prefs,L"StartupSnapshot",REG_SZ,hash.c_str(),DWORD((hash.size()+1)*2))==ERROR_SUCCESS,L"Ошибка сохранения списка");
 sysguard::changed=false;sysguard::changes.clear();
}
void systemResult(){
 using namespace sysguard;
 if(!checking||!worker.joinable())return;
 worker.join();checking=false;
 bool same=ready&&pending.entries==current.entries&&pending.task==current.task&&pending.uac==current.uac&&pending.defender==current.defender&&pending.partial==current.partial&&pending.limited==current.limited;
 if(same)return;
 W notice;
 if(pending.taskRisk&&(!ready||!current.taskRisk))notice+=L"Диспетчер задач запрещён. ";
 if(pending.uacRisk&&(!ready||pending.uac!=current.uac))notice+=L"UAC ослаблен. ";
 if(!mute&&pending.defRisk&&(!ready||pending.defender!=current.defender))notice+=L"Defender: "+pending.defender+L". ";
 {
 wchar_t saved[65]{};DWORD len=sizeof saved;
 auto rc=RegGetValueW(HKEY_CURRENT_USER,prefs,L"StartupSnapshot",RRF_RT_REG_SZ,nullptr,saved,&len);
 auto hash=stamp(pending);
 if(rc==ERROR_FILE_NOT_FOUND)acceptStartup(hash);
 else if(rc!=ERROR_SUCCESS||hash!=saved){
 W delta=ready?diff(current,pending):W{};
 if(!changed||!delta.empty()){
 notice+=L"Изменения в автозагрузке или компонентах Windows.";
 if(!delta.empty())changes=(delta+changes).substr(0,2000);
 }
 changed=true;
 }else{changed=false;changes.clear();}
 }
 current=std::move(pending);ready=true;
 if(!notice.empty()){
 logEvent(notice);
 wcscpy(tray.szInfoTitle,L"Lite Antivirus · Windows");
 wcsncpy(tray.szInfo,notice.c_str(),255);tray.szInfo[255]=0;
 tray.uFlags=NIF_INFO;tray.dwInfoFlags=NIIF_WARNING;Shell_NotifyIconW(NIM_MODIFY,&tray);
 }
 redraw();
}
void act(int id){
 if(id==39){go(8);sysguard::tick();return;}
 if(id==40){sysguard::tick(true);return;}
 if(id==45||id==46){
 wchar_t dir[MAX_PATH]{};auto n=GetSystemDirectoryW(dir,MAX_PATH);require(n&&n<MAX_PATH);
 auto tool=fs::path(dir)/(id==45?L"Taskmgr.exe":L"UserAccountControlSettings.exe");
 require((INT_PTR)ShellExecuteW(window,L"open",tool.c_str(),nullptr,dir,SW_SHOWNORMAL)>32,L"Не удалось открыть компонент Windows");
 return;
 }
 if(id==41){
 saveSetting(L"MuteDefender",!sysguard::mute);sysguard::mute=!sysguard::mute;redraw();return;
 }
 if(id==42){
 if(!sysguard::ready)return;
 auto snapshot=sysguard::current;
 W list=sysguard::changes.empty()?L"":L"Изменения за сеанс\n"+sysguard::changes+L"\n";
 if(snapshot.partial||snapshot.limited)list+=L"Часть данных недоступна.\n";
 list+=L"Автозагрузка и компоненты Windows\n";
 for(auto&entry:snapshot.entries)list+=entry.first+L"\n";
 while(!list.empty()){
 size_t cut=0;
 for(int i=0;i<13&&cut<list.size();++i){auto pos=list.find(L'\n',cut);cut=pos==W::npos?list.size():pos+1;}
 auto chunk=list.substr(0,cut);list.erase(0,cut);
 if(!list.empty()){if(ask(chunk+L"\nДалее?",MB_YESNO|MB_ICONINFORMATION)!=IDYES)return;}
 else if(!sysguard::changed||snapshot.partial)ask(chunk,MB_OK|MB_ICONINFORMATION);
 else if(ask(chunk+L"\nЗапомнить доступные записи для сравнения?") == IDYES&&sysguard::stamp(snapshot)==sysguard::stamp(sysguard::current))acceptStartup(sysguard::stamp(snapshot));
 }
 redraw();return;
 }
 if(id==43){
 if(sysguard::confirm){
 int answer=ask(L"Да — разрешить выключение на минуту.\nНет — отключить подтверждение.\nОтмена — оставить как есть.",MB_YESNOCANCEL|MB_DEFBUTTON3|MB_ICONQUESTION);
 if(answer==IDYES)sysguard::allowedUntil=GetTickCount64()+60000;
 if(answer==IDNO){saveSetting(L"ConfirmShutdown",0);sysguard::confirm=false;}
 }else{saveSetting(L"ConfirmShutdown",1);sysguard::confirm=true;sysguard::allowedUntil=0;}
 redraw();return;
 }
 if(id==44){
 auto folder=fs::path(admin::image(GetCurrentProcess())).parent_path()/L"browser";
 require(fs::is_directory(folder)&&fs::exists(folder/L"manifest.json"),L"Папка browser не найдена рядом с программой");
 require((INT_PTR)ShellExecuteW(window,L"open",folder.c_str(),nullptr,nullptr,SW_SHOW)>32);
 return;
 }
 if(id==37){setGame((gameMode+1)%3);return;}
 if(id==38){
 bool on=!downloads::automatic;
 saveSetting(L"CloudDownloads",on);downloads::automatic=on;
 if(!on)downloads::clear();
 {Lock l(guard);taskStatus.clear();}redraw();return;
 }
 if(id==27&&sandbox::active){sandbox::stop=true;return;}
 if(id==9){toggle();return;}
 if(id==34){cleanup::cancelSearch=true;redraw();return;}
 if(busy&&id>6&&id!=10&&id!=14&&id!=15)return;
 if(id>=0&&id<7){go(id);if(id==1&&!busy&&strict::state!=1)runStrict(strict::Check);return;}
 if(page==1&&id==51){runStrict(strict::Check);return;}
 if(page==1&&id==50){
 int mode=strict::state.load();
 if(mode!=20&&!strict::owned(mode))return;
 bool enable=mode==20;
 if(ask(enable?L"Включить строгий режим для всех пользователей?\n\nWindows запретит неизвестные BAT, CMD и VBS, включая скрипты установки и входа. Для разрешения отдельных файлов нужен администратор.\n\nСлужба AppIDSvc останется в автозапуске после отключения. Выключите режим перед удалением программы.":L"Выключить строгий режим для всех пользователей?\n\nВсе правила и разрешения Lite Antivirus для сценариев будут сняты. Служба AppIDSvc останется в автозапуске.",MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)==IDYES)
 runStrict(enable?strict::Enable:strict::Disable);
 return;
 }
 if(id==10){go(7);return;}
 if(id>=11&&id<=13){startScan(id);return;}
 if(id==14){if(gaming){setGame(2);paused=false;}else paused=!paused;}
 if(id==15){cancelled=true;paused=false;}
 if(id==16){
 if(monitor::enabled)run([]{monitor::stop();return W(L"Наблюдение остановлено");});
 else{monitor::start();logEvent(L"Наблюдение запущено");}
 }
 if(id==17||id==18){selection+=id==17?-1:1;selection=std::max(0,selection);}
 if(id==36){
 W p=pick();if(p.empty())return;
 W desktop=known(FOLDERID_Desktop);require(!desktop.empty());
 auto dest=fs::path(desktop)/(L"Lite — "+fs::path(p).filename().wstring()+L".lnk");
 if(ask(L"Создать на рабочем столе ярлык для проверки перед запуском?\nПодозрительные EXE и SFX откроются в изоляции.\n\n"+p)==IDYES){
 smart::shortcut(p,dest);logEvent(L"Создан ярлык · "+dest.wstring());
 }
 return;
 }
 if(id==35){
 bool on=smart::installed();
 if(ask(on?L"Убрать команду Lite Antivirus из меню EXE?":L"Добавить «Открыть через Lite Antivirus» в меню правой кнопки EXE?\n\nПри сигнале базы запуск приостанавливается. Подозрительные EXE и SFX запускаются в изоляции, остальные — обычно. Двойной щелчок не меняется.")==IDYES){
 smart::install(!on);error(on?L"Команда удалена":L"Команда добавлена в меню EXE");
 }
 return;
 }
 if(id==19||id==20||id==33){
 if(selection>=int(items.size()))return;
 auto v=items[selection];
 if(ask(W(id==19?L"Восстановить файл? Он может быть опасен.":id==20?L"Удалить файл из карантина навсегда?":L"Удалить запись навсегда и найти копии в Temp, AppData, Recent и корзине? Для каждой копии потребуется подтверждение.")+L"\n\n"+vault::show(v.path),MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES)return;
 cleanup::cancelSearch=false;
 run([v,id]{
 if(id==20){vault::purge(v,false);return W(L"Файл удалён из карантина");}
 if(id==33)return cleanup::purge(v);
 vault::restore(v);
 logEvent(L"Проверка при восстановлении · "+vault::show(v.path));
 return W(L"Файл восстановлен. Облачный результат смотрите в журнале.");
 });
 }
 if(id==21||id==22||id==48){
 Match m=displayed;bool review=reviewing;
 if(page!=7||m.path.empty())return;
 {
 Lock l(guard);auto& list=review?reviews:matches;
 if(std::none_of(list.begin(),list.end(),[&](auto&v){return v.path==m.path&&v.hash==m.hash;}))return;
 }
 if(id==21)isolate(m.path,m.hash);
 if(review&&id==22)runIsolated(m.path,m.hash);
 if(review&&id==48&&ask(W(scriptHeld(m.path)?L"Снять блокировку чтения? Скрипт сможет выполняться через командную строку.\n\n":L"Оставить файл на месте и убрать из списка до следующей проверки?\n\n")+m.path+L"\n\nФайл не запустится. Онлайн-проверка и защита останутся включены.")==IDYES){
 {Lock l(guard);auto it=scriptHolds.find(m.path);if(it!=scriptHolds.end()&&it->second.hash==m.hash)scriptHolds.erase(it);
 reviews.erase(std::remove_if(reviews.begin(),reviews.end(),[&](auto&v){return v.path==m.path&&v.hash==m.hash;}),reviews.end());}
 logEvent(L"Оставлен до новой проверки · "+m.path);redraw();
 }
 }
 if(id==23)manualVault();
 if(id==24||id==25){
 W p=pick();if(p.empty())return;bool vt=id==25;
 if(ask(W(L"Передать ")+(vt?L"VirusTotal":L"Kaspersky")+L" отпечаток SHA-256?\n"+p+L"\nСам файл останется на компьютере.")!=IDYES)return;
 W key=cloud::keys[vt];run([p,vt,key]{return cloud::query(vt,digest(p),key);});
 }
 if(id==27){
 W path=pick();if(path.empty())return;
 runIsolated(path);
 }
 if(id==28){
 bool active;{Lock l(defense::mutex);active=!defense::shields.empty();}
 if(active){defense::clear();Lock l(guard);taskStatus=L"Запись снова разрешена";}
 else{
 W p=pick(true);if(p.empty())return;
 if(ask(L"Запретить изменение и удаление существующих документов, фото и архивов до выхода из программы?\nСохранение правок тоже будет заблокировано. Лимит — 1 024 файла.\n\n"+p)==IDYES)run([p]{return defense::shield(p);});
 }}
 if(id==47){
 bool enable=!updates::hourly;
 if(ask(enable?L"Проверять обновления всех семи баз каждый час? Это увеличит расход трафика. В игровом режиме обновления откладываются.":L"Вернуть обновление баз раз в сутки?")!=IDYES)return;
 saveSetting(L"HourlyUpdates",enable);updates::hourly=enable;
 if(!gaming)updates::tick();
 redraw();return;
 }
 if(id==29)updates::tick(true);
 if(id==32&&!admin::running())logEvent(admin::start()?L"Проверка процессов запущена":L"Права не предоставлены");
 if(id==49){
 bool on=explorer::vbOwned();
 if(ask(on?L"Снять проверку VBS при двойном щелчке в Проводнике?":L"Проверять VBS до открытия двойным щелчком в Проводнике? Это изменит действие для текущего пользователя. Прямой запуск из других программ не перехватывается.")!=IDYES)return;
 if(on)explorer::disableVB();else explorer::enableVB();
 vbEnabled=explorer::vbActive();logEvent(vbEnabled?L"Проверка VBS в Проводнике включена":L"Проверка VBS отключена");redraw();return;
 }
 if(id==31){
 bool on=explorer::active();
 if(ask(on?L"Вернуть обычное открытие BAT и CMD двойным щелчком?":L"Проверять BAT и CMD перед открытием двойным щелчком в Проводнике?\n\nДействие будет работать для вашей учётной записи, даже когда окно закрыто. Перед переносом программы отключите его.")!=IDYES)return;
 if(on)explorer::disable();else explorer::enable();
 batchEnabled=explorer::active();
 logEvent(batchEnabled?L"Проверка BAT/CMD в Проводнике включена":L"Проверка BAT/CMD в Проводнике выключена");
 }
 if(id==30&&ask(autoStart?L"Убрать ярлык Lite Antivirus из автозагрузки?":L"Запускать Lite Antivirus в трее при входе в Windows?") == IDYES)setStartup(!autoStart);
 if(id==26){
 wchar_t a[1025]{},b[1025]{};GetWindowTextW(edits[0],a,1025);GetWindowTextW(edits[1],b,1025);cloud::save(a,b);
 Lock l(guard);taskStatus=L"Ключи сохранены в профиле Windows";
 }
 redraw();
}
void activate(){ShowWindow(window,IsIconic(window)?SW_RESTORE:SW_SHOW);SetForegroundWindow(window);}
void quit(bool restart=false){
 if(busy){error(L"Дождитесь окончания операции.");return;}
 if(ask(restart?L"Перезапустить Lite Antivirus? Временные блокировки будут сняты.":L"Завершить Lite Antivirus? Наблюдение и временные блокировки прекратятся. Просроченные записи карантина будут удалены при следующем запуске.")!=IDYES)return;
 if(watchdog::state){watchdog::pulse();watchdog::state->restart=restart;}
 closing=true;stopping=true;cancelled=true;paused=false;DestroyWindow(window);
}
void addTray(){
 tray.cbSize=sizeof(tray);tray.hWnd=window;tray.uID=1;tray.uFlags=NIF_ICON|NIF_TIP|NIF_MESSAGE;tray.hIcon=icon;tray.uCallbackMessage=Tray;
 wcscpy(tray.szTip,L"Lite Antivirus");Shell_NotifyIconW(NIM_ADD,&tray);
}
int hit(LPARAM l){
 float x=short(LOWORD(l))/scale,y=short(HIWORD(l))/scale;
 for(auto& b:buttons)if(b.r.Contains(x,y))return b.id;return -1;
}
void paint(HWND h){
 PAINTSTRUCT ps;auto dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);
 if(r.right&&r.bottom){
 auto mem=CreateCompatibleDC(dc);auto bm=CreateCompatibleBitmap(dc,r.right,r.bottom);auto old=SelectObject(mem,bm);
 {Graphics g(mem);Painter(g,r.right,r.bottom).draw();}
 BitBlt(dc,0,0,r.right,r.bottom,mem,0,0,SRCCOPY);
 SelectObject(mem,old);DeleteObject(bm);DeleteDC(mem);
 }
 EndPaint(h,&ps);
}
LRESULT CALLBACK proc(HWND h,UINT m,WPARAM w,LPARAM l){
 try{
 if(trayRestart&&m==trayRestart){addTray();return 0;}
 switch(m){
 case WM_GETMINMAXINFO:{auto p=(MINMAXINFO*)l;p->ptMinTrackSize={842,536};return 0;}
 case WM_ERASEBKGND:return 1;
 case WM_PAINT:paint(h);return 0;
 case WM_SIZE:if(window&&edits[0]&&w!=SIZE_MINIMIZED){position();InvalidateRect(h,nullptr,FALSE);}return 0;
 case WM_MOUSEMOVE:{int i=hit(l);if(i!=hover){hover=i;InvalidateRect(h,nullptr,FALSE);}SetCursor(LoadCursorW(nullptr,i>=0?IDC_HAND:IDC_ARROW));return 0;}
 case WM_LBUTTONUP:{int i=hit(l);if(i>=0)act(i);return 0;}
 case WM_KEYDOWN:
 if(w==VK_TAB&&!buttons.empty()){
 int n=buttons.size(),i=0;while(i<n&&buttons[i].id!=focus)i++;
 focus=buttons[i==n?0:(i+(GetKeyState(VK_SHIFT)<0?n-1:1))%n].id;redraw();}
 if(w==VK_RETURN||w==VK_SPACE)act(focus);
 if(w==VK_ESCAPE&&full)toggle();
 return 0;
 case Refresh:InvalidateRect(h,nullptr,FALSE);return 0;
 case sysguard::Report:systemResult();return 0;
 case WM_APP+5:items=vault::list();selection=0;redraw();return 0;
 case WM_APP+4:busy=false;selection=0;refreshVault();redraw();return 0;
 case defense::Alarm:{
 {Lock lock(defense::mutex);wcsncpy(tray.szInfo,defense::alert.c_str(),254);}
 wcscpy(tray.szInfoTitle,L"Подозрительная активность файлов");
 tray.uFlags=NIF_INFO;tray.dwInfoFlags=NIIF_WARNING;Shell_NotifyIconW(NIM_MODIFY,&tray);redraw();return 0;}
 case Suspect:
 case Notify:{
 if(!gaming&&!busy&&!scanning&&page==0&&IsWindowVisible(h)&&!IsIconic(h))go(7);
 {Lock lock(guard);wcsncpy(tray.szInfo,lastAlert.c_str(),254);}
 wcscpy(tray.szInfoTitle,m==Suspect?L"Возможная угроза":L"Угроза · Lite Antivirus");
 tray.uFlags=NIF_INFO;tray.dwInfoFlags=NIIF_WARNING;Shell_NotifyIconW(NIM_MODIFY,&tray);redraw();return 0;}
 case Tray:
 if(l==WM_LBUTTONUP||l==NIN_BALLOONUSERCLICK){activate();if(l==NIN_BALLOONUSERCLICK)go(!wcscmp(tray.szInfoTitle,L"Lite Antivirus · Windows")?8:7);}
 if(l==WM_RBUTTONUP){POINT pt;GetCursorPos(&pt);auto menu=CreatePopupMenu();AppendMenuW(menu,0,1,L"Открыть");AppendMenuW(menu,0,4,(L"Игровой режим · "+gameLabel()).c_str());AppendMenuW(menu,0,3,L"Перезапустить");AppendMenuW(menu,0,2,L"Завершить работу");SetForegroundWindow(h);
 int cmd=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,h,nullptr);DestroyMenu(menu);if(cmd==1)activate();if(cmd==2)quit();if(cmd==3)quit(true);if(cmd==4)setGame((gameMode+1)%3);}
 return 0;
 case WM_TIMER:{
 bool visible=IsWindowVisible(h)&&!IsIconic(h);
 if(w==2){
 if(visible&&page==1){
 if(!busy&&(strict::state==0||(strict::state==22&&GetTickCount64()-strict::checkedAt.load()>120000)))runStrict(strict::Check);
 bool old=batchEnabled,oldVB=vbEnabled;
 try{vbEnabled=explorer::vbActive();}catch(...){vbEnabled=false;}
 try{batchEnabled=explorer::active();}catch(...){batchEnabled=false;}
 if(old!=batchEnabled||oldVB!=vbEnabled)redraw();
 }
 if(visible&&(page==0||page==6)){
 static bool prevAdmin=false;bool old=autoStart;
 try{batchEnabled=explorer::active();}catch(...){batchEnabled=false;}
 try{autoStart=startupActive();}catch(...){autoStart=false;}
 bool active=admin::running();if(old!=autoStart||active!=prevAdmin)redraw();prevAdmin=active;
 }
 sysguard::tick();return 0;
 }
 watchdog::pulse();watchdog::receive();gameTick();if(!gaming)updates::tick();if(!items.empty())expire();
 if(!visible)return 0;
 static u64 live=0,miss=0;
 bool activity=live!=liveCount||miss!=liveSkipped;
 live=liveCount;miss=liveSkipped;
 if((busy&&page!=5)||(scanning&&(page==0||page==2))||(activity&&(page==1||page==2||page==7))||(page==3&&!items.empty()))redraw();
 if(page==8&&sysguard::allowedUntil&&GetTickCount64()>=sysguard::allowedUntil){sysguard::allowedUntil=0;redraw();}
 return 0;
 }
 case WM_SHOWWINDOW:if(w)InvalidateRect(h,nullptr,FALSE);break;
 case WM_CLOSE:{
 int answer=ask(L"Свернуть Lite Antivirus в трей?\n\nДа — продолжить работу в фоне.\nНет — перейти к выходу.",MB_YESNOCANCEL|MB_ICONQUESTION);
 if(answer==IDYES){if(full)toggle();ShowWindow(h,SW_HIDE);}else if(answer==IDNO)quit();return 0;}
 case WM_QUERYENDSESSION:
 if(!sysguard::blockShutdown(l,GetTickCount64()))return TRUE;
 if(shutdownPending)return FALSE;
 shutdownPending=true;
 ShutdownBlockReasonCreate(h,L"Lite Antivirus ждёт подтверждения выключения");
 PostMessageW(h,WM_APP+13,0,0);return FALSE;
 case WM_APP+13:
 if(!shutdownPending)return 0;
 ShutdownBlockReasonDestroy(h);
 activate();
 if(ask(L"Windows запросила выключение или перезагрузку. Разрешить на одну минуту?\nЕсли вы подтвердите, повторите действие в меню «Пуск».")==IDYES)sysguard::allowedUntil=GetTickCount64()+60000;
 shutdownPending=false;return 0;
 case WM_ENDSESSION:if(w&&watchdog::state)watchdog::state->clean=1;break;
 case WM_DESTROY:if(watchdog::state)watchdog::state->clean=1;Shell_NotifyIconW(NIM_DELETE,&tray);PostQuitMessage(0);return 0;
 }
 }catch(W e){error(e);}catch(...){error(L"Не удалось выполнить действие.");}
 return DefWindowProcW(h,m,w,l);
}
void preview(){
 CLSID encoder;CLSIDFromString(L"{557CF406-1A04-11D3-9A73-0000F81EF32E}",&encoder);
 for(int p=0;p<=8;p++){
 page=p;Bitmap img(988,570,PixelFormat32bppARGB);
 {Graphics g(&img);Painter(g,988,570).draw();}
 require(img.Save((L".build\\preview"+number(p)+L".png").c_str(),&encoder,nullptr)==Ok);
 }
}
int WINAPI wWinMain(HINSTANCE inst,HINSTANCE,LPWSTR args,int){
 SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
 CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
 ULONG_PTR token=0;
 try{
 int argc=0;auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);
 if(!argv)return 2;
 W option=argc>1?argv[1]:L"",fileArg=argc==3?argv[2]:L"";
 LocalFree(argv);
 if(option==L"--admin-watch")budget(150,16);
 if(option==L"--admin-watch")return admin::watch(wcstoul(fileArg.c_str(),nullptr,10));
 if(option==L"--repair-startup"&&sandbox::elevated())return 3;
 if(sandbox::elevated()){error(L"Откройте Lite Antivirus обычным щелчком. Модуль проверки процессов сам запросит права администратора.");return 3;}
 if(option==L"--repair-startup"){
 try{explorer::repair(true);startup::migrate(startup::shortcut(),startup::executable(),true);return 0;}catch(...){return 1;}
 }
 if(option==L"--audit-script"){
 try{
 if(argc!=3||fileArg.empty())return 2;
 auto local=known(FOLDERID_LocalAppData);require(!local.empty());
 home=fs::path(local)/L"LiteAntivirus";loadDB();updates::init();
 auto held=explorer::examine(fs::absolute(fileArg).lexically_normal().wstring());
 return held?0:1;
 }catch(...){return 1;}
 }
 if(option==L"--check-script"){
 if(argc!=3||fileArg.empty())return 2;
 fileArg=fs::absolute(fileArg).lexically_normal().wstring();option=L"--check-batch";
 }
 if(option==L"--check-batch"||option==L"--smart-open"){
 if(argc!=3)return 2;
 auto local=known(FOLDERID_LocalAppData);require(!local.empty());
 home=fs::path(local)/L"LiteAntivirus";loadDB();updates::init();
 if(option==L"--smart-open"){auto result=smart::open(fileArg);if(!result.empty())error(result);return 0;}
 return explorer::checkAndOpen(fileArg);
 }
 if(option==L"--enable-explorer"||option==L"--disable-explorer"){
 try{
 if(option==L"--enable-explorer"){explorer::enable();return explorer::active()?0:3;}
 explorer::disableVB();explorer::disable();return explorer::installed()?3:0;
 }catch(...){return 4;}
 }
 if(option==L"--enable-smart"){smart::install(true);return smart::installed()?0:1;}
 if(option==L"--disable-smart"){smart::install(false);return smart::installed()?1:0;}
 if(option.empty()||option==L"--tray"){
 auto single=CreateMutexW(nullptr,FALSE,L"Local\\LiteAntivirusCppSession");require(single);
 if(GetLastError()==ERROR_ALREADY_EXISTS){
 auto h=FindWindowW(L"LiteAntivirusCPP",nullptr);if(h){ShowWindow(h,SW_RESTORE);SetForegroundWindow(h);}return 0;}
 budget(100,12);return watchdog::supervise(option==L"--tray");
 }
 GdiplusStartupInput input;require(GdiplusStartup(&token,&input,nullptr)==Ok);
 if(!budget(700,64))logEvent(L"Windows не применила все ограничения ресурсов");
 if(option==L"--session"||option==L"--tray-session"||option==L"--recover-session"){
 try{if(explorer::repair(false))logEvent(L"Исправлен путь проверки BAT/CMD в Проводнике");}catch(...){logEvent(L"Не удалось восстановить проверку BAT/CMD");}
 }
 try{vbEnabled=explorer::vbActive();}catch(...){vbEnabled=false;}
 batchEnabled=explorer::active();
 icon=(HICON)LoadImageW(inst,MAKEINTRESOURCEW(1),IMAGE_ICON,64,64,0);
 loadDB();
 if(W(args).find(L"--preview")==0){preview();return 0;}
 if(option!=L"--session"&&option!=L"--tray-session"&&option!=L"--recover-session")return 2;
 HANDLE shared=reinterpret_cast<HANDLE>(_wcstoui64(fileArg.c_str(),nullptr,10));
 require(shared&&SetHandleInformation(shared,HANDLE_FLAG_INHERIT,0));
 watchdog::attach(shared);CloseHandle(shared);
 auto root=known(FOLDERID_LocalAppData);require(!root.empty());home=fs::path(root)/L"LiteAntivirus";fs::create_directories(home);
 try{cloud::load();}catch(...){logEvent(L"Не удалось загрузить ключи API");}
 WNDCLASSEXW c{sizeof(c)};c.hInstance=inst;c.hIcon=icon;c.hIconSm=(HICON)LoadImageW(inst,MAKEINTRESOURCEW(1),IMAGE_ICON,16,16,0);
 c.lpszClassName=L"LiteAntivirusCPP";c.hCursor=LoadCursorW(nullptr,IDC_ARROW);c.lpfnWndProc=proc;RegisterClassExW(&c);
 window=CreateWindowExW(WS_EX_TOPMOST,c.lpszClassName,L"Lite Antivirus",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,CW_USEDEFAULT,CW_USEDEFAULT,std::min(1040,GetSystemMetrics(SM_CXSCREEN)-20),std::min(650,GetSystemMetrics(SM_CYSCREEN)-62),nullptr,nullptr,inst,nullptr);require(window);
 editFont=CreateFontW(-17,0,0,0,400,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
 for(int i=0;i<2;i++){
 edits[i]=CreateWindowExW(WS_EX_CLIENTEDGE,L"EDIT",cloud::keys[i].c_str(),WS_CHILD|WS_TABSTOP|ES_PASSWORD|ES_AUTOHSCROLL,0,0,1,1,window,nullptr,inst,nullptr);
 SendMessageW(edits[i],WM_SETFONT,(WPARAM)editFont,0);SendMessageW(edits[i],EM_SETLIMITTEXT,1024,0);
 }
 try{if(startup::migrate(startup::shortcut(),startup::executable(),false))logEvent(L"Обновлён ярлык автозагрузки");
 autoStart=startupActive();}catch(...){logEvent(L"Не удалось проверить ярлык автозагрузки");}
 position();trayRestart=RegisterWindowMessageW(L"TaskbarCreated");addTray();
 gameMode=setting(L"GameMode",0)%3;gameTick();downloads::automatic=setting(L"CloudDownloads",1)!=0;
 sysguard::mute=setting(L"MuteDefender",0)!=0;sysguard::confirm=setting(L"ConfirmShutdown",1)!=0;
 updates::hourly=setting(L"HourlyUpdates",1)==1;
 preventScriptRun=true;
 reviewHash=[](const W&p,const W&hash){if(monitor::enabled)downloads::enqueue(p,hash);};
 refreshVault();expire();updates::init();if(!gaming)updates::tick();if(watchdog::state->watch)monitor::start();SetTimer(window,1,1000,nullptr);
 if(option!=L"--tray-session"){
 ShowWindow(window,SW_SHOW);UpdateWindow(window);
 if(option==L"--session")logEvent(admin::start()?L"Проверка процессов запущена":L"Проверка процессов без разрешения UAC недоступна");
 }watchdog::pulse();watchdog::state->ready=1;
 SetTimer(window,2,10000,nullptr);sysguard::tick();
 MSG msg;
 while(GetMessageW(&msg,nullptr,0,0)>0){
 if(msg.message==WM_KEYDOWN&&msg.wParam==VK_F11&&!(msg.lParam&(1<<30))){toggle();continue;}
 TranslateMessage(&msg);DispatchMessageW(&msg);
 }
 stopping=true;if(sysguard::worker.joinable())sysguard::worker.join();if(updates::worker.joinable())updates::worker.join();monitor::stop();if(scanThread.joinable())scanThread.join();if(taskThread.joinable())taskThread.join();
 if(admin::worker)CloseHandle(admin::worker);
 DeleteObject(editFont);
 }catch(W e){error(e);return 1;}catch(...){error(L"Ошибка запуска Lite Antivirus");return 2;}
 GdiplusShutdown(token);CoUninitialize();return 0;
}
