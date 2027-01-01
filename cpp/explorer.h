#pragma once
#include "updates.h"
#include "startup.h"
#include <shlwapi.h>
namespace explorer {
inline const W verb=L"LiteAntivirusCheck";
inline const W classes[]={L"batfile",L"cmdfile"};
inline W key(const W&cls){return L"Software\\Classes\\"+cls+L"\\shell";}
inline W command(){
 wchar_t path[32768];DWORD n=GetModuleFileNameW(nullptr,path,32768);
 require(n&&n<32768);
 return W(L"\"")+path+L"\" --check-batch \"%1\"";
}
inline W value(HKEY root,const W&path){
 wchar_t buf[4096]{};DWORD len=sizeof buf;
 auto rc=RegGetValueW(root,path.c_str(),nullptr,RRF_RT_REG_SZ,nullptr,buf,&len);
 if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return {};
 require(rc==ERROR_SUCCESS,L"Не удалось прочитать параметры Проводника");
 return buf;
}
inline W resolved(const wchar_t* ext,const wchar_t* action=nullptr){
 wchar_t buf[4096]{};DWORD n=4096;
 if(FAILED(AssocQueryStringW(ASSOCF_NONE,ASSOCSTR_COMMAND,ext,action,buf,&n)))return {};
 return buf;
}
inline bool installed(){
 for(auto&cls:classes){
 W k=key(cls);
 if(value(HKEY_CURRENT_USER,k)!=verb||value(HKEY_CURRENT_USER,k+L"\\"+verb+L"\\command")!=command())return false;
 }
 return true;
}
inline bool active(){
 return installed()&&resolved(L".bat")==command()&&resolved(L".cmd")==command();
}
inline void put(const W&path,const W&data){
 require(RegSetKeyValueW(HKEY_CURRENT_USER,path.c_str(),nullptr,REG_SZ,data.c_str(),DWORD((data.size()+1)*2))==ERROR_SUCCESS,L"Не удалось зарегистрировать действие");
}
inline void notify(){SHChangeNotify(SHCNE_ASSOCCHANGED,SHCNF_IDLIST,nullptr,nullptr);}
inline W previousExe(const W&cmd){
 const W suffix=L"\" --check-batch \"%1\"";
 if(cmd.size()<=suffix.size()+1||cmd.front()!=L'"'||cmd.compare(cmd.size()-suffix.size(),suffix.size(),suffix))return {};
 auto old=cmd.substr(1,cmd.size()-1-suffix.size());
 if(old.find_first_of(L"\"\r\n")!=W::npos||!startup::legacy(old))return {};
 return old;
}
// Only update our own existing default action. Keep Windows' open action intact.
inline bool repair(bool upgrade){
 bool changed=false;
 for(auto&cls:classes){
 auto k=key(cls),v=k+L"\\"+verb+L"\\command";
 if(value(HKEY_CURRENT_USER,k)!=verb)continue;
 auto before=value(HKEY_CURRENT_USER,v);
 if(before==command())continue;
 auto old=previousExe(before);
 if(old.empty()||(!upgrade&&!startup::missing(old)))continue;
 if(value(HKEY_CURRENT_USER,k)==verb&&value(HKEY_CURRENT_USER,v)==before){
 put(v,command());changed=true;
 }
 }
 if(changed)notify();
 return changed;
}
inline void disable(){
 for(auto&cls:classes){
 W k=key(cls),v=k+L"\\"+verb;
 if(value(HKEY_CURRENT_USER,v+L"\\command")!=command())continue;
 if(value(HKEY_CURRENT_USER,k)==verb)
 require(RegDeleteKeyValueW(HKEY_CURRENT_USER,k.c_str(),nullptr)==ERROR_SUCCESS,L"Не удалось вернуть настройки Проводника");
 RegDeleteKeyValueW(HKEY_CURRENT_USER,(v+L"\\command").c_str(),nullptr);
 RegDeleteKeyW(HKEY_CURRENT_USER,(v+L"\\command").c_str());
 RegDeleteKeyValueW(HKEY_CURRENT_USER,v.c_str(),nullptr);
 RegDeleteKeyW(HKEY_CURRENT_USER,v.c_str());
 RegDeleteKeyW(HKEY_CURRENT_USER,k.c_str());
 RegDeleteKeyW(HKEY_CURRENT_USER,(L"Software\\Classes\\"+cls).c_str());
 }
 notify();
}
inline void enable(){
 repair(true);
 if(active())return;
 for(auto&cls:classes){
 W k=key(cls);auto ext=cls==L"batfile"?L".bat":L".cmd";
 if(value(HKEY_CURRENT_USER,k)==verb&&value(HKEY_CURRENT_USER,k+L"\\"+verb+L"\\command")==command())continue;
 require(value(HKEY_CLASSES_ROOT,ext)==cls&&value(HKEY_CLASSES_ROOT,cls+L"\\shell").empty()&&
 value(HKEY_CLASSES_ROOT,cls+L"\\shell\\"+verb+L"\\command").empty()&&
 resolved(ext,L"open")==L"\"%1\" %*",L"Нестандартные ассоциации BAT/CMD. Настройки не изменены");
 }
 try{
 for(auto&cls:classes){
 W k=key(cls),v=k+L"\\"+verb;
 put(v+L"\\command",command());
 put(v,L"Проверить и открыть в Lite Antivirus");
 put(k,verb);
 }
 notify();require(active(),L"Windows не выбрала проверку по умолчанию");
 }catch(...){disable();throw;}
}
inline const W vbKey=key(L"VBSFile"),vbAction=vbKey+L"\\"+verb;
inline bool vbOpen(){
 wchar_t sys[MAX_PATH]{};auto n=GetSystemDirectoryW(sys,MAX_PATH);
 if(!n||n>=MAX_PATH)return false;
 W normal=W(L"\"")+sys+L"\\WScript.exe\" \"%1\" %*";
 return !_wcsicmp(resolved(L".vbs",L"open").c_str(),normal.c_str());
}
inline bool vbOwned(){
 return value(HKEY_CURRENT_USER,vbAction+L"\\command")==command();
}
inline bool vbActive(){
 return vbOwned()&&value(HKEY_CURRENT_USER,vbKey)==verb&&resolved(L".vbs")==command();
}
inline void disableVB(){
 if(!vbOwned())return;
 if(value(HKEY_CURRENT_USER,vbKey)==verb)
 require(RegDeleteKeyValueW(HKEY_CURRENT_USER,vbKey.c_str(),nullptr)==ERROR_SUCCESS);
 auto cmd=vbAction+L"\\command";
 RegDeleteKeyValueW(HKEY_CURRENT_USER,cmd.c_str(),nullptr);
 RegDeleteKeyW(HKEY_CURRENT_USER,cmd.c_str());
 RegDeleteKeyValueW(HKEY_CURRENT_USER,vbAction.c_str(),nullptr);
 RegDeleteKeyW(HKEY_CURRENT_USER,vbAction.c_str());
 notify();
}
inline void enableVB(){
 if(vbActive())return;
 require(vbOpen()&&value(HKEY_CURRENT_USER,vbKey).empty()&&
 !_wcsicmp(value(HKEY_CLASSES_ROOT,L".vbs").c_str(),L"VBSFile")&&
 !_wcsicmp(value(HKEY_CLASSES_ROOT,L"VBSFile\\shell").c_str(),L"open")&&
 resolved(L".vbs")==resolved(L".vbs",L"open")&&
 value(HKEY_CLASSES_ROOT,L"VBSFile\\shell\\"+verb+L"\\command").empty(),
 L"Нестандартное действие VBS. Настройки не изменены.");
 try{
 put(vbAction+L"\\command",command());
 put(vbAction,L"Проверить и открыть в Lite Antivirus");
 put(vbKey,verb);notify();
 require(vbActive(),L"Windows не выбрала проверку VBS. Настройки возвращены.");
 }catch(...){disableVB();throw;}
}
inline std::shared_ptr<File> examine(const W&path){
 auto ext=fs::path(path).extension().wstring();
 require(!_wcsicmp(ext.c_str(),L".bat")||!_wcsicmp(ext.c_str(),L".cmd")||!_wcsicmp(ext.c_str(),L".vbs"),L"Нужен файл BAT, CMD или VBS");
 require(path.size()>3&&path[1]==L':'&&path[2]==L'\\'&&path.find_first_of(L":\"%!\r\n",2)==W::npos&&GetDriveTypeW(path.substr(0,3).c_str())==DRIVE_FIXED,L"Небезопасный путь или диск");
 auto f=std::make_shared<File>(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
 require(f->size()<=512*1024,L"Скрипт больше 512 КиБ. Полная проверка невозможна");
 W realPath=vault::show(vault::real(f->h));
 require(!_wcsicmp(realPath.c_str(),path.c_str()),L"Путь перенаправлен");
 if(knownBad(digestFile(*f)))throw W(L"Локальный список SHA-256. Облачного подтверждения нет.");
 require(SetFilePointerEx(f->h,{},nullptr,FILE_BEGIN));
 W reason=scripts::checkOpen(*f);
 if(!reason.empty())throw W(L"Предосторожность при запуске. Признак в тексте: ")+reason;
 return f;
}
inline int checkAndOpen(const W&path){
 try{
 auto held=examine(path);
 const W title=L"Lite Antivirus · Проверка сценария";
 if(MessageBoxW(nullptr,(L"Явных признаков угрозы не найдено.\n\n"+path+L"\n\nЗапустить только если доверяете источнику?").c_str(),
 title.c_str(),MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING|MB_SETFOREGROUND|MB_TOPMOST)!=IDYES)return 0;
 auto ext=fs::path(path).extension().wstring();
 require(!_wcsicmp(ext.c_str(),L".vbs")?vbOpen():resolved(ext.c_str(),L"open")==L"\"%1\" %*",L"Обработчик Windows изменился");
 require(!_wcsicmp(vault::show(vault::real(held->h)).c_str(),path.c_str()),L"Путь изменился");
 // Keep the original file locked against writes for the lifetime of the shell process.
 auto dir=fs::path(path).parent_path().wstring();
 SHELLEXECUTEINFOW info{sizeof(info)};
 info.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;
 info.lpVerb=L"open";info.lpFile=path.c_str();info.lpDirectory=dir.c_str();info.nShow=SW_SHOWNORMAL;
 require(ShellExecuteExW(&info),L"Windows не разрешила открытие");
 if(info.hProcess){WaitForSingleObject(info.hProcess,INFINITE);CloseHandle(info.hProcess);}
 return 0;
 }catch(W why){
 MessageBoxW(nullptr,(why+L"\n\n"+path).c_str(),L"Lite Antivirus · Запуск заблокирован",MB_OK|MB_ICONSTOP|MB_SETFOREGROUND|MB_TOPMOST);
 return 1;}
}
}
