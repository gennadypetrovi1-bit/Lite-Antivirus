#pragma once
#include "core.h"
#include <taskschd.h>
namespace sysguard {
constexpr UINT Report=WM_APP+12;
inline bool mute=false,confirm=true;
inline u64 allowedUntil=0;
inline std::atomic<bool> checking=false;
inline std::thread worker;
struct Status{
 W task=L"Проверяем…",uac=L"Проверяем…",defender=L"Проверяем…";
 bool taskRisk=false,uacRisk=false,defRisk=false,limited=false,partial=false;
 std::map<W,W> entries;
};
inline Status current,pending;
inline bool ready=false,changed=false;
inline W changes;
inline W fingerprint(const W&text){
 SHA h;h.add((BYTE*)text.data(),text.size()*sizeof(wchar_t));return h.finish();
}
inline W stamp(const Status&s){
 W combined;
 for(auto&entry:s.entries)combined+=fingerprint(entry.first)+entry.second;
 return fingerprint(combined);
}
inline int policy(HKEY hive,const W&key,const wchar_t* name){
 DWORD value=0,bytes=sizeof value;
 auto rc=RegGetValueW(hive,key.c_str(),name,RRF_RT_REG_DWORD,nullptr,&value,&bytes);
 if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return -1;
 if(rc!=ERROR_SUCCESS||value>INT_MAX)return -2;
 return int(value);
}
inline int defenderState(){
 SC_HANDLE scm=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
 if(!scm)return -1;
 auto service=OpenServiceW(scm,L"WinDefend",SERVICE_QUERY_STATUS);
 SERVICE_STATUS info{};
 int result=service&&QueryServiceStatus(service,&info)?int(info.dwCurrentState==SERVICE_RUNNING):-1;
 if(service)CloseServiceHandle(service);
 CloseServiceHandle(scm);return result;
}
inline void readRun(Status&s,HKEY hive,REGSAM view,const W&name,const W&label){
 W path=L"Software\\Microsoft\\Windows\\CurrentVersion\\"+name;
 HKEY key=nullptr;auto rc=RegOpenKeyExW(hive,path.c_str(),0,KEY_QUERY_VALUE|view,&key);
 if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return;
 if(rc!=ERROR_SUCCESS){s.partial=true;return;}
 struct Close{HKEY key;~Close(){RegCloseKey(key);}}close{key};
 wchar_t title[1024];Bytes data(65536);
 for(DWORD i=0;i<512;++i){
 DWORD n=1024,bytes=data.size(),type=0;
 rc=RegEnumValueW(key,i,title,&n,nullptr,&type,data.data(),&bytes);
 if(rc==ERROR_NO_MORE_ITEMS)return;
 if(rc!=ERROR_SUCCESS){s.partial=true;continue;}
 SHA h;h.add((BYTE*)&type,sizeof type);h.add(data.data(),bytes);
 s.entries[label+L" · "+name+L" · "+W(title,n)]=h.finish();
 }
 s.partial=true;
}
inline void readFolder(Status&s,const W&dir,const W&label){
 if(dir.empty()||dir.size()<3||dir[1]!=L':'||GetDriveTypeW(dir.substr(0,3).c_str())!=DRIVE_FIXED){s.partial=true;return;}
 std::error_code ec;
 for(fs::directory_iterator i(dir,ec),end;!ec&&i!=end;i.increment(ec)){
 auto p=i->path();if(!_wcsicmp(p.filename().c_str(),L"desktop.ini"))continue;
 WIN32_FILE_ATTRIBUTE_DATA a{};
 if(!GetFileAttributesExW(p.c_str(),GetFileExInfoStandard,&a)){s.partial=true;continue;}
 if(a.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)continue;
 W meta=std::to_wstring((u64(a.ftLastWriteTime.dwHighDateTime)<<32)|a.ftLastWriteTime.dwLowDateTime);
 meta+=L"/"+std::to_wstring((u64(a.nFileSizeHigh)<<32)|a.nFileSizeLow);
 s.entries[label+L" · "+p.filename().wstring()]=fingerprint(meta);
 if(s.entries.size()>4096){s.partial=true;break;}
 }
 if(ec)s.partial=true;
}
#include "startwatch.h"
inline Status inspect(bool force=false){
 Status s;
 W key=L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
 int user=policy(HKEY_CURRENT_USER,key,L"DisableTaskMgr"),machine=policy(HKEY_LOCAL_MACHINE,key,L"DisableTaskMgr");
 s.taskRisk=user>0||machine>0;
 s.task=s.taskRisk?L"Запрещён политикой":user==-2||machine==-2?L"Нет доступа к политике":L"Запрета в политике нет";
 int uac=policy(HKEY_LOCAL_MACHINE,key,L"EnableLUA"),prompt=policy(HKEY_LOCAL_MACHINE,key,L"ConsentPromptBehaviorAdmin");
 s.uacRisk=uac==0||prompt==0;
 s.uac=uac==0?L"Отключён в политике":prompt==0?L"Повышение без запроса":uac==1&&prompt>0?L"Запросы включены":L"Статус неизвестен";
 int def=defenderState();
 int off=policy(HKEY_LOCAL_MACHINE,L"Software\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection",L"DisableRealtimeMonitoring");
 s.defRisk=def==0||off==1;
 s.defender=def==0?L"Служба остановлена":off==1?L"Защита отключена политикой":def==1?L"Служба работает":L"Служба недоступна";
 for(auto name:{L"Run",L"RunOnce"}){
 readRun(s,HKEY_CURRENT_USER,0,name,L"Пользователь");
 readRun(s,HKEY_LOCAL_MACHINE,KEY_WOW64_64KEY,name,L"Система");
 readRun(s,HKEY_LOCAL_MACHINE,KEY_WOW64_32KEY,name,L"Система 32");
 }
 readFolder(s,known(FOLDERID_Startup),L"Моя папка");
 readFolder(s,known(FOLDERID_CommonStartup),L"Общая папка");
 extra(s,force);return s;
}
inline W diff(const Status&a,const Status&b){
 W msg;
 for(auto&[k,v]:b.entries){
 auto i=a.entries.find(k);if(i==a.entries.end())msg+=L"+ "+k+L"\n";
 else if(i->second!=v)msg+=L"~ "+k+L"\n";
 }
 for(auto&[k,v]:a.entries)if(!b.entries.count(k))msg+=L"− "+k+L"\n";
 return msg;
}
inline void tick(bool force=false){
 if(checking||stopping)return;
 if(worker.joinable())worker.join();
 checking=true;
 try{
 worker=std::thread([force]{
 SetThreadPriority(GetCurrentThread(),THREAD_MODE_BACKGROUND_BEGIN);
 try{pending=inspect(force);}catch(...){pending=Status{};pending.partial=true;}
 if(!PostMessageW(window,Report,0,0))checking=false;
 });
 }catch(...){checking=false;throw;}
}
inline bool blockShutdown(LPARAM flags,u64 now){
 return confirm&&!stopping&&now>=allowedUntil&&!(flags&(ENDSESSION_CRITICAL|ENDSESSION_CLOSEAPP|ENDSESSION_LOGOFF));
}
}
