#pragma once
#include "sandbox.h"
#include <tlhelp32.h>
namespace admin {
inline HANDLE worker=nullptr;
inline bool running(){return worker&&WaitForSingleObject(worker,0)==WAIT_TIMEOUT;}
inline W image(HANDLE p){
 wchar_t buf[32768];DWORD n=32768;if(!QueryFullProcessImageNameW(p,0,buf,&n))return {};
 return W(buf,n);
}
inline bool start(){
 if(running())return true;
 if(worker){CloseHandle(worker);worker=nullptr;}
 if(sandbox::elevated())return false;
 W exe=image(GetCurrentProcess());
 W args=L"--admin-watch "+std::to_wstring(GetCurrentProcessId());
 SHELLEXECUTEINFOW s{sizeof(s)};s.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;
 s.hwnd=window;s.lpVerb=L"runas";s.lpFile=exe.c_str();s.lpParameters=args.c_str();s.nShow=SW_SHOWNORMAL;
 if(!ShellExecuteExW(&s))return false;
 worker=s.hProcess;return running();
}
inline int watch(DWORD parentId){
 if(!sandbox::elevated())return 2;
 sandbox::Handle parent(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,parentId));
 auto self=image(GetCurrentProcess());
 if(!parentId||parentId==GetCurrentProcessId()||self.empty()||image(parent.h)!=self)return 3;
 // Only built-in indicators. No user-writable feeds, executable launches, or file changes.
 loadDB();SetThreadPriority(GetCurrentThread(),THREAD_MODE_BACKGROUND_BEGIN);
 std::map<W,u64> previous;
 while(WaitForSingleObject(parent.h,0)==WAIT_TIMEOUT){
 std::map<W,u64> seen;
 sandbox::Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
 PROCESSENTRY32W e{sizeof(e)};
 if(Process32FirstW(snap.h,&e))do{
 if(WaitForSingleObject(parent.h,0)!=WAIT_TIMEOUT)return 0;
 HANDLE proc=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,e.th32ProcessID);if(!proc)continue;
 W path=image(proc);CloseHandle(proc);
 if(path.size()<4||path[1]!=L':'||path==self||seen.count(path)||GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)continue;
 WIN32_FILE_ATTRIBUTE_DATA a{};
 if(!GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&a)||!ordinary(a.dwFileAttributes))continue;
 u64 stamp=(u64(a.ftLastWriteTime.dwHighDateTime)<<32)|a.ftLastWriteTime.dwLowDateTime;
 seen[path]=stamp;
 if(previous.count(path)&&previous.at(path)==stamp)continue;
 try{
 if(knownBad(digest(path))){
 MessageBoxW(nullptr,(L"Локальная запись SHA-256 без облачного подтверждения:\n\n"+path+L"\n\nПроцесс не остановлен. Сохраните работу и проверьте систему.").c_str(),L"Lite Antivirus · Проверка процессов",MB_TOPMOST|MB_ICONSTOP|MB_OK);
 }
 }catch(...){seen.erase(path);}
 if(WaitForSingleObject(parent.h,120)!=WAIT_TIMEOUT)return 0;
 }while(Process32NextW(snap.h,&e));
 previous.swap(seen);
 if(WaitForSingleObject(parent.h,30000)!=WAIT_TIMEOUT)break;
 }
 return 0;
}
}
