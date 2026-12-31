#pragma once
#include "monitor.h"
#include "updates.h"
namespace watchdog {
struct State {
 volatile LONG tick,ready,clean,restart,watch,writing,count;
 wchar_t pending[64][1024];
};
inline State* state=nullptr;
inline void attach(HANDLE h){
 state=static_cast<State*>(MapViewOfFile(h,FILE_MAP_WRITE,0,0,sizeof(State)));
 require(state,L"Не удалось подключить наблюдатель");
}
inline void pulse(){
 if(state){InterlockedExchange(&state->watch,monitor::enabled);InterlockedExchange(&state->tick,LONG(GetTickCount()));}
}
inline void receive(){
 LONG n=InterlockedExchange(&state->count,0);
 if(n<=0||n>64)return;
 Lock lock(monitor::mux);
 for(int i=0;i<n;++i)monitor::queue[W(state->pending[i],wcsnlen(state->pending[i],1024))]=0;
}
inline bool stalled(const State&s,DWORD now){
 return s.ready&&!s.clean&&!s.writing&&DWORD(now-DWORD(s.tick))>=45000;
}
inline void handoff(){
 if(!monitor::enabled)return;
 monitor::stop();
 Lock lock(guard);int n=0;
 for(auto&m:matches)if(n<64&&m.path.size()<1024)wcscpy(state->pending[n++],m.path.c_str());
 blocked.clear();matches.clear();
 InterlockedExchange(&state->count,n);
}
inline int supervise(bool tray){
 SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
 sandbox::Handle map(CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,sizeof(State),nullptr));
 attach(map.h);
 wchar_t exe[32768]{};auto len=GetModuleFileNameW(nullptr,exe,32768);require(len&&len<32768);
 state->watch=1;
 unsigned failures=0;bool recovery=false,loaded=false;
 struct Stop{~Stop(){if(monitor::enabled)monitor::stop();}}stop;
 for(;;){
 state->tick=state->ready=state->clean=state->restart=state->writing=0;
 W cmd=W(L"\"")+exe+L"\" "+(tray?L"--tray-session ":recovery?L"--recover-session ":L"--session ")+std::to_wstring(reinterpret_cast<uintptr_t>(map.h));
 STARTUPINFOW si{sizeof(si)};PROCESS_INFORMATION pi{};
 require(CreateProcessW(exe,cmd.data(),nullptr,nullptr,TRUE,0,nullptr,nullptr,&si,&pi),L"Не удалось запустить окно антивируса");
 CloseHandle(pi.hThread);sandbox::Handle child(pi.hProcess);
 auto started=GetTickCount64();bool missed=false;
 for(;;){
 DWORD result=WaitForSingleObject(child.h,1500);
 if(result==WAIT_OBJECT_0)break;
 require(result==WAIT_TIMEOUT);
 if(state->ready&&monitor::enabled)handoff();
 if(!stalled(*state,GetTickCount())){missed=false;continue;}
 // Give the UI another interval to respond after system sleep.
 if(!missed){missed=true;continue;}
 if(stalled(*state,GetTickCount())){
 // Only the child created above. Never terminate during a file operation.
 if(TerminateProcess(child.h,70)){WaitForSingleObject(child.h,INFINITE);break;}
 }
 }
 if(state->clean&&!state->restart)return 0;
 if(GetTickCount64()-started>300000)failures=0;
 if(!state->restart&&++failures>2)throw W(L"Повторный сбой. Наблюдение остановлено. Запустите Lite Antivirus вручную.");
 tray=tray&&!state->restart;recovery=true;
 if(state->watch&&!monitor::enabled){
 if(!loaded){
 auto root=known(FOLDERID_LocalAppData);require(!root.empty());home=fs::path(root)/L"LiteAntivirus";
 loadDB();updates::init();loaded=true;
 }
 monitor::start();
 }
 }
}
}
