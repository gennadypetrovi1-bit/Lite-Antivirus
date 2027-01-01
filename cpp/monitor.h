#pragma once
#include "defense.h"
#include "downloads.h"
#include <condition_variable>
namespace monitor {
inline std::atomic<bool> enabled=false;
inline std::vector<std::thread> threads;
inline std::mutex mux;
inline std::condition_variable queueReady;
inline HANDLE shutdownEvent=nullptr;
inline std::map<W,ULONGLONG> queue;
// Script notifications must not wait behind multi-gigabyte downloads.
inline std::map<W,ULONGLONG> scriptQueue;
inline std::condition_variable scriptReady;
inline void enqueueScript(const W&path,bool saved){
 Lock l(mux);
 if(scriptQueue.size()>=2048&&!scriptQueue.count(path)){++liveSkipped;return;}
 scriptQueue[path]=GetTickCount64()+(saved?0:80);
 scriptReady.notify_one();
}
inline void initialScripts(const W&root){
 std::error_code ec;
 for(fs::directory_iterator it(root,ec),end;!ec&&it!=end&&enabled&&!stopping;it.increment(ec)){
 const auto& p=it->path();
 if(scripts::supported(p.wstring()))enqueueScript(p.wstring(),false);
 }
 if(ec){++liveSkipped;logEvent(L"Не удалось прочитать папку · "+root);}
}
inline void scriptWorker(){
 SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_BELOW_NORMAL);
 while(enabled&&!stopping){
 W p;
 {
 std::unique_lock<std::mutex> l(mux);
 if(scriptQueue.empty())scriptReady.wait(l,[]{return !enabled||stopping||!scriptQueue.empty();});
 if(!enabled||stopping)return;
 auto it=std::min_element(scriptQueue.begin(),scriptQueue.end(),[](auto&a,auto&b){return a.second<b.second;});
 if(it==scriptQueue.end())continue;
 auto now=GetTickCount64();
 if(it->second>now){scriptReady.wait_for(l,std::chrono::milliseconds(it->second-now));continue;}
 p=it->first;scriptQueue.erase(it);
 }
 auto a=GetFileAttributesW(p.c_str());
 if(!ordinary(a)||a&FILE_ATTRIBUTE_DIRECTORY)continue;
 try{inspect(p,false,&enabled);}catch(...){++liveSkipped;logEvent(L"Скрипт недоступен · "+p);}
 }
}
inline void watch(W root){
 if(root.empty())return;
 try{
 File dir(CreateFileW(root.c_str(),FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OVERLAPPED,nullptr));
 File event(CreateEventW(nullptr,TRUE,FALSE,nullptr));
 alignas(DWORD) unsigned char buf[32768];
 bool registered=false;
 while(enabled&&!stopping){
 OVERLAPPED ov{};ov.hEvent=event.h;ResetEvent(event.h);
 if(!ReadDirectoryChangesW(dir.h,buf,sizeof buf,TRUE,FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_LAST_WRITE|FILE_NOTIFY_CHANGE_SIZE,nullptr,&ov,nullptr))break;
 if(!registered){++watchers;registered=true;redraw();initialScripts(root);}
 if(shutdownEvent){HANDLE handles[]={event.h,shutdownEvent};WaitForMultipleObjects(2,handles,FALSE,INFINITE);}
 else while(enabled&&!stopping&&WaitForSingleObject(event.h,300)==WAIT_TIMEOUT){}
 if(stopping||!enabled){CancelIoEx(dir.h,&ov);DWORD dummy;GetOverlappedResult(dir.h,&ov,&dummy,TRUE);break;}
 DWORD n=0;if(!GetOverlappedResult(dir.h,&ov,&n,TRUE))break;
 if(!n){initialScripts(root);++liveSkipped;logEvent(L"Переполнение очереди. Запустите проверку папки.");continue;}
 for(DWORD off=0;off<n;){
 auto rec=reinterpret_cast<FILE_NOTIFY_INFORMATION*>(buf+off);
 W path=root+L"\\"+W(rec->FileName,rec->FileNameLength/2);
 defense::observe(path,rec->Action,GetTickCount64());
 if(rec->Action==FILE_ACTION_ADDED||rec->Action==FILE_ACTION_RENAMED_NEW_NAME||rec->Action==FILE_ACTION_MODIFIED){
 bool script=scripts::supported(path);if(script)enqueueScript(path,true);
 // Recheck after the editor has flushed and released the file.
 Lock l(mux);if(queue.size()<2048||queue.count(path))queue[path]=GetTickCount64()+(script?750:defense::lower(fs::path(path).extension().wstring())==L".exe"?650:1250);else ++liveSkipped;
 queueReady.notify_one();
 }
 if(!rec->NextEntryOffset)break;off+=rec->NextEntryOffset;
 }
 }
 if(registered)--watchers;
 }catch(...){}
 if(enabled&&!stopping){logEvent(L"Нет наблюдения   ·   "+root);redraw();}
}
inline void worker(){
 std::map<W,unsigned> retries;
 SetThreadPriority(GetCurrentThread(),THREAD_MODE_BACKGROUND_BEGIN);
 while(enabled&&!stopping){
 for(auto&path:takeDue(GetTickCount64())){
   Lock l(mux);queue[path]=0;
 }
 W p;
 {
 std::unique_lock<std::mutex> l(mux);if(!enabled||stopping)break;
 auto t=GetTickCount64(),next=t+1000;
 for(auto it=queue.begin();it!=queue.end();++it){
 if(it->second<=t){p=it->first;queue.erase(it);break;}
 next=std::min(next,it->second);
 }
 if(p.empty()){queueReady.wait_for(l,std::chrono::milliseconds(next-t));continue;}
 }
 auto a=GetFileAttributesW(p.c_str());if(a==INVALID_FILE_ATTRIBUTES||a&FILE_ATTRIBUTE_DIRECTORY){retries.erase(p);continue;}
 if(!ordinary(a)){++liveSkipped;continue;}
 try{
 W hash;bool download=downloads::candidate(p);
 inspect(p,false,&enabled,download?&hash:nullptr);
 if(preventScriptRun&&guardableScript(p)){
 bool retry=false;
 {Lock l(guard);retry=!scriptHolds.count(p)&&scriptHolds.size()<128&&!blocked.count(p)&&
 std::any_of(reviews.begin(),reviews.end(),[&](const Match&m){return m.path==p;});}
 if(retry&&retries.size()<2048&&++retries[p]<=5){
 Lock l(mux);if(queue.size()<2048)queue.emplace(p,GetTickCount64()+1000);else ++liveSkipped;
 continue;
 }
 }
 retries.erase(p);
 if(download&&enabled)downloads::enqueue(p,hash);
 }catch(...){
 if(enabled&&!stopping){
 unsigned limit=defense::lower(fs::path(p).extension().wstring())==L".exe"?60:guardableScript(p)?5:1;
 if(retries.size()<2048&&++retries[p]<=limit){Lock l(mux);if(queue.size()<2048)queue.emplace(p,GetTickCount64()+2000);else ++liveSkipped;}
 else{retries.erase(p);++liveSkipped;logEvent(L"Файл недоступен · "+p);}
 }
 }
 }
}
inline void start(){if(enabled.exchange(true))return;shutdownEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);for(auto&r:folders())threads.emplace_back(watch,r);threads.emplace_back(worker);threads.emplace_back(scriptWorker);threads.emplace_back([]{downloads::worker(enabled);});}
inline void stop(){{Lock l(mux);enabled=false;}if(shutdownEvent)SetEvent(shutdownEvent);queueReady.notify_all();scriptReady.notify_all();downloads::clear();for(auto&t:threads)if(t.joinable())t.join();threads.clear();if(shutdownEvent){CloseHandle(shutdownEvent);shutdownEvent=nullptr;}Lock l(mux);queue.clear();scriptQueue.clear();}
}
