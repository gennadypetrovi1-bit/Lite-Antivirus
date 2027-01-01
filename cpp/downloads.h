#pragma once
#include "cloud.h"
#include <condition_variable>
namespace downloads {
inline std::atomic<bool> automatic=true;
struct Job{W path,hash;int service;};
struct Report{W message;bool alert=false;u64 until=0;};
inline std::mutex mutex;
inline std::condition_variable wake;
inline std::deque<Job> jobs;
inline std::map<W,Report> cache[2];
inline u64 next[2]{};
inline W label(int i){return i?L"VirusTotal":L"Kaspersky";}
inline bool candidate(const W&p){
 if(_wcsicmp(fs::path(p).extension().c_str(),L".exe"))return false;
 static W dir=known(FOLDERID_Downloads);
 if(!dir.empty()&&vault::inside(p,dir))return true;
 HANDLE raw=CreateFileW((p+L":Zone.Identifier").c_str(),GENERIC_READ,7,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(raw==INVALID_HANDLE_VALUE)return false;
 File zone(raw);
 char b[2048];DWORD n=0;if(!ReadFile(zone.h,b,sizeof b,&n,nullptr))return false;
 std::string info(b,n);return info.find("ZoneId=3")!=std::string::npos||info.find("ZoneId=4")!=std::string::npos;
}
inline void enqueue(const W&p,const W&hash){
 if(hash.empty())return;

 if(!automatic)return;
 Lock lock(mutex);Lock keys(cloud::keyMutex);
 if(cloud::keys[0].empty()||cloud::keys[1].empty())return;
 for(int i=0;i<2;++i){
 if(jobs.size()>=256){logEvent(L"Очередь онлайн-проверки заполнена · "+p);break;}
 if(std::none_of(jobs.begin(),jobs.end(),[&](auto&j){return j.service==i&&j.path==p&&j.hash==hash;}))
 jobs.push_back({p,hash,i});
 }
 wake.notify_one();
}
inline void apply(const Job&j,const Report&r,const std::atomic<bool>&enabled){
 if(!enabled||stopping||!automatic)return;
 logEvent(label(j.service)+L" · "+fs::path(j.path).filename().wstring()+L" · "+r.message);
 if(!r.alert||locked(j.path)||j.service<0||j.service>1)return;
 auto now=GetTickCount64();
 const auto& other=cache[1-j.service];
 auto verdict=other.find(j.hash);
 if(r.until<=now||verdict==other.end()||!verdict->second.alert||verdict->second.until<=now)return;
 std::shared_ptr<File> guarded;
 {Lock l(guard);auto it=scriptHolds.find(j.path);
 if(it!=scriptHolds.end()&&it->second.hash==j.hash){
 guarded=it->second.handle;scriptHolds.erase(it);
 }}
 if(guarded){holdMatch(j.path,j.hash,L"Kaspersky Red и VirusTotal (3+)",guarded);return;}
 // Never act on a different file which replaced the download during the request.
 try{
 auto file=std::make_shared<File>(CreateFileW(j.path.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
 if(digestFile(*file,false,&enabled)!=j.hash||!automatic||!enabled)return;
 holdMatch(j.path,j.hash,L"Kaspersky Red и VirusTotal (3+)",file);
 }catch(...){logEvent(L"Онлайн-предупреждение, блокировка не подтверждена · "+j.path);}
}
inline void worker(const std::atomic<bool>&enabled){
 SetThreadPriority(GetCurrentThread(),THREAD_MODE_BACKGROUND_BEGIN);
 while(enabled&&!stopping){
 try{
 Job j;Report result;
 {
 std::unique_lock<std::mutex> l(mutex);
 if(!automatic)jobs.clear();
 auto now=GetTickCount64();u64 delay=60000;
 auto it=jobs.begin();
 for(;it!=jobs.end();++it){
 int i=it->service;auto entry=cache[i].find(it->hash);
 if(entry!=cache[i].end()&&entry->second.until>now){result=entry->second;break;}
 if(now>=next[i])break;
 delay=std::min(delay,next[i]-now);
 }
 if(it==jobs.end()){
 if(enabled&&!stopping)wake.wait_for(l,std::chrono::milliseconds(delay));
 continue;
 }
 j=*it;jobs.erase(it);
 }
 int i=j.service;
 if(!result.until){
 W key;{Lock keys(cloud::keyMutex);key=cloud::keys[i];}
 if(key.empty()||!automatic||!enabled)continue;
 DWORD code=0;next[i]=GetTickCount64()+16000;
 try{result.message=cloud::query(i,j.hash,key,&result.alert,&code);}
 catch(...){result.message=L"Не удалось получить отчёт";}
 if(code==429)next[i]=GetTickCount64()+3600000;
 if(code==200||code==404){
 result.until=GetTickCount64()+3600000;
 if(cache[i].size()>=128)cache[i].erase(cache[i].begin());
 cache[i][j.hash]=result;
 }
 }
 apply(j,result,enabled);redraw();
 }catch(...){logEvent(L"Ошибка фоновой онлайн-проверки");}
 }
}
inline void clear(){
 Lock lock(mutex);jobs.clear();wake.notify_all();
}
}
