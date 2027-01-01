#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <commdlg.h>
#include <objidl.h>
#include <gdiplus.h>
#include <algorithm>
#include <atomic>
#include <array>
#include <string>
#include <string_view>
#include <vector>
#include <set>
#include <mutex>
#include <thread>
#include <map>
#include <deque>
#include <fstream>
#include <filesystem>
#include <memory>
#include <sstream>
#include <cwctype>
namespace fs=std::filesystem;
using W=std::wstring;
#include "reputation.h"
using Bytes=std::vector<unsigned char>;
using u64=unsigned long long;
using Lock=std::lock_guard<std::mutex>;
constexpr u64 MiB=1048576, MaxFile=15ull*1024*MiB,TTL=900;
constexpr UINT Refresh=WM_APP+1, Notify=WM_APP+2, Tray=WM_APP+3;
inline HWND window=nullptr;
inline fs::path home;
inline void require(bool ok,std::wstring_view msg=L"Ошибка Windows"){if(!ok) throw W(msg)+L" ("+std::to_wstring(GetLastError())+L")";}
struct File{
 HANDLE h;
 explicit File(HANDLE v):h(v){require(v!=INVALID_HANDLE_VALUE&&v,L"Не удалось открыть файл");}
 File(const File&)=delete;
 ~File(){CloseHandle(h);}
 u64 size(){LARGE_INTEGER n;require(GetFileSizeEx(h,&n));return n.QuadPart;}
 void write(const void* p,DWORD n){DWORD got;require(WriteFile(h,p,n,&got,nullptr)&&got==n,L"Ошибка записи");}
 void read(void* p,DWORD n){DWORD got;require(ReadFile(h,p,n,&got,nullptr)&&got==n,L"Ошибка чтения");}
 void erase(){FILE_DISPOSITION_INFO d{TRUE};require(SetFileInformationByHandle(h,FileDispositionInfo,&d,sizeof d),L"Не удалось убрать файл");}
};
inline u64 now(){FILETIME f;GetSystemTimeAsFileTime(&f);return ((u64(f.dwHighDateTime)<<32)|f.dwLowDateTime)/10000000;}
inline W known(REFKNOWNFOLDERID id){
 PWSTR p=nullptr;if(FAILED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&p)))return {};
 W s=p;CoTaskMemFree(p);return s;
}
inline W hex(const unsigned char* b,size_t n){
 const wchar_t* a=L"0123456789abcdef";W s;s.reserve(n*2);
 for(size_t i=0;i<n;++i){s+=a[b[i]>>4];s+=a[b[i]&15];}return s;
}
struct SHA{
 BCRYPT_HASH_HANDLE h=nullptr;
 SHA(){static auto alg=[](){BCRYPT_ALG_HANDLE a=nullptr;require(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0);return a;}();
 require(BCryptCreateHash(alg,&h,nullptr,0,nullptr,0,0)>=0);}
 void add(unsigned char* b,size_t n){require(BCryptHashData(h,b,n,0)>=0);}
 W finish(){unsigned char b[32];require(BCryptFinishHash(h,b,32,0)>=0);return hex(b,32);}
 ~SHA(){BCryptDestroyHash(h);}
};
inline std::atomic<bool> gaming=false;
inline std::atomic<bool> stopping=false,paused=false,cancelled=false,scanning=false,busy=false;
inline std::atomic<int> watchers=0;
inline std::atomic<u64> checked=0,skips=0,hits=0,liveCount=0,liveSkipped=0,progress=0;
inline std::mutex guard;
inline std::set<W> signatures;
inline std::mutex dbMutex;
inline const BYTE* packed=nullptr;
inline size_t packedCount=0;
inline bool packedContains(const BYTE*k){
 size_t lo=0,hi=packedCount;
 while(lo<hi){size_t m=lo+(hi-lo)/2;int cmp=memcmp(k,packed+m*32,32);
 if(!cmp)return true;
 if(cmp<0)hi=m;else lo=m+1;}
 return false;
}
inline bool inPacked(const W&hash){
 if(hash.size()!=64||!packedCount)return false;
 BYTE k[32]{};
 for(int i=0;i<64;i++){
 auto c=hash[i];int v=c>=L'0'&&c<=L'9'?c-L'0':c>=L'a'&&c<=L'f'?c-L'a'+10:-1;
 if(v<0)return false;
 k[i/2]=BYTE((k[i/2]<<4)|v);
 }
 return packedContains(k);
}
inline bool knownBad(const W&hash){if(inPacked(hash))return true;Lock l(dbMutex);return signatures.count(hash);}
// MD5 only selects candidates for SHA-256 review. It is never a verdict.
inline const BYTE* mdIndex=nullptr;
inline size_t mdCount=0;
inline DWORD mdOffset(unsigned i){
 DWORD n;memcpy(&n,mdIndex+4*i,4);return n;
}
inline const BYTE* mdEntry(size_t i){return mdIndex+65537*4+i*16;}
using MdKey=std::array<BYTE,16>;
inline std::vector<std::vector<MdKey>> mdUpdates;
inline bool embeddedMatch(const BYTE* key){
 if(!mdIndex)return false;
 unsigned bucket=unsigned(key[0])*256+key[1];
 size_t lo=mdOffset(bucket),hi=mdOffset(bucket+1);
 if(hi>mdCount)return false;
 while(lo<hi){
 size_t mid=(lo+hi)/2;int c=memcmp(key,mdEntry(mid),16);
 if(!c)return true;
 if(c<0)hi=mid;else lo=mid+1;
 }
 return false;
}
inline bool prefilterMatch(const BYTE* key){
 if(embeddedMatch(key))return true;
 MdKey k;memcpy(k.data(),key,k.size());
 Lock l(dbMutex);
 for(const auto& index:mdUpdates)if(std::binary_search(index.begin(),index.end(),k))return true;
 return false;
}
struct CandidateHash{
 BCRYPT_HASH_HANDLE h=nullptr;
 explicit CandidateHash(bool needed){
 if(!needed||!mdIndex)return;
 static auto alg=[](){BCRYPT_ALG_HANDLE a=nullptr;BCryptOpenAlgorithmProvider(&a,BCRYPT_MD5_ALGORITHM,nullptr,0);return a;}();
 if(alg)BCryptCreateHash(alg,&h,nullptr,0,nullptr,0,0);
 }
 ~CandidateHash(){if(h)BCryptDestroyHash(h);}
 void add(BYTE* data,DWORD n){if(h&&BCryptHashData(h,data,n,0)<0){BCryptDestroyHash(h);h=nullptr;}}
 bool finish(){BYTE k[16];return h&&BCryptFinishHash(h,k,16,0)>=0&&prefilterMatch(k);}
};
inline size_t dbSize(){Lock l(dbMutex);size_t n=signatures.size()+packedCount+mdCount;for(auto& part:mdUpdates)n+=part.size();return n;}
inline std::map<W,std::shared_ptr<File>> blocked;
inline std::map<W,ULONGLONG> recheckAt;
inline bool locked(const W&p){Lock l(guard);return blocked.count(p);}
struct ScriptHold { W hash;std::shared_ptr<File> handle; };
inline std::map<W,ScriptHold> scriptHolds;
inline std::atomic<bool> preventScriptRun=false;
inline bool scriptHeld(const W&p){Lock l(guard);return scriptHolds.count(p);}
inline void release(const W&p){Lock l(guard);blocked.erase(p);scriptHolds.erase(p);}
struct Match{W path,hash,reason;};
inline std::atomic<u64> suspicious=0;
inline constexpr UINT Suspect=WM_APP+7;
inline std::deque<Match> matches,reviews;
inline void forgetReview(const W&p){
 // Caller holds guard.
 reviews.erase(std::remove_if(reviews.begin(),reviews.end(),[&](auto&m){return m.path==p;}),reviews.end());
}
inline std::deque<W> events;
inline W lastResult,taskStatus,lastAlert;
inline void redraw(){if(window)PostMessageW(window,Refresh,0,0);}
inline void logEvent(W text){
 SYSTEMTIME t;GetLocalTime(&t);wchar_t ts[32];swprintf(ts,32,L"%02d:%02d    ",t.wHour,t.wMinute);
 Lock l(guard);events.emplace_front(W(ts)+text);if(events.size()>100)events.pop_back();
}
inline void loadDB(){
 auto md=FindResourceW(nullptr,MAKEINTRESOURCEW(103),RT_RCDATA);
 require(md,L"Нет индекса VirusShare");
 DWORD size=SizeofResource(nullptr,md);
 require(size>65537*4&&(size-65537*4)%16==0,L"Неверный размер индекса");
 mdIndex=static_cast<const BYTE*>(LockResource(LoadResource(nullptr,md)));
 mdCount=(size-65537*4)/16;
 require(mdIndex&&mdCount>=870000&&mdOffset(0)==0&&mdOffset(65536)==mdCount,L"Неполный индекс VirusShare");
 auto extra=FindResourceW(nullptr,MAKEINTRESOURCEW(102),RT_RCDATA);
 require(extra&&SizeofResource(nullptr,extra)%32==0,L"Неверный индекс");
 packed=static_cast<const BYTE*>(LockResource(LoadResource(nullptr,extra)));
 packedCount=SizeofResource(nullptr,extra)/32;
 require(packed&&packedCount>=60000,L"Пустой индекс");
 auto res=FindResourceW(nullptr,MAKEINTRESOURCEW(101),RT_RCDATA);
 require(res,L"База недоступна");auto data=(const char*)LockResource(LoadResource(nullptr,res));
 std::istringstream input(std::string(data,SizeofResource(nullptr,res)));std::string line;
 while(std::getline(input,line))if(line.size()>64&&line[64]==';'&&line.find_first_not_of("0123456789abcdefABCDEF")==64){
 W s(line.begin(),line.begin()+64);for(auto&c:s)c=towlower(c);signatures.insert(s);}
 // Standard 68-byte EICAR test file, digest only.
 signatures.insert(L"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
 require(signatures.size()>1000,L"Неполная база");
}
inline bool ordinary(DWORD a){return a!=INVALID_FILE_ATTRIBUTES&&!(a&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|0x40000|0x400000));}
inline W digestFile(File& f,bool manual=false,const std::atomic<bool>* running=nullptr,bool* candidate=nullptr,std::string* script=nullptr){
 CandidateHash extra(candidate!=nullptr);
 BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(f.h,&info)&&ordinary(info.dwFileAttributes));
 thread_local Bytes b(256*1024); SHA sha;
 u64 remaining=(u64(info.nFileSizeHigh)<<32)|info.nFileSizeLow;
 do{
 while(manual&&(paused||gaming)&&!cancelled&&!stopping)Sleep(100);
 if(stopping||(manual&&cancelled)||(running&&!*running))throw W(L"Остановлено");
 if(!remaining)break;
 DWORD n=0;require(ReadFile(f.h,b.data(),DWORD(std::min<u64>(remaining,b.size())),&n,nullptr)&&n,L"Неполное чтение файла");
 remaining-=n;
 sha.add(b.data(),n);extra.add(b.data(),n);
 if(script&&script->size()<512*1024)script->append(reinterpret_cast<const char*>(b.data()),std::min<size_t>(n,512*1024-script->size()));
 }while(remaining);
 BY_HANDLE_FILE_INFORMATION end{};
 require(GetFileInformationByHandle(f.h,&end)&&info.nFileSizeHigh==end.nFileSizeHigh&&info.nFileSizeLow==end.nFileSizeLow&&CompareFileTime(&info.ftLastWriteTime,&end.ftLastWriteTime)==0,L"Во время проверки файл изменился");
 if(candidate)*candidate=extra.finish();
 return sha.finish();
}
inline W digest(const W& p,bool manual=false,const std::atomic<bool>* running=nullptr,bool stable=false,bool* candidate=nullptr,std::string* script=nullptr){
 File f(CreateFileW(p.c_str(),GENERIC_READ,stable?FILE_SHARE_READ:FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 return digestFile(f,manual,running,candidate,script);
}
#include "scripts.h"
inline void (*reviewHash)(const W&,const W&)=nullptr;
inline void requestReview(const W&p,const W&hash){
 if(reviewHash)reviewHash(p,hash);
}
inline void holdMatch(const W&p,const W&hash,W reason,std::shared_ptr<File> hold){
 if(!hold)return;
 {Lock l(guard);
 forgetReview(p);if(blocked.count(p))return;
 matches.erase(std::remove_if(matches.begin(),matches.end(),[&](const Match&m){return m.path==p;}),matches.end());
 if(matches.size()>=256){blocked.erase(matches.back().path);matches.pop_back();}
 if(hold)blocked[p]=hold;
 recheckAt.erase(p);
 matches.push_front({p,hash,reason});lastAlert=fs::path(p).filename().wstring();}
 logEvent((locked(p)?W(L"Доступ заблокирован   ·   "):W(L"Угроза без блокировки   ·   "))+p);
 if(!reason.empty())logEvent(L"Подтверждено: "+reason+L" · "+p);
 if(window)PostMessageW(window,Notify,0,0);
}
inline void allowBriefly(const Match&m,ULONGLONG t){
 Lock l(guard);
 recheckAt[m.path]=t+30000;
 blocked.erase(m.path);
 matches.erase(std::remove_if(matches.begin(),matches.end(),[&](auto&v){return v.path==m.path&&v.hash==m.hash;}),matches.end());
}
inline std::vector<W> takeDue(ULONGLONG t){
 std::vector<W> due;Lock l(guard);
 for(auto i=recheckAt.begin();i!=recheckAt.end();){
 if(i->second<=t){due.push_back(i->first);i=recheckAt.erase(i);}else ++i;
 }
 return due;
}
inline bool guardableScript(const W&p){
 auto ext=fs::path(p).extension().wstring();
 return !_wcsicmp(ext.c_str(),L".bat")||!_wcsicmp(ext.c_str(),L".cmd")||!_wcsicmp(ext.c_str(),L".vbs");
}
inline std::shared_ptr<File> holdScript(const W&p,const W&hash){
 if(p.size()<4||p[1]!=L':'||GetDriveTypeW(p.substr(0,3).c_str())!=DRIVE_FIXED)return {};
 auto f=std::make_shared<File>(CreateFileW(p.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,
 FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
 require(digestFile(*f)==hash,L"Сценарий изменился");
 return f;
}
inline void inspect(const W&p,bool manual,const std::atomic<bool>* running=nullptr,W* completed=nullptr){
 if(scriptHeld(p)){if(manual){++checked;++suspicious;}return;}
 if(locked(p)){if(manual){++checked;++hits;}return;}
 bool mdHit=false;
 bool isScript=scripts::supported(p);std::string script;
 W hash=digest(p,manual,running,completed!=nullptr,&mdHit,isScript?&script:nullptr);
 if(completed)*completed=hash;
 if(manual)++checked;else ++liveCount;
 W why=mdHit||knownBad(hash)?L"Локальный отпечаток":isScript?scripts::checkBytes(std::move(script)):W{};
 if(why.empty())why=reputation::reason(p);
 bool alert=false,secured=false;
 bool prevent=preventScriptRun&&isScript&&!why.empty()&&guardableScript(p);
 std::shared_ptr<File> held;
 if(prevent)try{held=holdScript(p,hash);}catch(...){}

 {
 Lock l(guard);
 if(scriptHolds.count(p))return;
 if(isScript&&!manual&&!why.empty()&&!blocked.count(p)){
 alert=std::none_of(reviews.begin(),reviews.end(),[&](const Match&m){return m.path==p&&m.hash==hash;});
 if(alert)lastAlert=fs::path(p).filename().wstring()+L" · "+why;
 }
 forgetReview(p);
 if(!why.empty()&&!blocked.count(p)){
 if(held&&preventScriptRun&&scriptHolds.size()<128&&!stopping){
 scriptHolds.emplace(p,ScriptHold{hash,std::move(held)});secured=true;
 }
 if(reviews.size()>=128){
 auto evict=std::find_if(reviews.rbegin(),reviews.rend(),[](const Match&m){return !scriptHolds.count(m.path);});
 if(evict!=reviews.rend())reviews.erase(std::prev(evict.base()));
 }
 reviews.push_front({p,hash,why});
 }
 }
 if(prevent)logEvent(W(secured?L"Чтение сценария заблокировано · ":L"Сценарий не удалось заблокировать · ")+p);
 if(alert){
 if(!prevent)logEvent(L"Подозрительный скрипт · "+why+L" · "+p);
 if(window)PostMessageW(window,Suspect,0,0);
 }
 if(!why.empty()){
 if(manual)++suspicious;
 if(!completed)requestReview(p,hash);
 }
}
inline std::vector<W> folders(){return {known(FOLDERID_Downloads),known(FOLDERID_Desktop),known(FOLDERID_Startup),known(FOLDERID_Documents),known(FOLDERID_CommonStartup),known(FOLDERID_PublicDesktop),known(FOLDERID_Pictures)};}
inline void scan(std::vector<W> dirs,W title){
 SetThreadPriority(GetCurrentThread(),THREAD_MODE_BACKGROUND_BEGIN);
 std::vector<W> retry;
 auto miss=[](const W&p,W reason){++skips;logEvent(reason+L" · "+p);};
 auto one=[&](const W&p){try{inspect(p,true);}catch(...){if(!cancelled){if(retry.size()<4096)retry.push_back(p);else miss(p,L"Ошибка чтения");}}};
 try{
 while(!dirs.empty()&&!cancelled&&!stopping){
 W p=dirs.back();dirs.pop_back();DWORD a=GetFileAttributesW(p.c_str());
 if(p.empty()||!ordinary(a)){miss(p,L"Недоступно или ссылка");continue;}
 if(!(a&FILE_ATTRIBUTE_DIRECTORY)){one(p);continue;}
 std::error_code ec;
 for(fs::directory_iterator it(p,ec),end;!ec&&it!=end&&!cancelled&&!stopping;it.increment(ec)){
 while((paused||gaming)&&!cancelled&&!stopping)Sleep(100);
 auto name=it->path();if(name==home){miss(name.wstring(),L"Хранилище карантина");continue;}
 a=GetFileAttributesW(name.c_str());
 if(!ordinary(a))miss(name.wstring(),L"Ссылка или облачный объект");
 else if(a&FILE_ATTRIBUTE_DIRECTORY)dirs.push_back(name.wstring());
 else one(name.wstring());
 }
 if(ec)miss(p,L"Ошибка чтения папки "+std::to_wstring(ec.value()));
 }
 }catch(...){++skips;}
 for(int pass=0;pass<2&&!retry.empty()&&!cancelled&&!stopping;pass++){
 Sleep(400+pass*600);std::vector<W> todo;todo.swap(retry);
 for(auto&p:todo){if(cancelled||stopping)break;
 try{inspect(p,true);}catch(...){if(pass)miss(p,L"Не прочитан после повторов");else retry.push_back(p);}}
 }
 W s=(cancelled?L"Остановлено":hits?L"Обнаружена угроза":suspicious?L"Есть файлы для разбора":skips?L"Проверено частично":checked?L"Угроз не найдено":L"Файлов нет")+W(L"   ·   ")+std::to_wstring(checked)+L" файлов   ·   "+std::to_wstring(skips)+L" пропущено";
 {Lock l(guard);lastResult=s;}
 logEvent(title+L"   ·   "+s);scanning=false;redraw();
}
inline bool budget(DWORD rate,SIZE_T mb){
 HANDLE job=CreateJobObjectW(nullptr,nullptr);
 if(!job)return false;
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
 lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
 JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cap{};
 cap.ControlFlags=JOB_OBJECT_CPU_RATE_CONTROL_ENABLE|JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
 cap.CpuRate=rate;
 bool ok=SetInformationJobObject(job,JobObjectExtendedLimitInformation,&lim,sizeof lim)
 &&SetInformationJobObject(job,JobObjectCpuRateControlInformation,&cap,sizeof cap)
 &&AssignProcessToJobObject(job,GetCurrentProcess());
 CloseHandle(job);
 bool ws=SetProcessWorkingSetSizeEx(GetCurrentProcess(),1<<20,mb<<20,QUOTA_LIMITS_HARDWS_MAX_ENABLE);
 return ok&&ws;
}
