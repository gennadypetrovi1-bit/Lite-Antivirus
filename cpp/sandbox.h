#pragma once
#include "defense.h"
#include "vault.h"
#include <userenv.h>
#include <sddl.h>
namespace sandbox {
inline std::atomic<bool> active=false,stop=false;
struct Handle {
 HANDLE h=nullptr;
 explicit Handle(HANDLE value):h(value){require(h&&h!=INVALID_HANDLE_VALUE,L"Не удалось получить дескриптор");}
 ~Handle(){CloseHandle(h);}
 Handle(const Handle&)=delete;
};
inline bool elevated(){
 HANDLE h=nullptr;require(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&h));Handle token(h);
 TOKEN_ELEVATION state{};DWORD len=0;
 require(GetTokenInformation(h,TokenElevation,&state,sizeof(state),&len));return state.TokenIsElevated;
}
inline bool archive(File& src){
 require(SetFilePointerEx(src.h,{},nullptr,FILE_BEGIN));
 Bytes data(size_t(std::min<u64>(4*MiB,src.size())));src.read(data.data(),data.size());
 for(Bytes sig:{Bytes{0x37,0x7a,0xbc,0xaf,0x27,0x1c},Bytes{'R','a','r','!',26,7},Bytes{'P','K',3,4}})
 if(std::search(data.begin(),data.end(),sig.begin(),sig.end())!=data.end())return true;
 return false;
}
struct Profile {
 PSID sid=nullptr;
 W name;
 Profile(){
 BYTE random[12];require(BCryptGenRandom(nullptr,random,12,BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0);
 name=L"LiteAntivirus."+hex(random,12);
 HRESULT hr=CreateAppContainerProfile(name.c_str(),L"Lite Antivirus",L"Isolated run",nullptr,0,&sid);
 if(FAILED(hr))throw W(L"AppContainer недоступен. Запуск отменён. HRESULT ")+std::to_wstring(DWORD(hr));
 }
 fs::path directory(){
 PWSTR str=nullptr,dir=nullptr;
 require(ConvertSidToStringSidW(sid,&str));
 HRESULT hr=GetAppContainerFolderPath(str,&dir);LocalFree(str);
 require(SUCCEEDED(hr)&&dir,L"Нет папки AppContainer");
 fs::path base(dir);CoTaskMemFree(dir);
 auto p=base/L"LocalState";fs::create_directories(p);
 require(ordinary(GetFileAttributesW(p.c_str())));
 return p;
 }
 ~Profile(){if(sid)FreeSid(sid);if(FAILED(DeleteAppContainerProfile(name.c_str())))logEvent(L"Windows не удалила профиль "+name);}
};
struct Attributes {
 Bytes storage;
 LPPROC_THREAD_ATTRIBUTE_LIST ptr=nullptr;
 Attributes(){
 SIZE_T n=0;InitializeProcThreadAttributeList(nullptr,1,0,&n);storage.resize(n);
 ptr=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
 require(InitializeProcThreadAttributeList(ptr,1,0,&n));
 }
 ~Attributes(){DeleteProcThreadAttributeList(ptr);}
};
inline W activity(u64 cpu,u64 writes,u64 bytes,u64 ms){
 if(writes>300&&bytes>8*MiB)return L"массовая запись файлов";
 if(bytes>256*MiB)return L"слишком большой объём записи";
 if(ms>=10000&&cpu>=ms*10000*3/10)return L"длительная нагрузка CPU";
 return {};
}
// Read-only check of output inside this run's private profile, without following links.
inline W inspectOutput(const fs::path&root,std::map<W,u64>&seen){
 std::vector<fs::path> pending{root};size_t count=0;u64 budget=16*MiB;
 while(!pending.empty()){
 auto dir=pending.back();pending.pop_back();std::error_code ec;
 for(fs::directory_iterator it(dir,ec),end;!ec&&it!=end;it.increment(ec)){
 if(++count>1024)return L"слишком много распакованных объектов";
 auto p=it->path();if(p==root/L"Program.exe")continue;
 WIN32_FILE_ATTRIBUTE_DATA a{};
 if(!GetFileAttributesExW(p.c_str(),GetFileExInfoStandard,&a))continue;
 if(!ordinary(a.dwFileAttributes))return L"ссылка в папке распаковки";
 if(a.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){pending.push_back(p);continue;}
 auto ext=defense::lower(p.extension().wstring());
 if(!scripts::supported(p.wstring())&&ext!=L".dll"&&ext!=L".exe"&&ext!=L".scr"&&ext!=L".msi")continue;
 u64 stamp=(u64(a.ftLastWriteTime.dwHighDateTime)<<32)|a.ftLastWriteTime.dwLowDateTime;
 auto key=p.wstring();if(seen.count(key)&&seen.at(key)==stamp)continue;
 if(a.nFileSizeHigh||a.nFileSizeLow>budget)return L"лимит проверки распакованного кода";
 budget-=a.nFileSizeLow;
 try{
 File f(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 if(!vault::inside(vault::show(vault::real(f.h)),root.wstring()))return L"выход за каталог распаковки";
 if(knownBad(digestFile(f)))return L"распакованный файл в локальном списке, без подтверждения";
 if(scripts::supported(key)){
 require(SetFilePointerEx(f.h,{},nullptr,FILE_BEGIN));
 if(!scripts::checkOpen(f).empty())return L"подозрительный распакованный сценарий";
 }
 seen[key]=stamp;
 }catch(...){continue;}
 }
 }
 return {};
}
inline W execute(File& src,bool isArchive){
 require(!elevated(),L"Изолированный запуск доступен только из обычного окна");
 Profile profile;auto dir=profile.directory();auto exe=dir/L"Program.exe";
 require(src.size()<=512*MiB,L"Для пробного запуска лимит 512 МиБ");
 require(SetFilePointerEx(src.h,{},nullptr,FILE_BEGIN));
 {
 File copy(CreateFileW(exe.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 Bytes data(256*1024);DWORD n;
 for(;;){require(ReadFile(src.h,data.data(),data.size(),&n,nullptr));if(!n)break;copy.write(data.data(),n);}
 }
 Handle job(CreateJobObjectW(nullptr,nullptr));
 Handle port(CreateIoCompletionPort(INVALID_HANDLE_VALUE,nullptr,0,1));
 JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc{job.h,port.h};
 require(SetInformationJobObject(job.h,JobObjectAssociateCompletionPortInformation,&assoc,sizeof assoc));
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
 auto& basic=limits.BasicLimitInformation;
 basic.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_JOB_MEMORY|JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
 basic.ActiveProcessLimit=1;limits.JobMemoryLimit=256*MiB;
 require(SetInformationJobObject(job.h,JobObjectExtendedLimitInformation,&limits,sizeof limits),L"Нет ограничения памяти");
 JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cap{};
 cap.ControlFlags=JOB_OBJECT_CPU_RATE_CONTROL_ENABLE|JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;cap.CpuRate=2000;
 require(SetInformationJobObject(job.h,JobObjectCpuRateControlInformation,&cap,sizeof cap),L"Windows не разрешила ограничить CPU");
 SECURITY_CAPABILITIES caps{};caps.AppContainerSid=profile.sid;
 Attributes list;
 require(UpdateProcThreadAttribute(list.ptr,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof caps,nullptr,nullptr));
 STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=list.ptr;
 PROCESS_INFORMATION pi{};
 wchar_t win[MAX_PATH]{};require(GetWindowsDirectoryW(win,MAX_PATH));
 W env;
 for(W entry:{L"LOCALAPPDATA="+known(FOLDERID_LocalAppData),W(L"SystemRoot=")+win,W(L"TEMP=")+dir.wstring(),W(L"TMP=")+dir.wstring(),W(L"windir=")+win}){env+=entry;env+=L'\0';}
 env+=L'\0';W cmd=L"\""+exe.wstring()+L"\"";
 if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|BELOW_NORMAL_PRIORITY_CLASS,env.data(),dir.c_str(),&si.StartupInfo,&pi)){
 auto err=GetLastError();
 throw W(L"Изолированный запуск отклонён Windows: ")+std::to_wstring(err);
 }
 Handle process(pi.hProcess),thread(pi.hThread);
 try{
 require(AssignProcessToJobObject(job.h,process.h),L"Не удалось включить лимиты");
 HANDLE h=nullptr;require(OpenProcessToken(process.h,TOKEN_QUERY,&h));Handle token(h);
 DWORD isolated=0,len=0;
 require(GetTokenInformation(h,TokenIsAppContainer,&isolated,sizeof isolated,&len)&&isolated,L"Нет изоляции процесса");
 require(ResumeThread(thread.h)==1);
 }catch(...){TerminateProcess(process.h,1);WaitForSingleObject(process.h,2000);throw;}
 active=true;redraw();
 struct End {~End(){active=false;redraw();}} end;
 u64 start=GetTickCount64(),last=start,cpu=0,bytes=0,writes=0;
 W why;std::map<W,u64> seen;auto nextCheck=start+1000;
 while(why.empty()){
 DWORD event=0;ULONG_PTR key=0;OVERLAPPED* ov=nullptr;
 if(GetQueuedCompletionStatus(port.h,&event,&key,&ov,200)){
 if(event==JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT)why=L"попытка запуска дочернего процесса";
 if(event==JOB_OBJECT_MSG_JOB_MEMORY_LIMIT||event==JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT)why=L"лимит памяти";
 }
 if(stop||stopping)why=L"остановлено пользователем";
 auto t=GetTickCount64();
 if(t-start>=120000)why=L"лимит двух минут";
 if(t-last>=10000){
 JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION a{};
 require(QueryInformationJobObject(job.h,JobObjectBasicAndIoAccountingInformation,&a,sizeof a,nullptr));
 u64 amount=a.BasicInfo.TotalUserTime.QuadPart+a.BasicInfo.TotalKernelTime.QuadPart;
 W signal=activity(amount-cpu,a.IoInfo.WriteOperationCount-writes,a.IoInfo.WriteTransferCount-bytes,t-last);
 if(!signal.empty())why=signal;
 cpu=amount;bytes=a.IoInfo.WriteTransferCount;writes=a.IoInfo.WriteOperationCount;last=t;
 }
 bool done=WaitForSingleObject(process.h,0)==WAIT_OBJECT_0;
 if(why.empty()&&(done||t>=nextCheck)){why=inspectOutput(dir,seen);nextCheck=t+1000;}
 if(done)break;
 }
 if(!why.empty()){TerminateJobObject(job.h,1);WaitForSingleObject(process.h,3000);return L"Остановлено: "+why;}
 DWORD exitCode=0;GetExitCodeProcess(process.h,&exitCode);
 return (isArchive?W(L"SFX"):W(L"EXE"))+L" завершён в изоляции. Код: "+std::to_wstring(exitCode);
}
}
