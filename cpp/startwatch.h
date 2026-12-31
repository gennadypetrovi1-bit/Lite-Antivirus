#pragma once

// Included inside sysguard after Status is defined.
template<class T> struct Ref{
 T* p=nullptr;
 ~Ref(){if(p)p->Release();}
 T* operator->(){return p;}
};
struct Str{BSTR p=nullptr;~Str(){SysFreeString(p);}};
struct Tasks{
 std::map<W,W> entries;
 int remaining=4096;
 bool limited=false;
 u64 until=0;
 void visit(ITaskFolder* folder,int depth){
 if(depth>32||--remaining<0||stopping){limited=true;return;}
 Ref<IRegisteredTaskCollection> tasks;
 LONG n=0;
 if(FAILED(folder->GetTasks(TASK_ENUM_HIDDEN,&tasks.p))||FAILED(tasks->get_Count(&n)))limited=true;
 VARIANT index{};index.vt=VT_I4;
 for(LONG i=1;i<=n;++i){
 if(stopping||--remaining<0){limited=true;return;}
 index.lVal=i;Ref<IRegisteredTask> task;Str xml,name;
 if(FAILED(tasks->get_Item(index,&task.p))||FAILED(task->get_Xml(&xml.p))||!xml.p){limited=true;continue;}
 if(!wcsstr(xml.p,L"LogonTrigger")&&!wcsstr(xml.p,L"BootTrigger"))continue;
 if(FAILED(task->get_Path(&name.p))||!name.p){limited=true;continue;}
 entries[W(L"Задача · ")+name.p]=fingerprint(xml.p);
 }
 Ref<ITaskFolderCollection> children;
 if(FAILED(folder->GetFolders(0,&children.p))||FAILED(children->get_Count(&n))){limited=true;return;}
 for(LONG i=1;i<=n&&!stopping&&remaining>0;++i){
 Ref<ITaskFolder> child;index.lVal=i;
 if(FAILED(children->get_Item(index,&child.p)))limited=true;
 else visit(child.p,depth+1);
 }
 }
 void refresh(){
 HRESULT hr=CoInitializeEx(nullptr,COINIT_MULTITHREADED);
 if(FAILED(hr)){limited=true;return;}
 struct Done{~Done(){CoUninitialize();}}done;
 Ref<ITaskService> scheduler;Ref<ITaskFolder> root;VARIANT empty{};
 Str slash;slash.p=SysAllocString(L"\\");
 if(!slash.p||FAILED(CoCreateInstance(CLSID_TaskScheduler,nullptr,CLSCTX_INPROC_SERVER,IID_ITaskService,(void**)&scheduler.p))||
 FAILED(scheduler->Connect(empty,empty,empty,empty))||FAILED(scheduler->GetFolder(slash.p,&root.p))){limited=true;return;}
 visit(root.p,0);
 }
};
inline void extra(Status&s,bool force){
 static Tasks cache;
 if(force||GetTickCount64()>=cache.until){
 Tasks next;next.refresh();next.until=GetTickCount64()+120000;cache=std::move(next);
 }
 s.limited=cache.limited;s.entries.insert(cache.entries.begin(),cache.entries.end());
 for(auto hive:{HKEY_LOCAL_MACHINE,HKEY_CURRENT_USER})for(auto key:{L"Shell",L"Userinit"}){
 wchar_t value[4096]{};DWORD len=sizeof value;
 auto rc=RegGetValueW(hive,L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",key,RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_NOEXPAND,nullptr,value,&len);
 if(!rc)s.entries[W(hive==HKEY_LOCAL_MACHINE?L"Winlogon · ПК · ":L"Winlogon · пользователь · ")+key]=fingerprint(value);
 else if(rc!=ERROR_FILE_NOT_FOUND&&rc!=ERROR_PATH_NOT_FOUND)s.limited=true;
 }
 for(auto name:{L"EnableLUA",L"ConsentPromptBehaviorAdmin",L"ConsentPromptBehaviorUser",L"PromptOnSecureDesktop"}){
 auto val=policy(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",name);
 if(val==-2)s.limited=true;
 else s.entries[W(L"UAC · ")+name]=fingerprint(std::to_wstring(val));
 }
 wchar_t win[MAX_PATH]{},sys[MAX_PATH]{};
 if(!GetWindowsDirectoryW(win,MAX_PATH)||!GetSystemDirectoryW(sys,MAX_PATH)){s.limited=true;return;}
 struct Saved{W meta,hash;u64 until;};
 static std::map<W,Saved> saved;
 for(auto name:{L"sethc.exe",L"utilman.exe",L"consent.exe",L"winlogon.exe",L"explorer.exe",L"osk.exe",L"Taskmgr.exe"}){
 W path=(fs::path(_wcsicmp(name,L"explorer.exe")?sys:win)/name).wstring();
 try{
 HANDLE raw=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(raw==INVALID_HANDLE_VALUE&&GetLastError()==ERROR_FILE_NOT_FOUND)continue;
 File file(raw);BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(raw,&info));
 W meta;
 for(auto part:{info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow,info.nFileSizeHigh,info.nFileSizeLow,info.ftLastWriteTime.dwHighDateTime,info.ftLastWriteTime.dwLowDateTime})meta+=std::to_wstring(part)+L"/";
 auto& rec=saved[path];
 if(force||rec.meta!=meta||GetTickCount64()>=rec.until)rec={meta,digestFile(file),GetTickCount64()+3600000};
 s.entries[W(L"Windows · ")+name]=rec.hash;
 }catch(...){s.limited=true;}
 }
}
