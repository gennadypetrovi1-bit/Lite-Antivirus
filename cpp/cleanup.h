#pragma once
#include "vault.h"
namespace cleanup {
inline std::atomic<bool> searching=false,cancelSearch=false;
inline std::atomic<unsigned> visitedCount=0;
inline u64 deadline=0;
inline bool interrupted(){
 return stopping||cancelSearch||(deadline&&GetTickCount64()>=deadline);
}
struct Target{W path,hash;bool recent=false;};
struct Stats{unsigned found=0,removed=0,failed=0;};
inline Target identify(File& f,const vault::Item& item,u64& size){
 Bytes raw;auto stored=vault::header(f,item.record,&raw);
 require(stored.path==item.path&&stored.until==item.until);
 W key;
 if(stored.old){size=raw.size();SHA s;s.add(raw.data(),raw.size());key=s.finish();}
 else key=vault::decode(f,nullptr,raw,f.size(),&size);
 return {vault::show(item.path),key};
}
inline bool shortcutTo(const W&link,const W&dest){
 IShellLinkW* shell=nullptr;
 if(FAILED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&shell))))return false;
 IPersistFile* pf=nullptr;wchar_t path[32768]{};bool ok=false;
 if(SUCCEEDED(shell->QueryInterface(IID_PPV_ARGS(&pf)))){
 if(SUCCEEDED(pf->Load(link.c_str(),STGM_READ))&&shell->GetPath(path,32768,nullptr,SLGP_RAWPATH)==S_OK)
 ok=_wcsicmp(dest.c_str(),path)==0;
 pf->Release();
 }
 shell->Release();return ok;
}
inline W checkedHash(const W&p,bool remove,const W&expected={}){
 File f(CreateFileW(p.c_str(),GENERIC_READ|(remove?DELETE:0),remove?0:FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
 BY_HANDLE_FILE_INFORMATION b{};require(GetFileInformationByHandle(f.h,&b)&&ordinary(b.dwFileAttributes)&&b.nNumberOfLinks==1&&!(b.dwFileAttributes&(FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_DIRECTORY)));
 require(!_wcsicmp(vault::show(vault::real(f.h)).c_str(),p.c_str()),L"Путь изменился");
 W hash=digestFile(f);
 if(remove){require(hash==expected,L"Файл изменился");vault::zone(f.h,vault::real(f.h));f.erase();}
 return hash;
}
inline void search(const W&root,const Target&t,bool recent,std::vector<Target>&found,Stats&stats,u64 size,const W&skip={}){
 if(interrupted()||root.empty()||root.size()<4||!ordinary(GetFileAttributesW(root.c_str())))return;
 std::vector<fs::path> dirs{root};size_t visited=0;
 while(!dirs.empty()&&!interrupted()){
 auto dir=dirs.back();dirs.pop_back();std::error_code ec;
 for(fs::directory_iterator i(dir,ec),end;!ec&&i!=end;i.increment(ec)){
 if(interrupted())return;
 ++visitedCount;
 if(++visited>60000||found.size()>=24){++stats.failed;return;}
 auto p=i->path();auto a=GetFileAttributesW(p.c_str());if(!ordinary(a)||p==home||(!skip.empty()&&!_wcsicmp(p.c_str(),skip.c_str())))continue;
 if(a&FILE_ATTRIBUTE_DIRECTORY){if(!recent)dirs.push_back(p);continue;}
 try{
 if(recent){
 if(_wcsicmp(p.extension().c_str(),L".lnk"))continue;
 auto hash=checkedHash(p.wstring(),false);
 if(shortcutTo(p.wstring(),t.path))found.push_back({p.wstring(),hash,true});
 }else if(i->file_size()==size&&checkedHash(p.wstring(),false)==t.hash)found.push_back({p.wstring(),t.hash});
 }catch(...){++stats.failed;}
 }
 if(ec)++stats.failed;
 }
}
inline void recycle(const Target&t,u64 size,Stats&stats){
 IShellItem* bin=nullptr;
 if(FAILED(SHGetKnownFolderItem(FOLDERID_RecycleBinFolder,KF_FLAG_DEFAULT,nullptr,IID_PPV_ARGS(&bin)))){++stats.failed;return;}
 IEnumShellItems* it=nullptr;
 if(SUCCEEDED(bin->BindToHandler(nullptr,BHID_EnumItems,IID_PPV_ARGS(&it)))){
 IShellItem* item=nullptr;
 while(!interrupted()&&it->Next(1,&item,nullptr)==S_OK){
 PWSTR raw=nullptr;
 if(SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH,&raw))){
 W p=raw;CoTaskMemFree(raw);
 try{
 auto a=GetFileAttributesW(p.c_str());
 if(ordinary(a)&&!(a&FILE_ATTRIBUTE_DIRECTORY)&&fs::file_size(p)==size&&checkedHash(p,false)==t.hash){
 ++stats.found;
 if(MessageBoxW(window,(L"Удалить точную копию из корзины навсегда?\n"+p).c_str(),L"Lite Antivirus",MB_ICONWARNING|MB_YESNO|MB_DEFBUTTON2|MB_TOPMOST)==IDYES){
 require(checkedHash(p,false)==t.hash);
 IFileOperation* op=nullptr;
 require(SUCCEEDED(CoCreateInstance(CLSID_FileOperation,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&op))));
 BOOL aborted=TRUE;
 bool ok=SUCCEEDED(op->SetOperationFlags(FOF_SILENT|FOF_NOERRORUI|FOF_NOCONFIRMATION))&&SUCCEEDED(op->DeleteItem(item,nullptr))&&SUCCEEDED(op->PerformOperations())&&SUCCEEDED(op->GetAnyOperationsAborted(&aborted))&&!aborted;
 op->Release();if(ok&&!fs::exists(p))++stats.removed;else ++stats.failed;
 }
 }
 }catch(...){++stats.failed;}
 }else ++stats.failed;
 item->Release();
 }
 it->Release();
 }else ++stats.failed;
 bin->Release();
}
inline W purge(const vault::Item& item){
 u64 size=0;Target t;Stats stats;
 {
 File f(CreateFileW(item.record.c_str(),GENERIC_READ|DELETE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 t=identify(f,item,size);
 f.erase();}
 logEvent(L"Удалено из карантина · "+t.path);
 visitedCount=0;deadline=GetTickCount64()+30000;searching=true;
 struct Reset{~Reset(){searching=false;deadline=0;}}reset;
 if(window)PostMessageW(window,WM_APP+5,0,0);
 if(interrupted())return L"Файл удалён. Поиск копий остановлен.";
 if(!size)return L"Пустой файл удалён из карантина";
 struct Com{HRESULT result=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);~Com(){if(SUCCEEDED(result))CoUninitialize();}}com;
 std::vector<Target> found;
 std::error_code ec;W temp=fs::temp_directory_path(ec).wstring();if(!temp.empty()&&temp.back()==L'\\')temp.pop_back();
 W local=known(FOLDERID_LocalAppData);
 search(temp,t,false,found,stats,size);
 search(local,t,false,found,stats,size,temp);
 search(known(FOLDERID_RoamingAppData),t,false,found,stats,size);
 search(known(FOLDERID_LocalAppDataLow),t,false,found,stats,size);
 search(known(FOLDERID_Recent),t,true,found,stats,size);
 std::set<W> seen;
 for(auto&c:found)if(!interrupted()&&seen.insert(c.path).second){
 ++stats.found;
 if(MessageBoxW(window,((c.recent?W(L"Удалить ярлык Recent на этот файл?"):W(L"Удалить точную копию навсегда?"))+L"\n\n"+c.path).c_str(),L"Lite Antivirus",MB_ICONWARNING|MB_YESNO|MB_DEFBUTTON2|MB_TOPMOST)!=IDYES)continue;
 try{checkedHash(c.path,true,c.hash);++stats.removed;}catch(...){++stats.failed;}
 }
 if(!interrupted())recycle(t,size,stats);
 if(interrupted())return cancelSearch?L"Файл удалён. Поиск копий остановлен.":L"Файл удалён. Поиск копий ограничен 30 секундами.";
 return L"Карантин очищен для файла. Найдено: "+std::to_wstring(stats.found)+L", удалено: "+std::to_wstring(stats.removed)+L", ошибок: "+std::to_wstring(stats.failed);
}
}
