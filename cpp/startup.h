#pragma once
#include "core.h"
namespace startup {
inline fs::path shortcut(){
 auto dir=known(FOLDERID_Startup);
 require(!dir.empty(),L"Не найдена папка автозагрузки");
 return fs::path(dir)/L"Lite Antivirus (user).lnk";
}
inline W executable(){
 wchar_t exe[32768]{};auto n=GetModuleFileNameW(nullptr,exe,32768);
 require(n&&n<32768);return W(exe,n);
}
struct Link {
 IShellLinkW* shell=nullptr;
 IPersistFile* file=nullptr;
 Link(){
 require(SUCCEEDED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&shell))));
 if(FAILED(shell->QueryInterface(IID_PPV_ARGS(&file)))){shell->Release();throw W(L"Ошибка доступа к ярлыку");}
 }
 Link(const Link&)=delete;
 ~Link(){file->Release();shell->Release();}
};
inline W target(const fs::path&path){
 DWORD flags=GetFileAttributesW(path.c_str());
 if(!ordinary(flags)||(flags&FILE_ATTRIBUTE_DIRECTORY))return {};
 Link link;wchar_t exe[32768]{},args[256]{};
 if(FAILED(link.file->Load(path.c_str(),STGM_READ))||
 link.shell->GetPath(exe,32768,nullptr,SLGP_RAWPATH)!=S_OK||
 FAILED(link.shell->GetArguments(args,256))||wcscmp(args,L"--tray"))return {};
 return exe;
}
inline bool approved(const fs::path&path){
 BYTE state[32]{};DWORD len=sizeof state;
 auto rc=RegGetValueW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder",path.filename().c_str(),RRF_RT_REG_BINARY,nullptr,state,&len);
 return rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND||(rc==ERROR_SUCCESS&&len&&!(state[0]&1));
}
inline bool same(const W&a,const W&b){return !a.empty()&&!_wcsicmp(a.c_str(),b.c_str());}
inline bool legacy(const W&old){
 if(old.size()<4||old[1]!=L':'||old[2]!=L'\\')return false;
 W name=fs::path(old).filename().wstring();
 for(auto candidate:{L"LiteAntivirus.exe",L"Lite Antivirus.exe",L"Lite Antivirus 1.0.exe",L"Lite Antivirus 1.1.exe",L"Lite Antivirus 1.1.1.exe",L"Lite Antivirus 1.1.2.exe",L"Lite Antivirus 1.1.3.exe",L"Lite Antivirus 1.1.4.exe",L"Lite Antivirus 1.1.5.exe",L"Lite Antivirus 1.1.6.exe",L"Lite Antivirus 1.1.7.exe"})
 if(same(name,candidate))return true;
 return false;
}
inline bool missing(const W&path){
 if(GetFileAttributesW(path.c_str())!=INVALID_FILE_ATTRIBUTES)return false;
 auto code=GetLastError();return code==ERROR_FILE_NOT_FOUND||code==ERROR_PATH_NOT_FOUND;
}
// Keep the filename and Windows' StartupApproved choice. Never remove the old link first.
inline void save(const fs::path&path,const W&exe,const W&previous){
 require(fs::is_regular_file(exe));
 auto dir=fs::path(exe).parent_path();
 Link link;
 require(SUCCEEDED(link.shell->SetPath(exe.c_str()))&&SUCCEEDED(link.shell->SetArguments(L"--tray"))&&
 SUCCEEDED(link.shell->SetWorkingDirectory(dir.c_str()))&&SUCCEEDED(link.shell->SetIconLocation(exe.c_str(),0))&&
 SUCCEEDED(link.shell->SetDescription(L"Lite Antivirus")),L"Не удалось создать ярлык");
 GUID id{};wchar_t text[40]{};
 require(SUCCEEDED(CoCreateGuid(&id))&&StringFromGUID2(id,text,40));
 auto temp=path.parent_path()/(W(L"Lite-")+text+L".tmp");
 try{
 require(SUCCEEDED(link.file->Save(temp.c_str(),FALSE)),L"Не удалось записать ярлык");
 require(same(target(temp),exe),L"Ошибка проверки ярлыка");
 if(previous.empty())require(MoveFileExW(temp.c_str(),path.c_str(),MOVEFILE_WRITE_THROUGH));
 else{
 require(same(target(path),previous),L"Ярлык уже изменён");
 require(ReplaceFileW(path.c_str(),temp.c_str(),nullptr,0,nullptr,nullptr),L"Не удалось обновить ярлык");
 }
 }catch(...){DeleteFileW(temp.c_str());throw;}
}
inline bool migrate(const fs::path&path,const W&exe,bool installing){
 auto old=target(path);
 if(old.empty()||same(old,exe)||!legacy(old))return false;
 if(!installing&&!missing(old))return false;
 save(path,exe,old);return true;
}
inline bool active(){
 auto path=shortcut();return same(target(path),executable())&&approved(path);
}
}
