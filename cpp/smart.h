#pragma once
#include "explorer.h"
#include "sandbox.h"
namespace smart {
inline const W key=L"Software\\Classes\\SystemFileAssociations\\.exe\\shell\\LiteAntivirusCheck";
inline W command(){
 wchar_t path[32768];auto n=GetModuleFileNameW(nullptr,path,32768);require(n&&n<32768);
 return W(L"\"")+path+L"\" --smart-open \"%1\"";
}
inline bool installed(){return explorer::value(HKEY_CURRENT_USER,key+L"\\command")==command();}
inline void install(bool on){
 W sub=key+L"\\command";
 if(on){
 require(explorer::value(HKEY_CURRENT_USER,sub).empty()||installed(),L"Действие уже занято другой версией");
 explorer::put(sub,command());
 explorer::put(key,L"Открыть через Lite Antivirus");
 }else if(installed()){
 require(RegDeleteKeyW(HKEY_CURRENT_USER,sub.c_str())==ERROR_SUCCESS);
 require(RegDeleteKeyW(HKEY_CURRENT_USER,key.c_str())==ERROR_SUCCESS);
 }
 explorer::notify();
}
inline void shortcut(const W&p,const fs::path&dest){
 require(defense::lower(fs::path(p).extension().wstring())==L".exe"&&p.size()<MAX_PATH&&p.find(L'"')==W::npos,L"Выберите локальный EXE с коротким путём");
 wchar_t exe[32768]{};require(GetModuleFileNameW(nullptr,exe,32768)>0);
 IShellLinkW* link=nullptr;IPersistStream* persist=nullptr;IStream* stream=nullptr;
 require(SUCCEEDED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&link))));
 W args=L"--smart-open \""+p+L"\"";
 STATSTG stat{};Bytes bytes(65536);ULONG n=0;
 bool ok=SUCCEEDED(link->SetPath(exe))&&SUCCEEDED(link->SetArguments(args.c_str()))
 &&SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&persist)))&&SUCCEEDED(CreateStreamOnHGlobal(nullptr,TRUE,&stream))
 &&SUCCEEDED(persist->Save(stream,TRUE))&&SUCCEEDED(stream->Stat(&stat,STATFLAG_NONAME))
 &&stat.cbSize.QuadPart>0&&stat.cbSize.QuadPart<=bytes.size()&&SUCCEEDED(stream->Seek({},STREAM_SEEK_SET,nullptr))
 &&stream->Read(bytes.data(),ULONG(stat.cbSize.QuadPart),&n)==S_OK&&n==stat.cbSize.QuadPart;
 if(stream)stream->Release();if(persist)persist->Release();link->Release();
 require(ok,L"Не удалось создать ярлык");
 File file(CreateFileW(dest.c_str(),GENERIC_WRITE|DELETE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 try{file.write(bytes.data(),n);}catch(...){file.erase();throw;}
}
enum class Route{normal,isolated,sfx};
inline Route classify(File&held,const W&p){
 if(sandbox::archive(held))return Route::sfx;
 return reputation::reason(p,false,held.h).empty()?Route::normal:Route::isolated;
}
inline W open(const W&p){
 require(p.size()>3&&p[2]==L'\\'&&p.find_first_of(L"\":/",2)==W::npos&&fs::path(p).lexically_normal()==fs::path(p),L"Нужен полный путь к EXE");
 auto held=defense::gate(p);
 require(!_wcsicmp(vault::show(vault::real(held->h)).c_str(),p.c_str()),L"Путь к файлу изменился");
 auto route=classify(*held,p);
 if(route!=Route::normal)return sandbox::execute(*held,route==Route::sfx);
 W dir=fs::path(p).parent_path().wstring();
 SHELLEXECUTEINFOW info{sizeof(info)};
 info.fMask=SEE_MASK_NOASYNC;info.lpVerb=L"open";info.lpFile=p.c_str();info.lpDirectory=dir.c_str();info.nShow=SW_SHOWNORMAL;
 require(ShellExecuteExW(&info),L"Запуск отменён или не удался");return {};
}
}
