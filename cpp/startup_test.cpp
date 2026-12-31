#include "startup.h"
#include <iostream>
using namespace startup;
int main(){
 if(FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return 2;
 try{
 auto dir=fs::temp_directory_path()/(L"LiteStartupTest-"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(dir));
 auto link=dir/L"Lite Antivirus (user).lnk";
 W a=(dir/L"lite antivirus 1.0.exe").wstring(),b=(dir/L"lite antivirus 1.1.2.exe").wstring(),other=(dir/L"other.exe").wstring();
 for(auto&name:{a,b,other}){std::ofstream f{fs::path(name)};f<<"dummy";}
 require(!migrate(link,b,true)&&!fs::exists(link));
 save(link,a,{});require(same(target(link),a));
 require(!migrate(link,b,false));
 require(migrate(link,b,true)&&same(target(link),b));
 require(!migrate(link,b,true));
 save(link,a,b);require(fs::remove(a));
 require(migrate(link,b,false)&&same(target(link),b));
 save(link,other,b);
 require(!migrate(link,b,true)&&same(target(link),other));
 {Link foreign;require(SUCCEEDED(foreign.shell->SetPath(b.c_str()))&&SUCCEEDED(foreign.shell->SetArguments(L"--other"))&&SUCCEEDED(foreign.file->Save(link.c_str(),TRUE)));}
 require(!migrate(link,a,true)&&target(link).empty());
 fs::remove(link);fs::remove(b);fs::remove(other);require(fs::remove(dir));
 std::cout<<"Startup migration: missing, disabled-by-absence, upgrade, idempotency, foreign link and arguments OK"<<std::endl;
 }catch(W err){std::cout<<"failure "<<GetLastError()<<std::endl;std::wcerr<<err;return 1;}
 CoUninitialize();
}
