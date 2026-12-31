#include "system_guard.h"
#include "updates.h"
#include <iostream>
int main(){
 try{
 auto first=sysguard::inspect();
 std::cout<<"Startup count: "<<first.entries.size()<<" partial="<<first.partial<<" defender status risk="<<first.defRisk<<std::endl;
 auto second=first;
 second.entries[L"mock"]=L"a";require(sysguard::stamp(first)!=sysguard::stamp(second));
 require(sysguard::diff(first,second).find(L"+ mock")!=W::npos);
 first=second;second.entries[L"mock"]=L"b";require(sysguard::diff(first,second).find(L"~ mock")!=W::npos);
 second.entries.erase(L"mock");require(sysguard::diff(first,second).find(L"mock")!=W::npos);
 require(sysguard::blockShutdown(0,100));
 require(!sysguard::blockShutdown(ENDSESSION_CRITICAL,100)&&!sysguard::blockShutdown(ENDSESSION_LOGOFF,100));
 sysguard::allowedUntil=60000;require(!sysguard::blockShutdown(0,59999)&&sysguard::blockShutdown(0,60000));
 sysguard::confirm=false;require(!sysguard::blockShutdown(0,60001));
 require(reputation::nameRule(L"svchost.exe",L"c:\\windows\\system32\\svchost.exe",false).empty());
 require(!reputation::nameRule(L"svchost.exe",L"c:\\users\\example\\svchost.exe",false).empty());
 require(!reputation::nameRule(L"svch0st.exe",L"c:\\svch0st.exe",false).empty());
 require(reputation::nameRule(L"normal.exe",L"c:\\users\\example\\normal.exe",true).empty());
 require(scripts::analyze("rem mock DisableTaskMgr\necho hello").empty());
 require(scripts::analyze("mock regwrite dummy DisableTaskMgr").size()>0);
 require(scripts::analyze("mock RegWrite dummy EnableLUA").size()>0);
 require(scripts::analyze("mock regwrite \\CurrentVersion\\Run ").size()>0);
 require(scripts::analyze("mock regwrite Windows Defender").size()>0);
 require(scripts::analyze("mock Win32Shutdown").size()>0);
 require(!cloud::valid(L"value\r\nheader"));
 home=fs::temp_directory_path()/(L"LiteSystemTest"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(home));cloud::save(L"fake",L"example");cloud::keys[0].clear();cloud::load();require(cloud::keys[0]==L"fake");
 auto tmp=updates::file(3);tmp+=L"."+std::to_wstring(GetCurrentProcessId())+L".part";
 {std::ofstream f(tmp);f<<"test";}
 bool failed=false;try{updates::apply(std::string(64,'a')+"\n",3);}catch(...){failed=true;}
 require(failed&&fs::file_size(tmp)==4);
 require(fs::remove(tmp)&&fs::remove(home/L"keys.bin")&&fs::remove(home));
 std::cout<<"startup, shutdown policy, names, DPAPI, update collision OK"<<std::endl;
 }catch(...){std::cout<<"failed "<<GetLastError()<<std::endl;return 1;}
}
