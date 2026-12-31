#include "explorer.h"
#include <iostream>
int wmain(int argc,wchar_t**argv){
 try{
 loadDB();
 for(auto ext:{L".bat",L".cmd"}){
 auto a=explorer::resolved(ext),b=explorer::resolved(ext,L"open");
 std::wcout<<ext<<L" default="<<a<<L" open="<<b<<L" active="<<explorer::active()<<std::endl;
 }
 auto root=fs::temp_directory_path()/(L"LiteShellTest"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(root));
 for(auto ext:{L".bat",L".cmd"}){
 auto p=root/(W(L"sample 1")+ext);
 {std::ofstream f(p);f<<"rem harmless marker\n";}
 auto lock=explorer::examine(p.wstring());
 require(CreateFileW(p.c_str(),GENERIC_WRITE,7,nullptr,OPEN_EXISTING,0,nullptr)==INVALID_HANDLE_VALUE);
 lock.reset();
 {std::ofstream f(p);f<<"for placeholder cmd.exe start placeholder\n";}
 bool blocked=false;
 try{explorer::examine(p.wstring());}catch(W s){blocked=s.find(L"Подозрительный")==0;}
 require(blocked);fs::remove(p);
 }
 fs::remove(root);
 if(argc==2){
 bool denied=false;try{explorer::examine(argv[1]);}catch(W s){denied=s.find(L"Подозрительный")==0;}
 require(denied);std::cout<<"existing script rejected by content"<<std::endl;
 }
 std::cout<<"guard checks passed; no execution"<<std::endl;
 return 0;
 }catch(...){std::cout<<"failure "<<GetLastError()<<std::endl;return 1;}
}
