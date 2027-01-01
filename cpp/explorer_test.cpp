#include "explorer.h"
#include <iostream>
int wmain(int argc,wchar_t**argv){
 try{
 loadDB();
 require(!scripts::analyze("start %0 %0\nstart %1 %1\nstart calc.exe").empty());
 require(scripts::analyze("rem example\necho hello").empty());
 require(!explorer::previousExe(L"\"C:\\Test\\lite antivirus 1.0.exe\" --check-batch \"%1\"").empty());
 require(explorer::previousExe(L"\"C:\\Test\\other.exe\" --check-batch \"%1\"").empty());
 require(explorer::previousExe(L"\"C:\\Test\\lite antivirus 1.0.exe\" --other \"%1\"").empty());
 std::cout<<"Self-launch rule and handler ownership OK"<<std::endl;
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
 try{explorer::examine(p.wstring());}catch(W s){blocked=s.find(L"Предосторожность")==0;}
 require(blocked);
 auto count=events.size();inspect(p.wstring(),false);inspect(p.wstring(),false);
 require(events.size()==count+1&&!reviews.empty()&&!lastAlert.empty());fs::remove(p);
 }
 fs::remove(root);
 if(argc==2){
 bool denied=false;try{explorer::examine(argv[1]);}catch(W s){denied=s.find(L"Предосторожность")==0;}
 require(denied);std::cout<<"existing script rejected by content"<<std::endl;
 }
 std::cout<<"guard checks passed; no execution"<<std::endl;
 return 0;
 }catch(...){std::cout<<"failure "<<GetLastError()<<std::endl;return 1;}
}
