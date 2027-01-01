#include "explorer.h"
#include <iostream>
int wmain(int argc,wchar_t**argv){
 try{
 loadDB();
 std::string sample="Do\r\nst=Inputbox(\"для закрытия окна введи пароль\")\r\nLoop Until st=\"12345678\"";
 require(!scripts::checkBytes(sample).empty());
 require(!scripts::checkBytes("Do\\\nst=InputBox(\"test\")\\\nLoop Until st=\"12345678\"").empty());
 require(!scripts::analyze("Do:MsgBox \"hello\":Loop").empty());
 for(auto clean:{"x=InputBox(\"hello\")","Do\n'InputBox(\"hello\")\nLoop","Do\nx=\"InputBox\"\nLoop","Do\nx=InputBox(\"test\")\nLoop Until x=\"\"","Do\nx=InputBox(\"hello\")\nIf x=\"\" Then Exit Do\nLoop Until x=\"ok\""})
 require(scripts::analyze(clean).empty());
 std::cout<<"VB dialog rules OK. Native WScript handler="<<explorer::vbOpen()<<" default matches open="<<(explorer::resolved(L".vbs")==explorer::resolved(L".vbs",L"open"))<<std::endl;
 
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
 auto vb=root/L"dialog.VBS";
 for(bool wide:{false,true}){
 std::string data=sample;
 if(wide){data="\xff\xfe";for(auto c:sample){data+=c;data+='\0';}}
 {std::ofstream f(vb,std::ios::binary);f<<data;}
 auto count=events.size();
 inspect(vb.wstring(),false);inspect(vb.wstring(),false);
 require(events.size()==count+1&&reviews.front().path==vb.wstring());
 inspect(vb.wstring(),true);require(suspicious>0);
 bool rejected=false;
 try{explorer::examine(vb.wstring());}catch(W reason){rejected=reason.find(L"повторяющееся окно")!=W::npos;}
 require(rejected);fs::remove(vb);
 }
 std::cout<<"VBS live, manual and pre-launch checks passed without execution"<<std::endl;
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
