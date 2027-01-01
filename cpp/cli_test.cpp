#include "monitor.h"
#include <iostream>
// Harmless marker only. No user-provided script is executed.
int main(){
 try{
 loadDB();preventScriptRun=true;
 auto base=fs::temp_directory_path()/(L"LiteCLI-"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(base));
 wchar_t sys[MAX_PATH]{};require(GetSystemDirectoryW(sys,MAX_PATH));
 auto marker=base/L"ran.txt";
 for(auto ext:{L".bat",L".cmd",L".vbs"}){
 bool vb=W(ext)==L".vbs";W name=W(L"sample")+ext;auto file=base/name;W p=file.wstring();
 {std::ofstream f(file);if(vb)f<<"Set f = CreateObject(\"Scripting.FileSystemObject\")\nf.CreateTextFile(\"ran.txt\").Close\nIf False Then\nDo\nMsgBox \"test\"\nLoop\nEnd If\n";
 else f<<"@echo marker>ran.txt\n@exit /b 0\nfor placeholder cmd.exe start placeholder\n";}
 inspect(p,true);require(scriptHeld(p)&&!locked(p)&&matches.empty());
 HANDLE h=CreateFileW(p.c_str(),GENERIC_READ,7,nullptr,OPEN_EXISTING,0,nullptr);
 require(h==INVALID_HANDLE_VALUE&&GetLastError()==ERROR_SHARING_VIOLATION);
 for(auto program:vb?std::vector<W>{L"wscript.exe",L"cscript.exe"}:std::vector<W>{L"cmd.exe"}){
 auto run=[&](){
 auto exe=fs::path(sys)/program;
 W args=L"\""+exe.wstring()+L"\" "+(vb?L"//B //Nologo ":L"/D /C ")+name;
 STARTUPINFOW si{sizeof(si)};PROCESS_INFORMATION pi{};
 require(CreateProcessW(exe.c_str(),args.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,base.c_str(),&si,&pi));
 File proc(pi.hProcess),thread(pi.hThread);
 require(WaitForSingleObject(proc.h,15000)==WAIT_OBJECT_0);
 return fs::exists(marker);
 };
 require(!run());release(p);require(run());require(fs::remove(marker));
 inspect(p,false);require(scriptHeld(p));
 std::cout<<(vb?(program==L"wscript.exe"?"wscript":"cscript"):(name==L"sample.bat"?"cmd/bat":"cmd/cmd"))<<" denied before marker; released control OK"<<std::endl;
 }
 release(p);fs::remove(file);
 {std::ofstream f(file);f<<(vb?"' harmless\n":"rem harmless\n");}
 inspect(p,false);require(!scriptHeld(p));fs::remove(file);
 }
 monitor::enabled=true;
 monitor::threads.emplace_back(monitor::watch,base.wstring());
 monitor::threads.emplace_back(monitor::scriptWorker);
 monitor::threads.emplace_back(monitor::worker);
 for(int i=0;i<100&&!watchers;i++)Sleep(25);require(watchers==1);
 auto test=base/L"saved.cmd";
 {std::ofstream f(test);f<<"for placeholder cmd.exe start placeholder\n";}
 for(int i=0;i<200&&!scriptHeld(test.wstring());i++)Sleep(25);
 require(scriptHeld(test.wstring()));
 auto busyFile=base/L"editor.bat";
 {
 File editor(CreateFileW(busyFile.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,CREATE_NEW,0,nullptr));
 std::string body="for placeholder cmd.exe start placeholder\n";
 editor.write(body.data(),DWORD(body.size()));require(FlushFileBuffers(editor.h));
 Sleep(1600);require(!scriptHeld(busyFile.wstring()));
 }
 for(int i=0;i<200&&!scriptHeld(busyFile.wstring());i++)Sleep(25);
 require(scriptHeld(busyFile.wstring()));release(busyFile.wstring());fs::remove(busyFile);
 std::cout<<"Editor retry OK"<<std::endl;
 monitor::stop();release(test.wstring());fs::remove(test);
 require(fs::remove(base));std::cout<<"Live watcher OK"<<std::endl;
 }catch(W reason){monitor::stop();std::cerr<<"failed "<<GetLastError()<<std::endl;return 1;}
 catch(...){monitor::stop();return 1;}
}
