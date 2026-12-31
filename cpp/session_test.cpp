#include "smart.h"
#include "watchdog.h"
#include <iostream>
int main(int argc,char** argv){
 try{
 if(argc==3){
 watchdog::attach(reinterpret_cast<HANDLE>(strtoull(argv[2],nullptr,10)));
 auto s=watchdog::state;
 if(std::string(argv[1])=="--session"){
 s->watch=0;s->tick=GetTickCount()-50000;s->ready=1;
 Sleep(9000);s->clean=1;return 5;
 }
 if(std::string(argv[1])!="--recover-session")return 6;
 s->tick=123;s->clean=1;return 0;
 }
 watchdog::State s{};s.ready=1;s.tick=500;
 require(!watchdog::stalled(s,45499)&&watchdog::stalled(s,45500));
 s.writing=1;require(!watchdog::stalled(s,60000));
 s.writing=0;s.clean=1;require(!watchdog::stalled(s,60000));
 File f(CreateFileW(L".build\\fixture.exe",GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
 require(smart::classify(f,L"C:\\Example\\sample.exe")==smart::Route::normal);
 require(smart::classify(f,L"C:\\Example\\sample.pdf.exe")==smart::Route::isolated);
 require(SUCCEEDED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)));
 auto dir=fs::temp_directory_path()/(L"LiteSessionTest"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(dir));
 auto link=dir/L"safe.lnk", archive=dir/L"test.exe";
 W path=fs::absolute(L".build\\fixture.exe").wstring();
 smart::shortcut(path,link);
 IShellLinkW* shell=nullptr;IPersistFile* pf=nullptr;wchar_t args[1024]{};
 require(SUCCEEDED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&shell))));
 require(SUCCEEDED(shell->QueryInterface(IID_PPV_ARGS(&pf)))&&SUCCEEDED(pf->Load(link.c_str(),STGM_READ)));
 require(SUCCEEDED(shell->GetArguments(args,1024))&&W(args)==L"--smart-open \""+path+L"\"");
 pf->Release();shell->Release();CoUninitialize();
 require(fs::remove(link));
 {std::ofstream out(archive,std::ios::binary);out<<"MZ test PK\003\004";}
 {File sample(CreateFileW(archive.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
 require(smart::classify(sample,archive.wstring())==smart::Route::sfx);}
 require(fs::remove(archive)&&fs::remove(dir));
 require(watchdog::supervise(false)==0&&watchdog::state->tick==123);
 std::cout<<"routing, timeout, restart, clean exit OK"<<std::endl;
 }catch(...){std::cout<<"test failed "<<GetLastError()<<std::endl;return 1;}
}
