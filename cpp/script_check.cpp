#include "monitor.h"
#include <iostream>
int wmain(int argc,wchar_t**argv){
 try{
 if(argc!=2)return 2;
 W p=argv[1];
 auto why=scripts::check(p);
 std::cout<<"supported="<<scripts::supported(p)<<" detected="<<!why.empty()<<" desktop="<<(fs::path(p).parent_path()==known(FOLDERID_Desktop))<<std::endl;
 if(why.empty())return 3;
 monitor::enabled=true;
 monitor::initialScripts(fs::path(p).parent_path().wstring());
 {Lock l(monitor::mux);if(!monitor::scriptQueue.count(p))return 4;
 monitor::scriptQueue.clear();monitor::scriptQueue[p]=0;}
 monitor::threads.emplace_back(monitor::scriptWorker);
 for(int i=0;i<100&&!locked(p);i++)Sleep(20);
 monitor::stop();
 std::cout<<"startup reports="<<matches.size()<<" held="<<locked(p)<<std::endl;
 if(matches.size()!=1||!locked(p))return 5;
 release(p);
 auto base=fs::temp_directory_path()/(L"LiteSaveTest"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(base));
 W sample=(base/L"example.cmd").wstring();
 monitor::enabled=true;monitor::threads.emplace_back(monitor::watch,base.wstring());
 monitor::threads.emplace_back(monitor::scriptWorker);
 monitor::threads.emplace_back(monitor::worker);
 for(int i=0;i<100&&!watchers;i++)Sleep(20);
 {std::ofstream f{fs::path(sample)};f<<"rem empty";}
 Sleep(200);
 {std::ofstream f{fs::path(sample)};f<<"for placeholder cmd.exe start placeholder";}
 for(int i=0;i<150&&!locked(sample);i++)Sleep(20);
 monitor::stop();
 bool ok=locked(sample);
 std::cout<<"save detected="<<ok<<std::endl;
 release(sample);fs::remove(sample);fs::remove(base);
 return ok?0:6;
 }catch(...){std::cerr<<"read failed: "<<GetLastError()<<std::endl;return 5;}
}
