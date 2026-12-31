#include "ui.h"
#include <psapi.h>
#include <iostream>
u64 cpu(){
 FILETIME a,b,k,u;require(GetProcessTimes(GetCurrentProcess(),&a,&b,&k,&u));
 return ((u64(k.dwHighDateTime)<<32)|k.dwLowDateTime)+((u64(u.dwHighDateTime)<<32)|u.dwLowDateTime);
}
int main(){
 try{
 auto applied=budget(700,64);loadDB();
 std::cout<<"Limits="<<applied<<" db="<<dbSize()<<" MD5="<<mdCount<<std::endl;
 require(mdCount>=1835008&&embeddedMatch(mdEntry(mdCount-1)));
 auto dir=fs::temp_directory_path()/(L"Lite11-"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(dir));home=dir/L"vault";require(fs::create_directory(home));
 for(auto name:{L"sample.dll",L"sample",L"sample.exe"}){
 auto p=(dir/name).wstring();{std::ofstream f{fs::path(p)};f<<"benign example";}
 auto hash=digest(p);signatures.insert(hash);inspect(p,true);
 require(!locked(p)&&matches.empty()&&reviews.front().path==p);
 bool refused=false;try{vault::isolate(p,W(64,L'0'));}catch(...){refused=true;}
 require(refused&&fs::exists(p)&&vault::list().empty());
 vault::isolate(p,hash);require(!fs::exists(p));
 auto item=vault::list().at(0);vault::restore(item);require(digest(p)==hash&&vault::list().empty());
 fs::remove(p);
 }
 auto script=(dir/L"inert.CmD").wstring();
 for(size_t size:{0U,1U,262143U,262144U,262145U,524289U}){
 std::string sample(size,' ');
 if(size>=32)sample.replace(0,32,"mock RegWrite dummy EnableLUA\n");
 {std::ofstream f{fs::path(script),std::ios::binary};f<<sample;}
 auto why=scripts::check(script);require(why.empty()==(size<32));
 inspect(script,true);
 bool listed=std::any_of(reviews.begin(),reviews.end(),[&](const Match&m){return m.path==script&&m.reason==why;});
 require(listed==!why.empty());
 }
 fs::remove(script);
 auto row=std::string(64,'A');
 auto parsed=updates::validate(3,"\t"+row+"\r\n");
 require(parsed.count(W(64,L'a'))==1);
 for(auto bad:{row+"x",row.substr(1),"z"+row.substr(1)}){
 bool rejected=false;try{updates::validate(3,bad);}catch(...){rejected=true;}
 require(rejected);
 }
 std::cout<<"Script boundaries and feed validation OK"<<std::endl;
 fs::remove(home);fs::remove(dir);
 std::cout<<"DLL/EXE/no extension restore, changed file and candidates OK"<<std::endl;
 auto start=GetTickCount64(),before=cpu();
 monitor::start();
 auto first=sysguard::inspect(true);size_t tasks=0,files=0;
 for(auto&kv:first.entries){
 if(kv.first.find(L"Задача")==0)tasks++;
 if(kv.first.find(L"Windows")==0)files++;
 }
 std::cout<<"tasks="<<tasks<<" files="<<files<<" limited="<<first.limited<<" partial="<<first.partial<<std::endl;
 Sleep(10000);auto second=sysguard::inspect();auto elapsed=GetTickCount64()-start;
 PROCESS_MEMORY_COUNTERS pm{};GetProcessMemoryInfo(GetCurrentProcess(),&pm,sizeof pm);
 std::cout<<"watchers="<<watchers<<" stable="<<(sysguard::stamp(first)==sysguard::stamp(second))<<" ms="<<elapsed<<" avg CPU %="<<(cpu()-before)/(100.0*elapsed*GetActiveProcessorCount(ALL_PROCESSOR_GROUPS))<<" peak MiB="<<pm.PeakWorkingSetSize/1048576.0<<std::endl;
 monitor::stop();require(watchers==0);
 monitor::start();Sleep(1000);monitor::stop();require(watchers==0&&monitor::threads.empty());
 std::cout<<"restart OK"<<std::endl;return 0;
 }catch(...){monitor::stop();std::cerr<<"Test failed "<<GetLastError()<<std::endl;return 1;}
}
