#include "monitor.h"
#include <iostream>
#define CHECK(x) do{if(!(x)){std::cout<<"check failed at line "<<__LINE__<<std::endl;throw 1;}}while(false)
int main(){
 try{
 bool alarm=false;
 std::string red=R"({"Zone":"Red"})",green=R"({"Zone":"Green"})";
 cloud::parse(false,red,&alarm);CHECK(alarm);
 cloud::parse(false,green,&alarm);CHECK(!alarm);
 std::string vt=R"({"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":1}}}})";
 cloud::parse(true,vt,&alarm);CHECK(!alarm);
 std::string yellow=R"({"Zone":"Yellow"})";
 cloud::parse(false,yellow,&alarm);CHECK(!alarm);
 for(int votes=0;votes<=3;++votes){
 auto report=std::string(R"({"data":{"attributes":{"last_analysis_stats":{"malicious":)")+std::to_string(votes)+R"(,"suspicious":4}}}})";
 cloud::parse(true,report,&alarm);CHECK(alarm==(votes>=3));
 }
 bool rejected=false;try{cloud::parse(false,red,&alarm,W(64,L'a'));}catch(...){rejected=true;}CHECK(rejected&&!alarm);
 auto root=fs::temp_directory_path()/(L"LiteDemo"+std::to_wstring(GetTickCount64()));
 CHECK(fs::create_directory(root));auto partial=root/L"fixture.part";W p=(root/L"fixture.exe").wstring();
 {std::ofstream out(partial);out<<"harmless text only";}
 {std::ofstream zone(fs::path(partial.wstring()+L":Zone.Identifier"));zone<<"[ZoneTransfer]\r\nZoneId=3\r\n";}
 auto hash=digest(partial.wstring());
 CHECK(!downloads::candidate(partial.wstring()));
 downloads::enqueue(p,hash);CHECK(downloads::jobs.empty());
 cloud::keys[0]=cloud::keys[1]=L"fake";
 downloads::automatic=false;downloads::enqueue(p,hash);CHECK(downloads::jobs.empty());
 downloads::automatic=true;gaming=true;monitor::enabled=true;
 monitor::threads.emplace_back(monitor::watch,root.wstring());
 monitor::threads.emplace_back(monitor::worker);
 for(int i=0;i<60&&!watchers;++i)Sleep(50);
 CHECK(watchers==1);
 fs::rename(partial,p);
 for(int i=0;i<600;++i){
 Sleep(50);Lock lock(downloads::mutex);if(downloads::jobs.size()==2)break;
 }
 bool ok=false;
 {Lock lock(downloads::mutex);ok=downloads::jobs.size()==2&&downloads::jobs.front().hash==hash&&downloads::jobs.back().service==1;}
 if(!ok)std::cout<<"timeout, local="<<liveCount<<" skipped="<<liveSkipped<<std::endl;
 monitor::stop();CHECK(ok&&liveCount>=1);
 // Exercise both services through cached reports without accessing the network.
 for(int i=0;i<2;++i)downloads::cache[i][hash]={L"cached report",false,GetTickCount64()+60000};
 downloads::enqueue(p,hash);monitor::enabled=true;
 monitor::threads.emplace_back([]{downloads::worker(monitor::enabled);});
 bool handled=false;
 for(int n=0;n<200;++n){
 Sleep(50);Lock lock(guard);int count=0;for(auto&line:events)if(line.find(L"cached report")!=W::npos)++count;
 if(count==2){handled=true;break;}
 }
 monitor::stop();CHECK(handled);
 std::atomic<bool> enabled=true;
 downloads::Report alert{L"Mock",true,GetTickCount64()+60000};
 downloads::apply({p,hash,1},alert,enabled);CHECK(!locked(p));
 downloads::cache[0][hash]={L"old",true,1};
 downloads::apply({p,hash,1},alert,enabled);CHECK(!locked(p));
 downloads::cache[0][hash]=alert;
 downloads::cache[1][L"changed"]=alert;
 downloads::apply({p,L"changed",0},alert,enabled);CHECK(!locked(p));
 downloads::apply({p,hash,1},alert,enabled);CHECK(locked(p));release(p);
 std::atomic<bool> done=false;
 std::thread check([&]{digest(p,true);done=true;});
 Sleep(250);bool waited=!done;gaming=false;check.join();CHECK(waited&&done);
 CHECK(fs::remove(p));
 matches.clear();reviewHash=downloads::enqueue;
 for(auto name:{L"ChatGPT.js",L"Panda3D.exe",L"browser_test.js"}){
 auto sample=root/name;
 {std::ofstream out(sample);out<<"for placeholder cmd.exe start placeholder";}
 auto key=digest(sample.wstring());signatures.insert(key);
 inspect(sample.wstring(),true);CHECK(!locked(sample.wstring())&&matches.empty());
 CHECK(downloads::jobs.size()==2);downloads::clear();
 signatures.erase(key);inspect(sample.wstring(),false);
 CHECK(!locked(sample.wstring())&&matches.empty());downloads::clear();
 CHECK(fs::remove(sample));
 }
 CHECK(fs::remove(root));
 std::cout<<"download rename, local scan in game, two queues, no keys, mock alerts, revalidation, pause: OK"<<std::endl;
 }catch(...){monitor::stop();std::cout<<"failure "<<GetLastError()<<std::endl;return 1;}
}
