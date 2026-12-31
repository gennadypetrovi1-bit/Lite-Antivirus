#include "vault.h"
#include "monitor.h"
#include "updates.h"
#include <iostream>
int main(){
 try{
 auto base=fs::temp_directory_path()/(L"LiteUnit"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));home=base/L"vault";require(fs::create_directories(home));
 loadDB();std::cout<<"DB "<<dbSize()<<std::endl;
 for(size_t i=0;i<packedCount;i++){
 require(!i||memcmp(packed+32*i-32,packed+32*i,32)<0);
 require(knownBad(hex(packed+i*32,32)));
 }
 require(!knownBad(W(64,L'0')));
 std::cout<<"packed DB OK"<<std::endl;
 std::string red=R"({"Zone":"Red"})",stats=R"({"data":{"attributes":{"last_analysis_stats":{"malicious":4,"suspicious":1}}}})";
 require(cloud::parse(false,red).find(L"Red")!=W::npos&&cloud::parse(true,stats).find(L"4")!=W::npos);
 cloud::save(L"sample1",L"sample2");cloud::load();require(cloud::keys[1]==L"sample2");fs::remove(home/L"keys.bin");
 W path=(base/L"sample.bin").wstring();
 {std::ofstream f{fs::path(path),std::ios::binary};f<<"abc";}
 require(digest(path)==L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
 signatures.insert(digest(path));
 monitor::enabled=true;std::thread t(monitor::watch,base.wstring()),w(monitor::worker);
 for(int i=0;i<100&&!watchers;i++)Sleep(20);
 W p2=(base/L"new.bin").wstring();{std::ofstream f{fs::path(p2)};f<<"abc";}
 for(int i=0;i<70&&!liveCount;++i)Sleep(100);
 monitor::enabled=false;t.join();w.join();require(liveCount&&matches.empty()&&!locked(p2),L"watcher");
 require(digest(p2)==digest(path));
 release(p2);fs::remove(p2);
 W dummy=(base/L"probe.exe").wstring();fs::copy_file(path,dummy);
 bool denied=false;try{defense::gate(dummy);}catch(...){denied=true;}
 require(denied&&!locked(dummy));release(dummy);fs::remove(dummy);
 for(auto ext:{L".bat",L".cmd",L".vbs",L".ps1",L".vps"}){
 W fixture=(base/(W(L"inert")+ext)).wstring();
 {std::ofstream f{fs::path(fixture)};f<<"for placeholder cmd.exe start placeholder\n";}
 inspect(fixture,true);require(!locked(fixture),L"no heuristic lock");release(fixture);fs::remove(fixture);
 }
 require(scripts::analyze("echo hello\nrem example\n").empty());
 std::cout<<"scripts OK"<<std::endl;
 auto doc=base/L"report.docx";fs::copy_file(path,doc);defense::shield(base.wstring());
 require(CreateFileW(doc.c_str(),GENERIC_WRITE,7,nullptr,OPEN_EXISTING,0,nullptr)==INVALID_HANDLE_VALUE&&GetLastError()==ERROR_SHARING_VIOLATION);
 require(!DeleteFileW(doc.c_str()));defense::clear();require(fs::remove(doc));
 for(int i=0;i<10;i++)require(defense::observe(std::to_wstring(i)+L".pdf",FILE_ACTION_MODIFIED,100000+i)==(i==9));
 std::cout<<"gate, behavior, document protection OK"<<std::endl;
 for(int i=1;i<6;i++){
 auto p=fs::path("databases")/(std::string(i==1?"aa":i==2?"ab":i==3?"ac":i==4?"malwarebazaar":"urlhaus")+".txt");
 std::ifstream in(p,std::ios::binary);std::string data((std::istreambuf_iterator<char>(in)),{});
 updates::apply(data,i);fs::remove(updates::file(i));std::cout<<"parsed "<<i<<std::endl;}
 W unsignedPath=(base/L"report.pdf.exe").wstring();fs::copy_file(path,unsignedPath);
 auto why=reputation::reason(unsignedPath,true);require(!why.empty()&&reputation::prompt(unsignedPath,why).find(L"Запустить?")!=W::npos);fs::remove(unsignedPath);
 std::cout<<"suspicious prompt OK"<<std::endl;
 auto feed=updates::fetch();updates::apply(feed);
 for(int i=1;i<6;i++){updates::apply(updates::fetch(i),i);fs::remove(updates::file(i));std::cout<<"online "<<i<<std::endl;}
 bool rejected=false;try{updates::apply("bad");}catch(...){rejected=true;}
 require(rejected&&fs::file_size(home/L"feed.txt")==feed.size());
 fs::remove(home/L"feed.txt");std::cout<<"live feed update, rollback OK"<<std::endl;
 std::cout<<"watcher OK"<<std::endl;
 {std::ofstream f{fs::path(path),std::ios::binary};std::string block(1024*1024,'z');for(int i=0;i<17;i++)f<<block;}
 {std::ofstream z{fs::path(path+L":Zone.Identifier")};z<<"[ZoneTransfer]\nZoneId=3";}
 auto hash=digest(path);bool refused=false;
 try{vault::isolate(path,L"changed");}catch(...){refused=true;}
 require(refused&&fs::exists(path));
 vault::isolate(path,hash);auto items=vault::list();require(items.size()==1&&!fs::exists(path),L"quarantine");
 auto item=items[0];require(item.until>now()+890);refused=false;
 try{vault::purge(item,true);}catch(...){refused=true;}require(refused);
 {std::ofstream f{fs::path(path)};f<<"other";}
 refused=false;try{vault::restore(item);}catch(...){refused=true;}require(refused);
 fs::remove(path);vault::restore(item);require(hash==digest(path),L"restore");
 {File z(CreateFileW((path+L":Zone.Identifier").c_str(),GENERIC_READ,7,nullptr,OPEN_EXISTING,0,nullptr));require(z.size()>0);}
 std::cout<<"17 MiB restore OK"<<std::endl;
 vault::isolate(path,hash);item=vault::list().at(0);auto expired=home/(std::to_wstring(now()-1)+item.record.filename().wstring().substr(11));
 fs::rename(item.record,expired);vault::purge(vault::list().at(0),true);require(vault::list().empty());
 fs::remove(home);fs::remove(base);std::cout<<"expiry OK"<<std::endl;
 }catch(W e){std::cerr<<"test failed "<<GetLastError()<<std::endl;std::wcerr<<e<<L" code "<<GetLastError()<<std::endl;return 1;}catch(std::exception&e){std::cerr<<e.what();return 1;}
}
