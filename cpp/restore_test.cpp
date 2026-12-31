#include "vault.h"
#include "monitor.h"
#include <iostream>
int main(){
 try{
 loadDB();
 auto base=fs::temp_directory_path()/(L"LiteRestoreTest-"+std::to_wstring(GetTickCount64()));
 home=base/L"vault";require(fs::create_directories(home));
 for(bool script:{false,true}){
 auto p=(base/(script?L"fixture.vps":L"sample.txt")).wstring();
 {std::ofstream f{fs::path(p)};f<<(script?"for placeholder cmd.exe start placeholder":"benign fixture");}
 auto hash=digest(p);if(!script)signatures.insert(hash);
 vault::isolate(p,hash);
 require(!fs::exists(p));
 auto item=vault::list().at(0);
 require(!vault::restore(item)&&!locked(p)&&vault::list().empty());
 require(digest(p)==hash);inspect(p,false);require(!locked(p)&&matches.empty());fs::remove(p);
 std::cout<<(script?"script":"hash")<<" restore without unconfirmed lock OK"<<std::endl;
 }
 fs::remove(home);fs::remove(base);
 }catch(...){std::cerr<<"failed: "<<GetLastError()<<std::endl;return 1;}
}
