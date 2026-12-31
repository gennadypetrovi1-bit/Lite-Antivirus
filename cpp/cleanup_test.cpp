#include "cleanup.h"
#include <iostream>
int main(){
 try{
 auto base=fs::temp_directory_path()/(L"LiteCleanupTest"+std::to_wstring(GetTickCount64()));
 home=base/L"vault";require(fs::create_directories(home));
 auto a=base/L"dummy.txt",b=base/L"copy.txt",c=base/L"other.txt";
 {std::ofstream f(a);f<<"test only";}
 fs::copy_file(a,b);{std::ofstream f(c);f<<"safe file";}
 vault::isolate(a.wstring(),digest(a.wstring()));
 auto item=vault::list().at(0);
 u64 size=0;cleanup::Target target;
 {File f(CreateFileW(item.record.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr));
 target=cleanup::identify(f,item,size);}
 require(size==9);
 cleanup::Stats stats;std::vector<cleanup::Target> found;
 cleanup::search((base/L"missing").wstring(),target,false,found,stats,size);
 cleanup::cancelSearch=true;
 cleanup::search(base.wstring(),target,false,found,stats,size);
 require(found.empty()&&!cleanup::visitedCount);
 cleanup::cancelSearch=false;
 cleanup::search(base.wstring(),target,false,found,stats,size);
 require(found.size()==1&&found[0].path==b.wstring());
 {std::ofstream f(b);f<<"safe file";}
 bool refused=false;try{cleanup::checkedHash(b.wstring(),true,target.hash);}catch(...){refused=true;}
 require(refused&&fs::exists(b));
 {std::ofstream f(b);f<<"test only";}
 cleanup::checkedHash(b.wstring(),true,target.hash);
 require(!fs::exists(b)&&fs::exists(c));vault::purge(item,false);
 require(!fs::exists(item.record)&&!cleanup::searching);
 vault::isolate(c.wstring(),digest(c.wstring()));
 auto again=vault::list().at(0);
 cleanup::cancelSearch=true;
 cleanup::purge(again);
 require(!fs::exists(again.record)&&!cleanup::searching);
 fs::remove(c);fs::remove(home);fs::remove(base);
 std::cout<<"match, reject changed, preserve other: OK"<<std::endl;
 }catch(...){std::cout<<"failure "<<GetLastError()<<std::endl;return 1;}
}
