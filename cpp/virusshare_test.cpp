#include "updates.h"
#include <iostream>
int main(){
 try{
 loadDB();auto count=dbSize();
 home=fs::temp_directory_path()/(L"LiteFeedTest-"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(home));
 std::ifstream in(".build/virusshare/VirusShare_00521.md5",std::ios::binary);
 std::string raw((std::istreambuf_iterator<char>(in)),{});
 raw.replace(raw.find("00521.zip"),5,"00522");
 auto pos=raw.find("\n",raw.find_last_of('#'))+1;
 raw.replace(pos,32,"0123456789abcdef0123456789abcdef");
 int lists=0;
 auto fetch=[&](W p,size_t){
 if(p==L"/hashes")return std::string("hashfiles/VirusShare_00522.md5");
 require(p==L"/hashfiles/VirusShare_00522.md5");++lists;return raw;
 };
 bool failed=false;try{virusshare::install(522,raw.substr(0,2000));}catch(...){failed=true;}
 require(failed&&virusshare::current==521);
 virusshare::update(fetch);virusshare::update(fetch);
 require(lists==1&&dbSize()==count+1);
 mdUpdates.clear();virusshare::current=521;virusshare::load();
 virusshare::update(fetch);require(lists==1&&dbSize()==count+1);
 require(fs::remove(virusshare::file(522))&&fs::remove(home));
 std::cout<<"dedup, retry, truncated list, reload, no redownload OK"<<std::endl;
 auto html=updates::get(L"virusshare.com",L"/hashes",512*1024);
 std::cout<<"Live catalog "<<virusshare::latest(html)<<std::endl;
 W tag;
 auto first=updates::get(L"raw.githubusercontent.com",updates::paths[5],8*MiB,{},&tag);
 require(!first.empty());
 if(!tag.empty()){
 auto repeated=updates::get(L"raw.githubusercontent.com",updates::paths[5],8*MiB,tag);
 std::cout<<"ETag second request bytes "<<repeated.size()<<std::endl;
 }
 }catch(...){std::cout<<"failure "<<GetLastError()<<std::endl;return 1;}
}
