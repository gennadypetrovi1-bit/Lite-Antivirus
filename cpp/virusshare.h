#pragma once
#include "core.h"
namespace virusshare {
// Number of the last release in resource 103.
constexpr unsigned base=521;
inline unsigned current=base;
inline W number(unsigned n){require(n<=99999);return std::to_wstring(100000+n).substr(1);}
inline fs::path file(unsigned n){return home/(L"vs-"+number(n)+L".idx");}
inline unsigned latest(const std::string& html){
 const std::string tag="hashfiles/VirusShare_";
 unsigned high=0;
 for(size_t p=0;(p=html.find(tag,p))!=std::string::npos;){
 p+=tag.size();
 if(p+9>html.size()||html.compare(p+5,4,".md5")||html.find_first_not_of("0123456789",p)<p+5)continue;
 high=std::max(high,unsigned(std::stoul(html.substr(p,5))));
 }
 require(high>=base,L"Не удалось прочитать каталог VirusShare");
 return high;
}
inline W checksum(unsigned n,std::vector<MdKey>& data){
 SHA h;h.add((BYTE*)&n,sizeof n);
 if(!data.empty())h.add(data[0].data(),data.size()*16);
 return h.finish();
}
inline void publish(unsigned n,std::vector<MdKey> data){
 require(n==current+1);
 Lock l(dbMutex);mdUpdates.push_back(std::move(data));current=n;
}
inline void load(){
 while(current<99999){
 unsigned n=current+1;
 try{
 auto path=file(n);
 if(!fs::exists(path))break;
 File f(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 u64 bytes=f.size();wchar_t expected[64];
 require(bytes>=sizeof expected&&bytes<=sizeof expected+MiB&&(bytes-sizeof expected)%16==0);
 f.read(expected,sizeof expected);
 std::vector<MdKey> data((bytes-sizeof expected)/16);
 if(!data.empty())f.read(data.data(),DWORD(data.size()*16));
 require(checksum(n,data)==W(expected,64)&&std::is_sorted(data.begin(),data.end()));
 publish(n,std::move(data));
 }catch(...){logEvent(L"VirusShare · повреждён индекс "+number(n));break;}
 }
}
inline void install(unsigned n,const std::string& raw){
 require(n==current+1&&raw.size()<=2400000);
 W num=number(n);
 require(raw.find("VirusShare_"+std::string(num.begin(),num.end())+".zip")<512);
 std::vector<MdKey> part;part.reserve(65536);
 size_t count=0;
 std::istringstream input(raw);std::string line;
 while(std::getline(input,line)){
 if(!line.empty()&&line.back()=='\r')line.pop_back();
 if(line.empty()||line.front()=='#')continue;
 require(line.size()==32&&++count<=65536&&!stopping);
 auto digit=[](char c){if(c>='0'&&c<='9')return c-'0';if(c>='A'&&c<='F')return c-'A'+10;require(c>='a'&&c<='f');return c-'a'+10;};
 MdKey key;
 for(int i=0;i<16;++i)key[i]=BYTE(digit(line[i*2])*16+digit(line[i*2+1]));
 if(!prefilterMatch(key.data()))part.push_back(key);
 }
 require(count==65536);
 std::sort(part.begin(),part.end());
 part.erase(std::unique(part.begin(),part.end()),part.end());
 W sum=checksum(n,part);
 auto dest=file(n),tmp=dest;tmp+=L"."+std::to_wstring(GetCurrentProcessId())+L".part";
 bool created=false;
 try{
 {File f(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 created=true;f.write(sum.data(),128);
 if(!part.empty())f.write(part.data(),DWORD(part.size()*16));
 require(FlushFileBuffers(f.h));}
 require(MoveFileExW(tmp.c_str(),dest.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH));
 }catch(...){if(created)DeleteFileW(tmp.c_str());throw;}
 auto added=part.size();
 publish(n,std::move(part));
 logEvent(L"VirusShare · выпуск "+num+L" · добавлено "+std::to_wstring(added));
}
template<typename Fetch> inline void update(Fetch fetch){
 auto high=latest(fetch(L"/hashes",512*1024));
 for(int batch=0;current<high&&batch<4;batch++){
 require(!stopping&&!gaming);
 unsigned n=current+1;
 install(n,fetch(L"/hashfiles/VirusShare_"+number(n)+L".md5",2400000));
 }
 require(current==high,L"Остались выпуски VirusShare");
}
}
