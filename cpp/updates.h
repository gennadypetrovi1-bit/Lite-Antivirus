#pragma once
#include "cloud.h"
#include "virusshare.h"
namespace updates {
inline std::atomic<bool> running=false;
inline std::thread worker;
inline W status=L"Встроенная база";
inline ULONGLONG next=0;
inline std::set<W> parse(const std::string&data){
 require(data.size()>=64000&&data.size()<=8*MiB&&data.find("LOKI CUSTOM EVIL HASHES")<1024,L"Неожиданный формат базы");
 std::set<W> out;std::string line;std::istringstream input(data);
 while(std::getline(input,line)){
 if(line.size()<65||line[64]!=';')continue;
 if(line.find_first_not_of("0123456789abcdefABCDEF")!=64)continue;
 W h(line.begin(),line.begin()+64);for(auto&c:h)c=towlower(c);out.insert(h);
 }
 require(out.size()>=1000,L"Неполная база");return out;
}
inline void merge(const std::set<W>& s){Lock l(dbMutex);for(auto&h:s)if(!inPacked(h))signatures.insert(h);}
inline const W paths[]={
 L"/Neo23x0/signature-base/master/iocs/hash-iocs.txt",
 L"/amitambekar510/Malicious-Hash-Threat-List/main/hashes/sha256/malicious_SHA256_hashes_aa.txt",
 L"/amitambekar510/Malicious-Hash-Threat-List/main/hashes/sha256/malicious_SHA256_hashes_ab.txt",
 L"/amitambekar510/Malicious-Hash-Threat-List/main/hashes/sha256/malicious_SHA256_hashes_ac.txt",
 L"/sylvode/sd-signatures/main/hashes/sha256/malwarebazaar.txt",
 L"/sylvode/sd-signatures/main/hashes/sha256/urlhaus.txt"};
inline const W names[]={L"Signature Base",L"Ambekar 1",L"Ambekar 2",L"Ambekar 3",L"MalwareBazaar",L"URLhaus",L"VirusShare"};
inline std::string get(const W&domain,const W&path,size_t limit,const W&tag={},W* received=nullptr){
 cloud::Http session(WinHttpOpen(L"Lite Antivirus/1.1.1",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,nullptr,nullptr,0));
 WinHttpSetTimeouts(session.h,6000,8000,10000,15000);
 cloud::Http host(WinHttpConnect(session.h,domain.c_str(),443,0));
 cloud::Http req(WinHttpOpenRequest(host.h,L"GET",path.c_str(),nullptr,nullptr,nullptr,WINHTTP_FLAG_SECURE|WINHTTP_FLAG_REFRESH));
 DWORD policy=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;require(WinHttpSetOption(req.h,WINHTTP_OPTION_REDIRECT_POLICY,&policy,4));
 W header=tag.empty()?W{}:L"If-None-Match: "+tag+L"\r\n";
 require(WinHttpSendRequest(req.h,header.empty()?nullptr:header.c_str(),DWORD(header.size()),nullptr,0,0,0)&&WinHttpReceiveResponse(req.h,nullptr));
 DWORD code=0,n=4;require(WinHttpQueryHeaders(req.h,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&code,&n,nullptr));
 if(code==304&&!tag.empty())return {};
 require(code==200);
 if(received){
 wchar_t value[256]{};DWORD len=sizeof value;
 if(WinHttpQueryHeaders(req.h,WINHTTP_QUERY_ETAG,nullptr,value,&len,nullptr)&&len<sizeof value&&wcspbrk(value,L"\r\n")==nullptr)*received=value;
 }
 char b[32768];std::string data;
 do{require(!stopping&&WinHttpReadData(req.h,b,sizeof b,&n));data.append(b,n);require(data.size()<=limit);}while(n);
 require(!data.empty());return data;
}
inline std::string fetch(int i=0){return get(L"raw.githubusercontent.com",paths[i],8*MiB);}
inline void syncVirusShare(){
 virusshare::update([](const W&p,size_t limit){return get(L"virusshare.com",p,limit);});
}
inline fs::path file(int i){return home/(i?L"feed"+std::to_wstring(i)+L".txt":W(L"feed.txt"));}
inline std::set<W> validate(int i,const std::string&data){
 if(i==0)return parse(data);
 std::set<W> out;size_t rows=0;
 std::string_view input(data);
 const std::string_view tail=i==4?" MalwareBazaar.Recent":i==5?" URLhaus.Payload":"";
 static constexpr auto digits=[]{
 std::array<BYTE,256> d{};
 for(int i=0;i<256;++i)d[i]=i>='0'&&i<='9'?i-'0':i>='a'&&i<='f'?i-'a'+10:i>='A'&&i<='F'?i-'A'+10:255;
 return d;
 }();
 while(!input.empty()){
 auto end=input.find('\n');auto line=input.substr(0,end);
 input.remove_prefix(end==input.npos?input.size():end+1);
 auto begin=line.find_first_not_of(" \t");
 if(begin==line.npos)continue;
 line.remove_prefix(begin);
 while(!line.empty()&&(line.back()=='\r'||line.back()==' '||line.back()=='\t'))line.remove_suffix(1);
 if(line.empty()||line.front()=='#')continue;
 require(line.size()==64+tail.size()&&line.substr(64)==tail,L"Ошибка формата");
 BYTE key[32];
 for(unsigned j=0;j<32;j++){
 auto a=digits[BYTE(line[2*j])],b=digits[BYTE(line[2*j+1])];
 require((a|b)<16,L"Ошибка формата");key[j]=BYTE(a*16+b);
 }
 require(++rows<=100000,L"Слишком большой список");
 if(!packedContains(key))out.insert(hex(key,32));
 }
 size_t minimum[]={0,50000,10000,1,1,1};
 require(rows>=minimum[i]&&rows<=100000,L"Неполный список");
 return out;
}
inline void apply(const std::string&data,int i=0){
 auto db=validate(i,data);auto tmp=file(i);tmp+=L"."+std::to_wstring(GetCurrentProcessId())+L".part";
 bool created=false;
 try{
 {File f(CreateFileW(tmp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 created=true;f.write(data.data(),data.size());require(FlushFileBuffers(f.h));}
 require(MoveFileExW(tmp.c_str(),file(i).c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH));
 }catch(...){if(created)DeleteFileW(tmp.c_str());throw;}
 merge(db);
}
inline W contentId(const std::string& data){
 SHA sha;sha.add((BYTE*)data.data(),data.size());return sha.finish();
}
inline W loaded[6];
inline void syncList(int i){
 static W tags[6];
 W incoming;
 auto body=get(L"raw.githubusercontent.com",paths[i],8*MiB,fs::is_regular_file(file(i))?tags[i]:W{},&incoming);
 if(body.empty())return;
 auto id=contentId(body);
 if(loaded[i]!=id||!fs::is_regular_file(file(i))||fs::file_size(file(i))!=body.size())updates::apply(body,i);
 loaded[i]=std::move(id);
 tags[i]=incoming;
}
inline ULONGLONG due[7]{},lastSuccess[7]{};
inline bool hourly=false,scheduledHourly=false;
inline constexpr u64 interval(bool hour){return hour?3600000ULL:86400000ULL;}
inline void schedule(){
 if(running||scheduledHourly==hourly)return;
 scheduledHourly=hourly;
 for(int i=0;i<7;i++)if(lastSuccess[i]){auto now=GetTickCount64();auto age=now-lastSuccess[i];due[i]=age>=interval(hourly)?0:now+interval(hourly)-age;}
 next=*std::min_element(due,due+7);
}
inline void init(){
 scheduledHourly=hourly;
 virusshare::load();
 for(int i=0;i<6;i++)try{
 auto p=file(i);if(!fs::exists(p)||fs::file_size(p)>8*MiB)continue;
 File in(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
 auto size=in.size();require(size>0&&size<=8*MiB);
 std::string data(size_t(size),'\0');in.read(data.data(),DWORD(size));merge(validate(i,data));loaded[i]=contentId(data);
 auto age=fs::file_time_type::clock::now()-fs::last_write_time(p);
 auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(age).count();
 if(ms>=0&&ms<86400000){
 auto now=GetTickCount64();
 lastSuccess[i]=now-ms;
 if(u64(ms)<interval(hourly))due[i]=now+interval(hourly)-ms;
 }
 }catch(...){}
 next=*std::min_element(due,due+7);
 if(*std::min_element(due,due+6))status=L"6 баз и VirusShare · локально";
}
inline void tick(bool force=false){
 if(running)return;
 schedule();
 if(!force&&GetTickCount64()<next)return;
 if(worker.joinable())worker.join();
 running=true;
 worker=std::thread([force,period=interval(hourly)]{
 SetThreadPriority(GetCurrentThread(),THREAD_MODE_BACKGROUND_BEGIN);
 int ok=0;
 for(int i=0;i<7&&!stopping;i++){
 if(!force&&gaming)break;
 if(!force&&due[i]>GetTickCount64()){++ok;continue;}
 try{if(i==6)syncVirusShare();else syncList(i);++ok;lastSuccess[i]=GetTickCount64();due[i]=lastSuccess[i]+period;}
 catch(...){lastSuccess[i]=0;due[i]=GetTickCount64()+3600000;logEvent(names[i]+L" · не обновлена, повтор через час");}
 }
 W msg=L"Базы: "+std::to_wstring(ok)+L" из 7"+(ok==7?L" актуальны":L" · см. журнал");
 {Lock l(guard);status=msg;}logEvent(msg);
 next=*std::min_element(due,due+7);
 running=false;redraw();
 });
}
}
