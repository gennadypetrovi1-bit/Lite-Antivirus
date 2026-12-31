#pragma once
#include "vault.h"
#include "picojson.h"
namespace cloud {
inline W keys[2];
inline std::mutex keyMutex;
inline bool valid(const W&s){return s.size()<=1024&&std::all_of(s.begin(),s.end(),[](wchar_t c){return c>=33&&c<=126;});}
inline void load(){
 if(!fs::exists(home/L"keys.bin"))return;
 File f(CreateFileW((home/L"keys.bin").c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(f.h,&info)&&ordinary(info.dwFileAttributes)&&info.nNumberOfLinks==1);
 require(f.size()<65536);Bytes raw(f.size());f.read(raw.data(),raw.size());auto d=protect(raw,false);std::string s(d.begin(),d.end());
 auto pos=s.find('\n');require(pos!=std::string::npos);
 W a(s.begin(),s.begin()+pos),b(s.begin()+pos+1,s.end());
 SecureZeroMemory(d.data(),d.size());SecureZeroMemory(s.data(),s.size());
 require(valid(a)&&valid(b));keys[0]=std::move(a);keys[1]=std::move(b);
}
inline void save(W a,W b){
 require(valid(a)&&valid(b),L"Проверьте символы в ключе");W text=a+L"\n"+b;auto data=protect(Bytes(text.begin(),text.end()),true);
 auto p=home/L"keys.new";
 {File f(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,0,nullptr));f.write(data.data(),data.size());require(FlushFileBuffers(f.h));}
 require(MoveFileExW(p.c_str(),(home/L"keys.bin").c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH));
 Lock lock(keyMutex);keys[0]=a;keys[1]=b;
}
struct Http{HINTERNET h;explicit Http(HINTERNET x):h(x){require(h,L"Сервис недоступен");}~Http(){WinHttpCloseHandle(h);}};
inline W parse(bool vt,std::string& data,bool* alert=nullptr,const W&expected={}){
 if(alert)*alert=false;
 picojson::value j;require(picojson::parse(j,data).empty(),L"Ошибка отчёта");
 if(alert&&!expected.empty()){
 require(j.is<picojson::object>(),L"Нет отчёта");
 auto& object=j.get(vt?"data":"FileGeneralInfo");
 require(object.is<picojson::object>(),L"Нет данных SHA-256");
 auto& id=object.get(vt?"id":"Sha256");
 require(id.is<std::string>(),L"Нет SHA-256");
 auto str=id.get<std::string>();
 require(str.size()==64&&!_wcsicmp(W(str.begin(),str.end()).c_str(),expected.c_str()),L"Другой SHA-256");
 }
 if(!vt){
 require(j.is<picojson::object>()&&j.get("Zone").is<std::string>(),L"Нет отчёта");
 auto zone=j.get("Zone").to_str();
 if(alert)*alert=zone=="Red";
 if(zone=="Red")return L"Kaspersky: Red";
 if(zone=="Yellow")return L"Kaspersky: нежелательное ПО";
 if(zone=="Green")return L"Kaspersky: угроз не обнаружено";
 return L"Kaspersky: недостаточно данных";
 }
 for(auto k:{"data","attributes","last_analysis_stats"}){require(j.is<picojson::object>(),L"Нет отчёта");auto v=j.get(k);j.swap(v);}
 require(j.is<picojson::object>()&&j.get("malicious").is<double>()&&j.get("suspicious").is<double>(),L"Нет отчёта");
 for(auto k:{"malicious","suspicious"}){
 double n=j.get(k).get<double>();require(n>=0&&n<=10000&&int(n)==n,L"Ошибка отчёта");
 }
 if(alert)*alert=j.get("malicious").get<double>()>=3;
 return L"VirusTotal: вредоносный — "+std::to_wstring(int(j.get("malicious").get<double>()))+L", подозрительный — "+std::to_wstring(int(j.get("suspicious").get<double>()));
}
inline W query(bool vt,W hash,W key,bool* alert=nullptr,DWORD* code=nullptr){
 require(hash.size()==64&&hash.find_first_not_of(L"0123456789abcdefABCDEF")==W::npos,L"Неверный SHA-256");
 if(key.empty()){
 require(!alert,L"Нет ключа API");
 W link=vt?L"https://www.virustotal.com/gui/file/"+hash:L"https://opentip.kaspersky.com/"+hash+L"/results?tab=lookup";
 CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
 auto ret=(INT_PTR)ShellExecuteW(nullptr,L"open",link.c_str(),nullptr,nullptr,SW_SHOW);CoUninitialize();
 require(ret>32,L"Не удалось открыть браузер");return L"Отчёт открыт в браузере";
 }
 require(std::all_of(key.begin(),key.end(),[](wchar_t c){return c>=33&&c<=126;}),L"Проверьте ключ");
 Http session(WinHttpOpen(L"LiteAntivirus/1.2",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,nullptr,nullptr,0));
 WinHttpSetTimeouts(session.h,8000,8000,10000,15000);
 Http host(WinHttpConnect(session.h,vt?L"www.virustotal.com":L"opentip.kaspersky.com",443,0));
 W path=(vt?L"/api/v3/files/":L"/api/v1/search/hash?request=")+hash;
 Http req(WinHttpOpenRequest(host.h,L"GET",path.c_str(),nullptr,nullptr,nullptr,WINHTTP_FLAG_SECURE));
 DWORD val=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;require(WinHttpSetOption(req.h,WINHTTP_OPTION_REDIRECT_POLICY,&val,sizeof val));
 W hdr=(vt?L"x-apikey: ":L"x-api-key: ")+key+L"\r\n";
 require(WinHttpSendRequest(req.h,hdr.c_str(),-1,nullptr,0,0,0)&&WinHttpReceiveResponse(req.h,nullptr),L"Ошибка сети");
 DWORD status=0,len=4;require(WinHttpQueryHeaders(req.h,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&status,&len,nullptr));
 if(code)*code=status;
 if(status==404)return L"Отчёт пока отсутствует";
 if(status==429)return L"Лимит запросов исчерпан";
 if(status!=200)return L"Ошибка доступа: HTTP "+std::to_wstring(status);
 std::string data;char buf[8192];DWORD n;
 for(;;){require(WinHttpReadData(req.h,buf,sizeof buf,&n));if(!n)break;data.append(buf,n);require(data.size()<2000000);}
 return parse(vt,data,alert,hash);
}
}
