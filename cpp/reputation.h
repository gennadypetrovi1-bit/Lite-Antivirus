#pragma once
#include <wintrust.h>
#include <softpub.h>
namespace reputation {
inline LONG verify(const W&p,HANDLE file=nullptr){
 WINTRUST_FILE_INFO info{};info.cbStruct=sizeof info;info.pcwszFilePath=p.c_str();info.hFile=file;
 WINTRUST_DATA d{};d.cbStruct=sizeof d;d.dwUIChoice=WTD_UI_NONE;d.fdwRevocationChecks=WTD_REVOKE_NONE;
 d.dwUnionChoice=WTD_CHOICE_FILE;d.pFile=&info;d.dwStateAction=WTD_STATEACTION_VERIFY;
 d.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL|WTD_REVOCATION_CHECK_NONE;
 GUID policy=WINTRUST_ACTION_GENERIC_VERIFY_V2;
 LONG rc=WinVerifyTrust((HWND)INVALID_HANDLE_VALUE,&policy,&d);
 d.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust((HWND)INVALID_HANDLE_VALUE,&policy,&d);return rc;
}
inline W nameRule(const W&name,const W&lower,bool net){
 static const std::set<W> systemNames={L"svchost.exe",L"lsass.exe",L"winlogon.exe",L"csrss.exe",L"services.exe",L"taskmgr.exe",L"msmpeng.exe"};
 bool writable=net||lower.find(L"\\users\\")!=W::npos||lower.find(L"\\temp\\")!=W::npos;
 if(writable&&systemNames.count(name))return L"Lite.SystemName · имя системного процесса";
 if(name==L"svch0st.exe"||name==L"scvhost.exe"||name==L"1sass.exe"||name==L"svhost.exe")return L"Lite.Lookalike · похоже на имя Windows";
 if(writable&&(name==L"keygen.exe"||name==L"crack.exe"||name==L"activator.exe"))return L"Lite.RiskyTool · возможный активатор";
 return {};
}
inline W reason(const W&p,bool launch=false,HANDLE file=nullptr){
 if(p.size()<5||_wcsicmp(p.c_str()+p.size()-4,L".exe"))return {};
 W name=fs::path(p).filename().wstring();for(auto&c:name)c=towlower(c);
 if(name.size()<5||name.substr(name.size()-4)!=L".exe")return {};
 W ext=fs::path(name).stem().extension().wstring();
 static const std::set<W> masks={L".pdf",L".docx",L".doc",L".txt",L".jpg",L".png",L".xlsx",L".zip",L".mp3",L".mp4"};
 bool mask=masks.count(ext)||name.find(0x202e)!=W::npos;
 W lower=p;for(auto&c:lower)c=towlower(c);
 bool temp=lower.find(L"\\temp\\")!=W::npos;
 HANDLE zone=CreateFileW((p+L":Zone.Identifier").c_str(),GENERIC_READ,7,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 bool net=false;
 if(zone!=INVALID_HANDLE_VALUE){
 char data[1024];DWORD got=0;
 if(ReadFile(zone,data,sizeof data,&got,nullptr)){std::string info(data,got);net=info.find("ZoneId=3")!=std::string::npos||info.find("ZoneId=4")!=std::string::npos;}
 CloseHandle(zone);
 }
 W named=nameRule(name,lower,net);
 if(named.empty()&&!mask&&!temp&&!net&&!launch)return {};
 LONG rc=verify(p,file);
 if(rc==0&&!mask)return {};
 W why=mask?L"Lite.Disguise · маскировка расширения":!named.empty()?named:temp?L"запуск из временной папки":net?L"метка загрузки из сети":L"";
 if(rc!=0){if(!why.empty())why+=L", ";why+=rc==TRUST_E_NOSIGNATURE?L"нет цифровой подписи":L"подпись не подтверждена";}
 return why;
}
inline W prompt(const W&p,const W&reason){
 return (reason.empty()?W(L"Угроз не найдено. Запустить программу?"):L"Файл подозрителен. Запустить?\n\nВозможная угроза: "+reason)+L"\n\n"+p+L"\n\nЕсли не уверены в источнике, выберите «Нет».";
}
}
