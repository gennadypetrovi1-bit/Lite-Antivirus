#pragma once
#include "core.h"
namespace defense {
constexpr UINT Alarm=WM_APP+6;
inline std::mutex mutex;
inline W alert,folder;
inline std::map<W,ULONGLONG> recent;
inline ULONGLONG lastAlarm=0;
inline std::vector<std::shared_ptr<File>> shields;
inline W lower(W s){for(auto&c:s)c=towlower(c);return s;}
inline bool document(const W&path){
 static const std::set<W> types={L".docx",L".doc",L".pptx",L".xlsx",L".xls",L".rtf",L".pdf",L".odt",L".ods",L".txt",L".csv",L".png",L".jpg",L".jpeg",L".zip",L".7z",L".psd",L".mp4",L".sqlite"};
 return types.count(lower(fs::path(path).extension().wstring()));
}
inline bool observe(const W&p,DWORD action,ULONGLONG t){
 if(action==FILE_ACTION_ADDED)return false;
 auto ext=lower(fs::path(p).extension().wstring());
 bool suffix=ext==L".locked"||ext==L".encrypted"||ext==L".crypt";
 if(!suffix&&!document(p))return false;
 Lock l(mutex);
 if(lastAlarm&&t-lastAlarm<30000)return false;
 for(auto i=recent.begin();i!=recent.end();)if(t-i->second>8000)i=recent.erase(i);else ++i;
 recent[lower(p)]=t;
 if(!suffix&&recent.size()<10)return false;
 alert=suffix?L"Подозрительное расширение: "+fs::path(p).filename().wstring():L"Массовое изменение документов за 8 секунд";
 lastAlarm=t;recent.clear();logEvent(alert);if(window)PostMessageW(window,Alarm,0,0);return true;
}
inline W shield(const W&root){
 require(ordinary(GetFileAttributesW(root.c_str())),L"Недоступная папка или ссылка");
 std::vector<std::shared_ptr<File>> v;size_t missed=0,visited=0;
 std::vector<fs::path> todo{root};
 while(!todo.empty()&&!stopping){
 auto dir=todo.back();todo.pop_back();std::error_code ec;
 for(fs::directory_iterator it(dir,ec),end;!ec&&it!=end;it.increment(ec)){
 if(++visited>20000||v.size()>=1024)break;
 auto p=it->path();auto a=GetFileAttributesW(p.c_str());
 if(!ordinary(a)||p==home){++missed;continue;}
 if(a&FILE_ATTRIBUTE_DIRECTORY){todo.push_back(p);continue;}
 if(!document(p.wstring()))continue;
 try{v.push_back(std::make_shared<File>(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)));}
 catch(...){++missed;}
 }
 if(ec)++missed;
 if(visited>20000||v.size()>=1024)break;
 }
 Lock l(mutex);shields.swap(v);folder=shields.empty()?L"":root;
 return L"Только чтение: "+std::to_wstring(shields.size())+L"   ·   Пропуски: "+std::to_wstring(missed)+(visited>20000||shields.size()>=1024?L"   ·   Лимит":L"");
}
inline void clear(){Lock l(mutex);shields.clear();folder.clear();}
inline std::shared_ptr<File> gate(const W&p,const W&expected={}){
 require(lower(fs::path(p).extension().wstring())==L".exe",L"Выберите файл EXE");
 require(p.size()>3&&p[1]==L':'&&GetDriveTypeW(p.substr(0,3).c_str())==DRIVE_FIXED,L"Нужен локальный EXE");
 require(!locked(p),L"Запуск заблокирован");
 auto f=std::make_shared<File>(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 auto hash=digestFile(*f);
 require(expected.empty()||expected==hash,L"Файл изменился. Проверьте его заново.");
 if(knownBad(hash)){requestReview(p,hash);throw W(L"Запуск приостановлен по локальному списку. Облачного подтверждения нет.");}
 return f;
}
}
