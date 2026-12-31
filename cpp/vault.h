#pragma once
#include "core.h"
inline Bytes protect(const Bytes& data,bool seal){
 DATA_BLOB a{DWORD(data.size()),const_cast<BYTE*>(data.data())},b{};
 require(seal?CryptProtectData(&a,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&b):CryptUnprotectData(&a,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&b),L"Ошибка защиты данных Windows");
 Bytes out(b.pbData,b.pbData+b.cbData);LocalFree(b.pbData);return out;
}
namespace vault {
struct Item{fs::path record;W path;u64 until=0;Bytes zone;bool old=false;};
inline Bytes bytes(const W&s){auto b=(const BYTE*)s.data();return Bytes(b,b+s.size()*2);}
inline W text(const Bytes& b){require(b.size()%2==0);W s(b.size()/2,L' ');memcpy(s.data(),b.data(),b.size());return s;}
inline void block(File&f,const Bytes& data){
 Bytes enc=protect(data,true);DWORD n=enc.size();f.write(&n,4);f.write(enc.data(),n);
}
inline Bytes block(File&f,DWORD max=MiB+8192){
 DWORD n;f.read(&n,4);require(n&&n<=max,L"Повреждён контейнер");Bytes b(n);f.read(b.data(),n);return protect(b,false);
}
inline W real(HANDLE h){
 W s(32768,0);auto n=GetFinalPathNameByHandleW(h,s.data(),s.size(),FILE_NAME_NORMALIZED);
 require(n>0&&n<s.size());s.resize(n);return s;
}
inline W show(W p){return p.substr(0,4)==L"\\\\?\\"?p.substr(4):p;}
inline bool inside(W a,W b){if(b.empty())return false;b+=L"\\";return !_wcsnicmp(a.c_str(),b.c_str(),b.size());}
inline Bytes zone(HANDLE src,const W&path){
 alignas(8) BYTE info[8192];require(GetFileInformationByHandleEx(src,FileStreamInfo,info,sizeof info),L"Нужен файл на NTFS");
 Bytes tag;
 for(DWORD off=0;;){
 auto s=(FILE_STREAM_INFO*)(info+off);W name(s->StreamName,s->StreamNameLength/2);
 if(!_wcsicmp(name.c_str(),L":Zone.Identifier:$DATA")){
 File z(CreateFileW((path+L":Zone.Identifier").c_str(),GENERIC_READ,7,nullptr,OPEN_EXISTING,0,nullptr));
 require(z.size()>0&&z.size()<=65536);tag.resize(z.size());z.read(tag.data(),tag.size());
 }else require(name==L"::$DATA",L"Есть дополнительные потоки");
 if(!s->NextEntryOffset)break;off+=s->NextEntryOffset;
 }
 return tag;
}
inline Item header(File&f,const fs::path& p,Bytes* legacy=nullptr){
 Item item;item.record=p;
 if(p.extension()==L".laq"){
 require(f.size()<=9*MiB);Bytes data(f.size());f.read(data.data(),data.size());auto b=protect(data,false);
 require(b.size()>11&&!memcmp(b.data(),"LiteQ1",6));auto zero=std::find(b.begin()+6,b.end(),0);
 size_t after=zero-b.begin()+1;require(after+4<=b.size());
 item.path=fs::u8path(std::string(b.begin()+6,zero)).wstring();
 DWORD n;memcpy(&n,b.data()+after,4);after+=4;require(n<=65536&&after+n<=b.size());
 item.zone.assign(b.begin()+after,b.begin()+after+n);
 if(legacy)legacy->assign(b.begin()+after+n,b.end());
 item.old=true;
 }else{
 W meta=text(block(f,131072));require(meta.substr(0,7)==L"LiteQ3|");
 item.path=meta.substr(7);
 if(p.extension()==L".lq3"){
 auto name=p.stem().wstring();auto i=name.find(L'-');require(i==11&&name.size()==44);
 item.until=std::stoull(name.substr(0,i));require(item.until>13000000000ull);
 }
 }
 require(item.path.size()>6&&item.path.substr(0,4)==L"\\\\?\\"&&item.path[5]==L':'&&item.path[6]==L'\\',L"Неверный путь");
 return item;
}
inline std::vector<Item> list(){
 std::vector<Item> v;std::error_code ec;
 for(fs::directory_iterator it(home,ec),end;!ec&&it!=end;it.increment(ec)){
 auto p=it->path();auto e=p.extension();if(e!=L".lq3"&&e!=L".laq"&&e!=L".pending")continue;
 try{File f(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));v.push_back(header(f,p));}
 catch(...){logEvent(L"Нельзя прочитать карантин   ·   "+p.filename().wstring());}
 }
 return v;
}
inline void purge(const Item&item,bool automatic){
 File f(CreateFileW(item.record.c_str(),GENERIC_READ|DELETE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 auto stored=header(f,item.record);require(stored.path==item.path&&stored.until==item.until);
 if(automatic)require(stored.until&&stored.until<=now()&&!stored.old);
 f.erase();logEvent(L"Удалено из карантина   ·   "+show(item.path));
}
inline W decode(File&f,File*out,Bytes&tag,u64 total,u64* decodedSize=nullptr){
 auto z=block(f,131072);require(!z.empty()&&z.size()<=65537);tag.assign(z.begin()+1,z.end());
 SHA sum;u64 done=0;
 for(;;){
 auto b=block(f);require(!b.empty());
 if(b[0]==0){if(decodedSize)*decodedSize=done;W got=sum.finish();require(text(Bytes(b.begin()+1,b.end()))==got,L"Проверка содержимого не пройдена");return got;}
 require(b[0]==1&&b.size()<=MiB+1);
 done+=b.size()-1;require(done<=MaxFile);
 sum.add(b.data()+1,b.size()-1);if(out)out->write(b.data()+1,b.size()-1);
 progress=50+49*done/std::max<u64>(1,total);
 }
}
inline void isolate(const W&p,const W&expected){
 HANDLE raw=CreateFileW(p.c_str(),GENERIC_READ|DELETE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr);
 require(raw!=INVALID_HANDLE_VALUE,L"Файл занят или недостаточно прав. Закройте приложение и повторите.");File src(raw);
 BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(src.h,&info)&&ordinary(info.dwFileAttributes)&&info.nNumberOfLinks==1&&!(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_SYSTEM)),L"Нужен обычный файл без ссылок");
 W path=real(src.h),plain=show(path);wchar_t win[MAX_PATH],exe[32768];GetWindowsDirectoryW(win,MAX_PATH);GetModuleFileNameW(nullptr,exe,32768);
 require(plain.size()>3&&plain[1]==L':'&&!inside(plain,win)&&!inside(plain,home.wstring())&&_wcsicmp(plain.c_str(),exe)!=0,L"Защищённый путь");
 u64 total=src.size();require(total<=MaxFile,L"Лимит 15 ГиБ");
 require(fs::space(home).available>total+total/100+4*MiB,L"Мало места для копии");
 auto tag=zone(src.h,path);BYTE rand[16];require(BCryptGenRandom(nullptr,rand,sizeof rand,BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0);
 W id=hex(rand,16);auto stage=home/(id+L".pending");
 File target(CreateFileW(stage.c_str(),GENERIC_READ|GENERIC_WRITE|DELETE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 bool removed=false;
 try{
 block(target,bytes(L"LiteQ3|"+path));Bytes t{1};t.insert(t.end(),tag.begin(),tag.end());block(target,t);
 Bytes b(MiB+1);b[0]=1;SHA sum;u64 done=0;
 while(done<total){
 DWORD n=DWORD(std::min<u64>(MiB,total-done));b.resize(n+1);src.read(b.data()+1,n);sum.add(b.data()+1,n);block(target,b);
 done+=n;progress=49*done/total;
 }
 W hash=sum.finish();require(expected.empty()||hash==expected,L"Файл изменился. Повторите проверку");
 auto end=bytes(hash);end.insert(end.begin(),0);block(target,end);require(FlushFileBuffers(target.h));
 require(SetFilePointerEx(target.h,{},nullptr,FILE_BEGIN));auto item=header(target,stage);Bytes check;
 require(item.path==path&&decode(target,nullptr,check,total)==hash&&check==tag,L"Копия не проверена");
 src.erase();removed=true;
 W final=(home/(std::to_wstring(now()+TTL)+L"-"+id+L".lq3")).wstring();
 Bytes buf(sizeof(FILE_RENAME_INFO)+final.size()*2);
 auto r=(FILE_RENAME_INFO*)buf.data();r->FileNameLength=final.size()*2;memcpy(r->FileName,final.c_str(),final.size()*2);
 require(SetFileInformationByHandle(target.h,FileRenameInfo,r,buf.size()),L"Копия сохранена без таймера. Проверьте карантин");
 }catch(...){if(!removed)try{target.erase();}catch(...){}throw;}
}
inline bool restore(const Item&item){
 File f(CreateFileW(item.record.c_str(),GENERIC_READ|DELETE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 Bytes legacy;auto saved=header(f,item.record,&legacy);require(item.path==saved.path);
 auto parent=fs::path(item.path).parent_path();File dir(CreateFileW(parent.c_str(),FILE_READ_ATTRIBUTES,3,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr));
 require(!_wcsicmp(real(dir.h).c_str(),parent.c_str()),L"Исходная папка изменилась");
 auto handle=std::make_shared<File>(CreateFileW(item.path.c_str(),GENERIC_READ|GENERIC_WRITE|DELETE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 auto& out=*handle;
 W hash,reason;
 bool danger=false;
 try{
 if(saved.old){out.write(legacy.data(),legacy.size());SHA sha;sha.add(legacy.data(),legacy.size());hash=sha.finish();}
 else hash=decode(f,&out,saved.zone,f.size());
 if(!saved.zone.empty()){
 File z(CreateFileW((item.path+L":Zone.Identifier").c_str(),GENERIC_WRITE,7,nullptr,CREATE_ALWAYS,0,nullptr));z.write(saved.zone.data(),saved.zone.size());require(FlushFileBuffers(z.h));
 }
 require(FlushFileBuffers(out.h));
 danger=knownBad(hash);
 if(!danger&&scripts::supported(item.path)){
 require(SetFilePointerEx(out.h,{},nullptr,FILE_BEGIN));
 reason=scripts::checkOpen(out);
 danger=!reason.empty();
 }
 }catch(...){out.erase();throw;}
 handle.reset();
 if(danger)requestReview(show(item.path),hash);
 f.erase();
 return false;
}
}
