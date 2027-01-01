#pragma once
#include <wincrypt.h>
namespace strict {
enum Action {Check,Enable,Disable,Test,Probe};
inline std::atomic<int> state{0};
inline std::atomic<ULONGLONG> checkedAt{0};
inline bool owned(int s){return s>=22&&s<=25;}
inline W label(int s){
 switch(s){
 case 0:return L"Состояние не проверено";
 case 1:return L"Проверяем правила и запуск…";
 case 20:return L"Выключен";
 case 21:return L"Другие правила · изменение недоступно";
 case 22:return L"Работает · заблокировано 4 из 4";
 case 23:return L"Сбой · тестовый скрипт запустился";
 case 24:return L"Включён · блокировка не подтверждена";
 case 25:return L"Не работает · служба остановлена";
 default:return L"Не удалось прочитать правила";
 }
}
// Only the fixed resource from this executable crosses the UAC boundary.
inline int execute(Action action){
 auto res=FindResourceW(nullptr,MAKEINTRESOURCEW(104),RT_RCDATA);
 if(!res)return -1;
 auto p=(const char*)LockResource(LoadResource(nullptr,res));
 auto len=SizeofResource(nullptr,res);
 if(!p||!len||len>12000)return -1;
 W code=L"& {\n";
 for(DWORD i=0;i<len;i++){if(p[i]<=0)return -1;code+=p[i];}
 code+=L"\n} -UI -Action ";
 code+=action==Enable?L"Enable":action==Disable?L"Disable":action==Test?L"Test":action==Probe?L"Probe":L"Check";
 DWORD n=0,flags=CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF;
 if(!CryptBinaryToStringW((BYTE*)code.data(),code.size()*2,flags,nullptr,&n)||n>31500)return -1;
 W data(n,0);
 if(!CryptBinaryToStringW((BYTE*)code.data(),code.size()*2,flags,data.data(),&n))return -1;
 W args=L"-NoLogo -NoProfile -NonInteractive -EncodedCommand "+data;
 wchar_t sys[MAX_PATH];auto size=GetSystemDirectoryW(sys,MAX_PATH);
 if(!size||size>=MAX_PATH)return -1;
 W exe=W(sys)+L"\\WindowsPowerShell\\v1.0\\powershell.exe";
 bool change=action==Enable||action==Disable;
 SHELLEXECUTEINFOW info{sizeof(info)};
 info.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC|SEE_MASK_FLAG_NO_UI;
 info.lpVerb=change?L"runas":L"open";info.lpFile=exe.c_str();
 info.lpParameters=args.c_str();info.lpDirectory=sys;info.nShow=SW_HIDE;
 if(!ShellExecuteExW(&info)||!info.hProcess)return GetLastError()==ERROR_CANCELLED?-2:-1;
 DWORD result=0;
 bool done=WaitForSingleObject(info.hProcess,45000)==WAIT_OBJECT_0&&GetExitCodeProcess(info.hProcess,&result);
 CloseHandle(info.hProcess);
 return done?int(result):-1;
}
inline W perform(Action action){
 int change=0;
 if(action!=Check)change=execute(action);
 int s=execute(Check);
 if(action!=Check&&change==30&&((action==Enable&&(s==20||s==23||s==24))||(action==Disable&&owned(s)))){
  Sleep(1800);s=execute(Check);
 }
 if(s<20||s>25)s=-1;
 state=s;checkedAt=GetTickCount64();
 W result=L"Строгий режим · "+label(s);
 if(change==-2)return L"Отменено в Windows. "+result;
 if(action!=Check&&(change!=30||(action==Enable?!owned(s):s!=20)))return L"Изменение не подтверждено. "+result;
 return result;
}
}
