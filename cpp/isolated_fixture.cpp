#include <windows.h>
int WINAPI WinMain(HINSTANCE,HINSTANCE,LPSTR,int){
 HANDLE t=nullptr;DWORD flag=0,n=0;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&t))return 2;
 BOOL ok=GetTokenInformation(t,TokenIsAppContainer,&flag,4,&n);
 CloseHandle(t);return ok&&flag?0:3;
}
