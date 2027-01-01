#include <windows.h>
#include <shellapi.h>
#include <atomic>
#include <string>
#include <iostream>
using W=std::wstring;
#include "strict.h"
int main(){
 CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
 using namespace strict;
 for(int i=0;i<3;i++){
  int s=execute(Check);
  std::cout<<"Check "<<s<<std::endl;
  if(s<20||s>25)return 1;
  if(execute(Test)!=0)return 2;
  if(s==20&&execute(Probe)!=0)return 3;
 }
 return 0;
}
