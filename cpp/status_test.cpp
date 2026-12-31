#include "ui.h"
#include <iostream>
int main(){
 for(unsigned i=0;i<8;i++){
 auto missing=ui::missingSettings(i&1,i&2,i&4);
 if(missing.empty()!=(i==7))return 1;
 }
 auto before=GetTickCount64();
 for(int i=0;i<7;i++)updates::lastSuccess[i]=before-7200000;
 updates::hourly=true;
 updates::running=true;
 updates::schedule();
 if(updates::scheduledHourly)return 2;
 updates::running=false;
 updates::schedule();
 for(auto due:updates::due)if(due!=0)return 3;
 updates::hourly=false;
 updates::schedule();
 for(auto due:updates::due)if(due!=before+79200000)return 4;
 std::cout<<"8 status combinations, seven schedules, deferred change OK"<<std::endl;
}
