#include "sandbox.h"
#include <iostream>
int main(){
 try{
 File f(CreateFileW(L".build\\fixture.exe",GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
 std::cout<<"elevated="<<sandbox::elevated()<<std::endl;
 require(!sandbox::activity(0,301,10*MiB,10000).empty());
 require(!sandbox::activity(40000000,0,0,10000).empty());
 require(sandbox::activity(25000,2,1000,10000).empty());
 W s=sandbox::execute(f,false);
 std::cout<<"exit "<<std::string(s.end()-1,s.end())<<std::endl;
 return s.substr(s.size()-2)==L" 0"?0:1;
 }catch(W e){std::cout<<"error "<<GetLastError()<<" "<<std::string(e.begin(),e.end())<<std::endl;return 1;}catch(...){return 2;}
}
