#include "cloud.h"
#include <iostream>
int main(){
 try{
 auto dir=known(FOLDERID_LocalAppData);require(!dir.empty());home=fs::path(dir)/L"LiteAntivirus";cloud::load();
 for(int i=0;i<2;++i){
 std::cout<<(i?"VT ":"Kaspersky ");
 if(cloud::keys[i].empty()){std::cout<<"missing"<<std::endl;continue;}
 try{
 W result=cloud::query(i,L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",cloud::keys[i]);
 auto n=WideCharToMultiByte(CP_UTF8,0,result.c_str(),-1,nullptr,0,nullptr,nullptr);
 std::string buf(n,0);WideCharToMultiByte(CP_UTF8,0,result.c_str(),-1,buf.data(),n,nullptr,nullptr);
 std::cout<<buf.c_str()<<std::endl;
 }catch(...){std::cout<<"unavailable"<<std::endl;}
 }
 }catch(...){return 1;}
}
