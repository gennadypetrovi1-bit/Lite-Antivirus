#include "core.h"
#include <iostream>
static W sent;
int main(){
 try{
 loadDB();
 std::cout<<"records "<<dbSize()<<" SHA-256 "<<dbSize()-mdCount<<" MD5 "<<mdCount<<std::endl;
 require(dbSize()>=962230);
 for(size_t i=0;i<mdCount;++i){
 require(!i||memcmp(mdEntry(i-1),mdEntry(i),16)<0);
 require(prefilterMatch(mdEntry(i)));
 }
 std::cout<<"full lookup OK"<<std::endl;
 auto dir=fs::temp_directory_path()/(L"LiteMdTest"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(dir));
 auto path=dir/L"check.txt";
 {std::ofstream f(path);f<<"abc";}
 reviewHash=[](const W&,const W&hash){sent=hash;};
 inspect(path.wstring(),true);
 require(sent.empty()&&matches.empty());
 Bytes mock(65537*4+16);
 BYTE key[]={0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72};
 memcpy(mock.data()+65537*4,key,16);
 for(size_t i=0x9002;i<=65536;++i)mock[4*i]=1;
 mdIndex=mock.data();mdCount=1;
 inspect(path.wstring(),true);
 require(sent==L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
 require(!locked(path.wstring())&&matches.empty());
 require(fs::remove(path)&&fs::remove(dir));
 std::cout<<"candidate only, SHA-256 preserved, no block OK"<<std::endl;
 }catch(...){return 1;}
}
