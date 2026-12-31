#include "ui.h"
#include <psapi.h>
#include <iostream>
u64 cpu(){
 FILETIME a,b,k,u;require(GetProcessTimes(GetCurrentProcess(),&a,&b,&k,&u));
 return ((u64(k.dwHighDateTime)<<32)|k.dwLowDateTime)+((u64(u.dwHighDateTime)<<32)|u.dwLowDateTime);
}

void measure(const char*label,u64 t,u64 c){
 PROCESS_MEMORY_COUNTERS pm{};GetProcessMemoryInfo(GetCurrentProcess(),&pm,sizeof pm);
 std::cout<<label<<" wall_ms="<<GetTickCount64()-t<<" CPU_ms="<<(cpu()-c)/10000.<<" peak_MiB="<<pm.PeakWorkingSetSize/1048576.<<" current_MiB="<<pm.WorkingSetSize/1048576.<<std::endl;
}
int main(){
 try{
 require(budget(700,64));auto t=GetTickCount64(),c=cpu();
 loadDB();measure("load",t,c);
 t=GetTickCount64();c=cpu();
 int i=0;
 for(auto path:{"hash-iocs.txt","databases/aa.txt","databases/ab.txt","databases/ac.txt","databases/malwarebazaar.txt","databases/urlhaus.txt"}){
 std::ifstream in(path,std::ios::binary);std::string data((std::istreambuf_iterator<char>(in)),{});
 updates::merge(updates::validate(i++,data));
 }
 measure("feeds",t,c);std::cout<<"records="<<dbSize()<<std::endl;
 auto dir=fs::temp_directory_path()/(L"LitePerf-"+std::to_wstring(GetTickCount64()));
 require(fs::create_directory(dir));
 for(int j=0;j<320;j++){std::ofstream f(dir/(std::to_string(j)+(j%2?".cmd":".txt")));f<<"echo example "<<j;}
 IO_COUNTERS a{},b{};GetProcessIoCounters(GetCurrentProcess(),&a);
 t=GetTickCount64();c=cpu();
 for(int j=0;j<4;j++)scan({dir.wstring()},L"test");
 GetProcessIoCounters(GetCurrentProcess(),&b);
 measure("scan",t,c);
 std::cout<<"files="<<checked<<" skipped="<<skips<<" reads="<<b.ReadOperationCount-a.ReadOperationCount<<" bytes="<<b.ReadTransferCount-a.ReadTransferCount<<std::endl;
 for(int j=0;j<320;j++)fs::remove(dir/(std::to_string(j)+(j%2?".cmd":".txt")));
 fs::remove(dir);
 require(checked==1280&&skips==0);
 }catch(...){return 1;}
}
