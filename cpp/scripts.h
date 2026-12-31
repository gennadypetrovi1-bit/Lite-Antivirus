#pragma once
namespace scripts {
inline bool supported(const W&p){
 auto dot=p.find_last_of(L'.');
 if(dot==W::npos||p.size()-dot>4||!dot||p[dot-1]==L'\\'||p[dot-1]==L'/')return false;
 W e=p.substr(dot);for(auto&c:e)c=towlower(c);
 static const std::set<W> types={L".bat",L".cmd",L".vbs",L".vbe",L".vps",L".ps1",L".js",L".wsf",L".hta"};
 return types.count(e);
}
inline W analyze(std::string text){
 for(auto&c:text)if(c>='A'&&c<='Z')c+='a'-'A';
 std::istringstream lines(text);std::string line;
 unsigned launches=0;bool loop=false,shell=false,self=false,download=false,eval=false;
 std::set<std::string>labels,jumps;
 while(std::getline(lines,line)){
 for(char&c:line)if(c=='\t'||c=='\r'||c=='@'||c=='"')c=' ';
 line.erase(0,line.find_first_not_of(' '));
 if(line.empty()||line[0]=='#'||line[0]=='\''||line.rfind("::",0)==0||line.rfind("rem ",0)==0||line.rfind("echo ",0)==0)continue;
 line=" "+line+" ";
 auto has=[&](const char*s){return line.find(s)!=std::string::npos;};
 // Treat security policy writes as sensitive even if the script claims to repair them.
 bool registryWrite=has("reg add ")||has("reg.exe add ")||has("reg delete ")||has("reg.exe delete ")||
                    has("regwrite")||has("set-itemproperty")||has("new-itemproperty")||has("remove-itemproperty");
 if(registryWrite&&(has("disabletaskmgr")||has("enablelua")||has("consentpromptbehavioradmin")))
 return L"изменение настроек UAC или диспетчера задач";
 if((registryWrite&&(has("windows defender")||has("disablerealtimemonitoring")))||
    (has("set-mppreference")&&has("disable"))||((has("sc stop ")||has("net stop "))&&has("windefend")))
 return L"изменение защиты Microsoft Defender";
 if((registryWrite&&(has("\\currentversion\\run ")||has("\\currentversion\\runonce ")||has("\\startupapproved\\")))||
    (has("\\startup\\")&&(has("copy ")||has("move ")||has("createshortcut"))))
 return L"изменение автозагрузки";
 if(has("restart-computer")||has("stop-computer")||has("win32shutdown")||
    ((has(" shutdown ")||has("shutdown.exe "))&&(has(" /s ")||has(" /r ")||has(" /p ")||has(" -s ")||has(" -r "))))
 return L"запрос выключения или перезагрузки";
 if(line[1]==':')labels.insert(line.substr(2,line.find(' ',2)-2));
 auto j=line.find(" goto ");
 if(j!=std::string::npos){auto p=line.find_first_not_of(" :",j+6);if(p!=std::string::npos)jumps.insert(line.substr(p,line.find(' ',p)-p));}
 loop|=has(" for ")||has(" for(")||has(" while")||has(" do ")||has("foreach")||has(" loop ")||has("..")&&has("|");
 shell|=has(" cmd ")||has("cmd.exe")||has("powershell")||has("wscript.shell")||has("pwsh")||has("conhost");
 self|=has("%0")||has("%~f0")||has("scriptfullname")||has("$pscommandpath");
 for(auto token:{" start ","start-process",".run(",".run ",".exec(","shellexecute","process.start"," cmd /","cmd.exe /"}){
 for(size_t i=0;(i=line.find(token,i))!=std::string::npos;i+=strlen(token))++launches;
 }
 download|=has("downloadstring")||has("downloadfile")||has("invoke-webrequest")||has("xmlhttp");
 eval|=has("invoke-expression")||has(" iex ")||has("executeglobal")||has(" -encodedcommand ");
 }
 for(auto&j:jumps)if(labels.count(j))loop=true;
 if(launches>=6||(launches&&self)||(launches&&loop&&(shell||text.size()<4096)))return L"повторный запуск процессов";
 if(download&&eval)return L"загрузка и исполнение кода";
 return {};
}
inline W checkBytes(std::string raw){
 if(raw.substr(0,3)=="\xef\xbb\xbf")raw.erase(0,3);
 if(raw.substr(0,2)=="\xff\xfe"||raw.substr(0,2)=="\xfe\xff")raw.erase(0,2);
 raw.erase(std::remove(raw.begin(),raw.end(),'\0'),raw.end());
 return analyze(std::move(raw));
}
inline W checkOpen(File&f){
 std::string raw(size_t(std::min<u64>(f.size(),512*1024)),0);
 f.read(raw.data(),raw.size());
 return checkBytes(std::move(raw));
}
inline W check(const W&p){
 if(!supported(p))return {};
 File f(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
 return checkOpen(f);
}
}
