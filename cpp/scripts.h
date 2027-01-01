#pragma once
namespace scripts {
inline bool supported(const W&p){
 auto dot=p.find_last_of(L'.');
 if(dot==W::npos||p.size()-dot>4||!dot||p[dot-1]==L'\\'||p[dot-1]==L'/')return false;
 W e=p.substr(dot);for(auto&c:e)c=towlower(c);
 static const std::set<W> types={L".bat",L".cmd",L".vbs",L".vbe",L".vps",L".ps1",L".js",L".wsf",L".hta"};
 return types.count(e);
}
// Input is lower-case ASCII. Parse statements outside quoted strings and comments.
inline bool repeatedDialog(const std::string& text){
 if(text.find("inputbox")==std::string::npos&&text.find("msgbox")==std::string::npos)return false;
 struct Loop{bool conditional=false,dialog=false,exit=false;std::string variable;};
 std::vector<Loop> loops;
 std::string stmt;
 auto word=[](char c){return (c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_';};
 auto statement=[&](){
 while(!stmt.empty()&&stmt.back()==' ')stmt.pop_back();
 if(stmt.empty()||stmt=="rem"||stmt.rfind("rem ",0)==0)return false;
 if(stmt=="do"||stmt.rfind("do ",0)==0||stmt.rfind("while ",0)==0){
 if(loops.size()<128)loops.push_back({stmt!="do"});
 }
 if(loops.empty())return false;
 auto&loop=loops.back();
 if(stmt=="loop"||stmt.rfind("loop ",0)==0||stmt=="wend"){
 bool repeats=!loop.conditional&&stmt=="loop";
 if(!loop.variable.empty()){
 auto start=stmt.find(loop.variable,stmt.rfind("loop until ",0)==0?11:stmt.rfind("loop while ",0)==0?11:0);
 if(start!=std::string::npos&&(start==0||!word(stmt[start-1]))&&
 (start+loop.variable.size()==stmt.size()||!word(stmt[start+loop.variable.size()]))&&
 stmt.find('#')!=std::string::npos&&stmt.find('=')!=std::string::npos)repeats=true;
 }
 bool hit=loop.dialog&&!loop.exit&&repeats;loops.pop_back();return hit;
 }
 if(stmt.find("exit do")!=std::string::npos||stmt.find("wscript.quit")!=std::string::npos)loop.exit=true;
 for(auto name:{"inputbox","msgbox"}){
 auto pos=stmt.find(name);
 if(pos==std::string::npos||(pos&&word(stmt[pos-1])))continue;
 auto end=pos+strlen(name);if(end<stmt.size()&&word(stmt[end]))continue;
 loop.dialog=true;
 auto eq=stmt.rfind('=',pos);
 if(eq!=std::string::npos){
 auto last=stmt.find_last_not_of(' ',eq?eq-1:0);
 if(last!=std::string::npos){
 auto first=last+1;while(first&&word(stmt[first-1]))--first;
 loop.variable=stmt.substr(first,last+1-first);
 }
 }
 }
 return false;
 };
 bool quote=false,comment=false;
 for(size_t i=0;i<=text.size();++i){
 char c=i==text.size()?'\n':text[i];
 if(c=='\r'||c=='\n'||(!quote&&!comment&&c==':')){
 if(!stmt.empty()&&stmt.back()=='\\')stmt.pop_back();
 if(statement())return true;
 stmt.clear();quote=comment=false;continue;
 }
 if(comment)continue;
 if(c=='"'){
 if(quote&&i+1<text.size()&&text[i+1]=='"'){++i;continue;}
 quote=!quote;if(quote)stmt+=(i+1<text.size()&&text[i+1]=='"')?'~':'#';continue;
 }
 if(quote)continue;
 if(c=='\''){comment=true;continue;}
 if(c==' '||c=='\t'){if(!stmt.empty()&&stmt.back()!=' ')stmt+=' ';continue;}
 stmt+=c;
 }
 return false;
}
inline W analyze(std::string text){
 for(auto&c:text)if(c>='A'&&c<='Z')c+='a'-'A';
 if(repeatedDialog(text))return L"повторяющееся окно ввода или сообщения в цикле";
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
