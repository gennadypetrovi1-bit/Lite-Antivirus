#pragma once
#include "monitor.h"
#include "cleanup.h"
#include "admin.h"
#include "updates.h"
#include "system_guard.h"
#include "strict.h"
namespace ui{
inline int gameMode=0;
inline W gameLabel(){return gameMode==0?(gaming?L"Игра: авто (вкл.)":L"Игра: авто"):gameMode==1?L"Игра: вкл.":L"Игра: выкл.";}
inline void gameTick(){
 QUERY_USER_NOTIFICATION_STATE state{};
 bool active=gameMode==1||(gameMode==0&&SUCCEEDED(SHQueryUserNotificationState(&state))&&state==QUNS_RUNNING_D3D_FULL_SCREEN);
 if(gaming.exchange(active)!=active){
 logEvent(active?L"Игровой режим: проверка диска на паузе, наблюдение включается отдельно":L"Игровой режим завершён");redraw();
 }
}
using namespace Gdiplus;
constexpr DWORD ink=0xFF172F38,muted=0xFF576F76,accent=0xFF007864,light=0xFFE2F6F0,white=0xFFFFFFFF,side=0xFF122F37,red=0xFFAF432E,grey=0xFFF1F5F6;
struct Button{int id;RectF r;};
inline std::vector<Button> buttons;
inline Match displayed;
inline bool reviewing=false;
inline int page=0,hover=-1,focus=-1,selection=0;
inline bool full=false;
inline bool autoStart=false;
inline W missingSettings(bool startup,bool elevated,bool hourly){
 W result;
 for(auto label:{startup?L"":L"автозапуск",elevated?L"":L"права администратора",hourly?L"":L"базы каждый час"})
 if(*label){if(!result.empty())result+=L", ";result+=label;}
 return result;
}
inline bool batchEnabled=false,vbEnabled=false;
inline HWND edits[2]{};
inline HICON icon;
inline std::vector<vault::Item> items;
inline float scale=1;
inline W number(u64 n){return std::to_wstring(n);}
inline W timeLeft(u64 t){
 if(!t)return L"Без таймера";
 auto epoch=now();auto s=t>epoch?t-epoch:0;
 return L"Удаление через "+number(s/60)+L":"+(s%60<10?L"0":L"")+number(s%60);
}
inline const wchar_t* names[]={L"Главная",L"Защита",L"Проверка",L"Карантин",L"Онлайн",L"Журнал",L"Настройки"};
inline const wchar_t* glyphs[]={L"\uE80F",L"\uEA18",L"\uE721",L"\uE72E",L"\uE753",L"\uE81C",L"\uE713"};
struct Painter{
 Graphics& g;
 float width,height,x,y,w;
 Painter(Graphics&graph,int cx,int cy):g(graph){
 scale=std::min({cx/880.f,cy/510.f,1.35f});
 width=cx/scale;height=cy/scale;
 g.ScaleTransform(scale,scale);g.SetSmoothingMode(SmoothingModeAntiAlias);
 g.SetTextRenderingHint(TextRenderingHintAntiAliasGridFit);
 w=std::min(930.f,width-268);x=208+(width-208-w)/2;y=24+std::max(0.f,(height-620)/5);
 }
 void box(float a,float b,float c,float d,DWORD color,float r=14){
 SolidBrush brush{Color(color)};if(!r){g.FillRectangle(&brush,a,b,c,d);return;}
 GraphicsPath p;float z=2*r;p.AddArc(a,b,z,z,180,90);p.AddArc(a+c-z,b,z,z,270,90);p.AddArc(a+c-z,b+d-z,z,z,0,90);p.AddArc(a,b+d-z,z,z,90,90);p.CloseFigure();g.FillPath(&brush,&p);
 }
 void text(W s,float a,float b,float c,float d,float size=15,DWORD color=ink,bool bold=false,int align=0,bool symbol=false){
 Font font(symbol?L"Segoe MDL2 Assets":L"Segoe UI",size,bold?FontStyleBold:FontStyleRegular,UnitPixel);
 SolidBrush brush{Color(color)};StringFormat fmt;fmt.SetAlignment(StringAlignment(align));fmt.SetLineAlignment(StringAlignmentCenter);
 fmt.SetTrimming(StringTrimmingEllipsisCharacter);fmt.SetFormatFlags(StringFormatFlagsNoWrap);
 g.DrawString(s.c_str(),-1,&font,RectF(a,b,c,d),&fmt,&brush);
 }
 void glyph(W s,float a,float b,float size=21,DWORD color=accent){
 text(s,a,b,32,32,size,color,false,1,true);
 }
 void region(int id,float a,float b,float c,float d){
 buttons.push_back({id,RectF(a,b,c,d)});
 if(focus==id){Pen p(Color(0xFF48BCA6),2);g.DrawRectangle(&p,a+1,b+1,c-2,d-2);}
 }
 void button(int id,W s,float a,float b,float c,bool primary=true){
 box(a,b,c,40,primary?(hover==id?0xFF005E50:accent):(hover==id?0xFFC9ECE2:light),9);
 text(s,a+4,b,c-8,40,14,primary?white:accent,true,1);region(id,a,b,c,40);
 }
 void entry(int id,W symbol,W title,W subtitle,float b,int action=0){
 box(x,b,w,81,hover==id?0xFFF8FFFD:white);
 box(x+17,b+18,45,45,light,12);glyph(symbol,x+24,b+25);
 text(title,x+79,b+13,w-230,28,17,ink,true);
 text(subtitle,x+79,b+41,w-144,26,14,muted);
 glyph(action==1?L"\uE768":L"\uE76C",x+w-53,b+24,16);
 region(id,x,b,w,81);
 }
 void badge(float a,float b,DWORD tone,bool warn){
 SolidBrush outer{Color(warn?0x19E53040:0x2379CDBA)},inner{Color(warn?0x27E53040:0x5279CDBA)};
 g.FillEllipse(&outer,a-82,b-82,164.f,164.f);g.FillEllipse(&inner,a-66,b-66,132.f,132.f);
 GraphicsPath shield;shield.StartFigure();shield.AddLine(a,b-51,a+44,b-35);shield.AddBezier(a+44,b-35,a+45,b+13,a+38,b+31,a,b+51);
 shield.AddBezier(a,b+51,a-38,b+31,a-45,b+13,a-44,b-35);shield.CloseFigure();
 LinearGradientBrush fill(PointF(a-36,b-40),PointF(a+38,b+37),Color(warn?0xFFEF5360:0xFF04B799),Color(tone));
 g.FillPath(&fill,&shield);
 Pen line(Color(white),7);line.SetStartCap(LineCapRound);line.SetEndCap(LineCapRound);
 if(warn){g.DrawLine(&line,a,b-21,a,b+4);g.DrawLine(&line,a,b+17,a,b+18);}
 else{g.DrawLine(&line,a-19,b,a-5,b+14);g.DrawLine(&line,a-5,b+14,a+21,b-15);}
 }
 void draw(){
 buttons.clear();g.Clear(Color(grey));box(0,0,208,height,side,0);
 HDC dc=g.GetHDC();DrawIconEx(dc,int(19*scale),int(23*scale),icon,int(34*scale),int(34*scale),0,nullptr,DI_NORMAL);g.ReleaseHDC(dc);
 text(L"Lite Antivirus",59,18,144,43,19,white,true);
 for(int i=0;i<7;i++){
 float b=i==6?height-61:89+i*48;
 if(i==page||i==hover)box(12,b,184,43,i==page?0xFF20534F:0xFF20414B,9);
 if(i==page)box(12,b+10,3,23,0xFF55DFC0,1.5);
 glyph(glyphs[i],23,b+6,19,i==page?0xFF79F4D6:0xFFC1D3D7);
 text(names[i],62,b,132,43,15,white,i==page);region(i,12,b,184,43);
 }
 float winY=89+6*48;
 if(page==8||hover==39)box(12,winY,184,43,page==8?0xFF20534F:0xFF20414B,9);
 glyph(L"\uE7F4",23,winY+6,19,0xFFC1D3D7);
 text(L"Windows",62,winY,115,43,15,white,page==8);region(39,12,winY,184,43);
 auto& sys=sysguard::current;
 if(sys.taskRisk||sys.uacRisk||sysguard::changed||(!sysguard::mute&&sys.defRisk))text(L"!",169,winY,20,43,18,0xFFFFB579,true);
 text(page==7?L"Разбор файлов":page==8?L"Защита Windows":names[page],x,y,w-110,42,27,ink,true);
 if(page==8)button(40,L"Проверить снова",x+w-277,y,164,false);
 glyph(full?L"\uE73F":L"\uE740",x+w-36,y+4,18,muted);region(9,x+w-44,y,44,40);
 text(L"F11",x+w-87,y,43,40,13,muted,false,2);
 y+=64;
 W last,status;std::deque<Match> found;std::deque<W> lines;
 int confirmed,total,heldCount;
 {Lock l(guard);
 if(page==0||page==2)last=lastResult;
 status=taskStatus;
 heldCount=int(scriptHolds.size());confirmed=int(matches.size());total=confirmed+int(reviews.size());
 if(page==7){found=matches;found.insert(found.end(),reviews.begin(),reviews.end());}
 if(page==5)lines=events;
 }
 int n=watchers.load();bool warn=confirmed>0||heldCount>0||n<7;
 W state=confirmed>0?L"Проверьте угрозы":heldCount?L"Сценарии заблокированы":!n?L"Наблюдение выключено":n<7?L"Часть папок недоступна":L"Наблюдение включено";
 W info=L"Папок под наблюдением: "+number(n)+L" из 7";
 if(page==0){
 W missing=missingSettings(autoStart,admin::running(),updates::hourly);
 bool setup=!missing.empty();
 warn=warn||setup;
 box(x,y,w,194,warn?0xFFFFE6E9:0xFFDBF5EE,18);
 text(setup&&confirmed==0&&!heldCount?L"Настройка не завершена":state,x+25,y+13,w-202,43,24,warn?0xFFB91C30:ink,true);
 text(heldCount?L"Заблокировано сценариев: "+number(heldCount):confirmed==0?(setup?state:W(L"Контроль настроек активен")):L"Откройте список и проверьте файлы",x+26,y+54,w-210,27,15,muted);
 text(setup?L"Нужно: "+missing:info,x+26,y+82,w-189,28,14,setup?0xFFB91C30:muted);
 button(confirmed==0&&!heldCount?1:10,confirmed==0&&!heldCount?L"Управление":L"Посмотреть",x+26,y+128,145);
 if(setup)button(6,L"Настроить",x+185,y+128,140,false);
 badge(x+w-108,y+97,warn?0xFFBA142B:accent,warn);
 float card=(w-28)/3;
 for(int i=0;i<3;i++){
 int id=i==0?(scanning?2:11):i==1?4:3;
 float a=x+(card+14)*i;
 float top=y+210;
 box(a,top,card,113,id==hover?0xFFF8FFFD:white);glyph(i==0?L"\uE721":i==1?L"\uE753":L"\uE72E",a+13,top+13,23);
 glyph(L"\uE76C",a+card-43,top+13,13,muted);
 text(i==0?(scanning?L"Ход проверки":L"Быстрая проверка"):i==1?L"Проверить онлайн":L"Карантин",a+17,top+53,card-20,28,15,ink,true);
 text(i==0?(scanning?number(checked)+L" файлов":L"Проверить сейчас"):i==1?W(L"По отпечатку файла"):L"Файлов: "+number(items.size()),a+17,top+79,card-21,23,13,muted);
 region(id,a,y+210,card,113);
 }
 text(last.empty()?L"Локальная база: "+number(dbSize())+L" отпечатков":last,x+2,y+338,w-4,38,14,muted);
 }else if(page==1){
 box(x,y,w,107,white);text(state,x+20,y+11,w-195,38,21,ink,true);
 text(info,x+20,y+50,w-185,28,15,muted);
 button(16,monitor::enabled?L"Остановить":L"Включить",x+w-163,y+31,143,!monitor::enabled);
 int mode=strict::state.load();
 box(x,y+114,w,61,white);
 text(L"Строгий режим · BAT, CMD, VBS",x+13,y+117,w-306,25,15,ink,true);
 text(strict::label(mode),x+13,y+141,w-303,27,13,mode==22?accent:mode==23||mode==25?0xFFBA142B:muted,false);
 if(mode!=1)button(51,L"Проверить",x+w-280,y+123,125,false);
 if(mode==20||strict::owned(mode))button(50,mode==20?L"Включить":L"Выключить",x+w-145,y+123,133,mode==20);
 button(27,sandbox::active?L"Остановить процесс":L"Изолировать EXE / SFX",x,y+181,237);
 button(10,L"Разбор: "+number(total),x+249,y+181,149,false);
 button(35,L"Меню EXE",x+410,y+181,149,false);
 size_t count;W dest,alarm;{Lock l(defense::mutex);count=defense::shields.size();dest=defense::folder;alarm=defense::alert;}
 text(count?L"Только чтение: "+number(count)+L"   ·   "+dest:L"Защита от шифрования документов",x,y+235,w,28,16,ink,true);
 button(28,count?L"Разрешить запись":L"Защитить папку",x,y+273,180,false);
 button(31,batchEnabled?L"BAT/CMD: вкл.":L"Вкл. BAT/CMD",x+190,y+273,149,!batchEnabled);
 button(49,vbEnabled?L"VBS: вкл.":L"Вкл. VBS",x+348,y+273,122,!vbEnabled);
 button(36,L"Ярлык EXE",x+481,y+273,126,false);
 text(sandbox::active?L"AppContainer · CPU до 5% · 64 МиБ · до 2 минут":busy?L"Проверяем…":status.empty()?alarm:status,x,y+323,w,40,14,muted);
 text(L"Наблюдение за 7 папками · проверено "+number(liveCount)+L" · пропущено "+number(liveSkipped),x,y+364,w,24,13,muted);
 }else if(page==2){
 if(scanning){
 box(x,y,w,213,white);text(gaming?L"Пауза · игровой режим":paused?L"На паузе":L"Проверка файлов",x+22,y+17,w-40,41,21,ink,true);
 text(number(checked)+L" проверено     "+number(skips)+L" пропущено     "+number(hits)+L" угроз",x+22,y+71,w-40,38,16);
 button(14,gaming?L"Снять паузу":paused?L"Продолжить":L"Пауза",x+22,y+138,144);
 button(15,L"Остановить",x+180,y+138,145,false);
 }else{
 entry(11,L"\uE945",L"Быстрая проверка",L"Рабочий стол, загрузки, автозагрузка и временные файлы",y,1);
 entry(12,L"\uEDA2",L"Полная проверка",L"Все внутренние диски",y+92,1);
 entry(13,L"\uE8B7",L"Выборочная проверка",L"Выберите файл, папку или диск",y+184,1);
 text(last,x+2,y+267,w,36,14,muted);
 }
 button(10,L"Разбор: "+number(total),x,y+313,183,false);
 }else if(page==3||page==7){
 bool q=page==3;int count=q?items.size():found.size();selection=std::clamp(selection,0,std::max(0,count-1));
 box(x,y,w,182,white);
 displayed={};reviewing=false;
 if(count){
 if(!q){displayed=found[selection];reviewing=selection>=confirmed;}
 W p=q?vault::show(items[selection].path):found[selection].path;
 text(fs::path(p).filename().wstring(),x+20,y+12,w-164,35,18,ink,true);
 text(number(selection+1)+L" из "+number(count),x+w-140,y+13,120,31,14,muted,false,2);
 text(p,x+20,y+52,w-40,29,14,muted);
 text(q?timeLeft(items[selection].until):!found[selection].reason.empty()?(scriptHeld(p)?L"Чтение заблокировано · ":locked(p)?L"Заблокирован · ":L"Не подтверждено · ")+found[selection].reason:(locked(p)?L"Угроза · доступ заблокирован":L"Угроза · доступ не заблокирован"),x+20,y+83,w-40,27,15,q?red:accent,true);
 bool exe=defense::lower(fs::path(p).extension().wstring())==L".exe";
 if(q){button(19,L"Восстановить",x+20,y+124,150);button(20,L"Удалить",x+182,y+124,165,false);}
 else{
 button(21,L"В карантин",x+14,y+124,118);
 if(reviewing&&exe)button(22,L"Запустить в изоляции",x+140,y+124,194,false);
 if(reviewing)button(48,scriptHeld(p)?L"Снять блокировку":L"Разрешить",x+(exe?342:140),y+124,exe?115:178,false);
 }
 if(count>1){button(17,L"‹",x+w-123,y+124,46,false);button(18,L"›",x+w-65,y+124,46,false);}
 }else{
 glyph(q?L"\uE72E":L"\uE73E",x+w/2-16,y+42,30);
 text(q?L"Карантин пуст":L"Список пуст",x,y+88,w,42,21,ink,true,1);
 }
 if(q){
 button(23,L"Добавить файлы",x,y+202,177);
 if(cleanup::searching)button(34,cleanup::cancelSearch?L"Останавливаем…":L"Остановить поиск",x+190,y+202,229,false);
 else if(count&&!busy)button(33,L"Удалить и найти копии",x+190,y+202,229,false);
 text(L"Любые форматы, включая DLL · до 15 ГиБ на файл. Удаление через 15 минут.",x,y+258,w,31,15,red,true);
 }else button(3,L"Открыть карантин",x,y+207,185,false);
 text(cleanup::searching?L"Файл удалён. Поиск копий · просмотрено "+number(cleanup::visitedCount):busy?W(L"Обработка файла…"):status,x,y+308,w,42,15,muted);
 }else if(page==4){
 entry(24,L"\uE753",L"Kaspersky OpenTIP",cloud::keys[0].empty()?L"Открыть отчёт в браузере":L"Запрос через API",y);
 entry(25,L"\uE753",L"VirusTotal",cloud::keys[1].empty()?L"Открыть отчёт в браузере":L"Запрос через API",y+92);
 text(L"Для проверки отправляется только SHA-256. Файл остаётся на компьютере.",x,y+194,w,33,15,muted);
 text(busy?L"Получаем результат…":!status.empty()?status:!downloads::automatic?W(L"Фоновая онлайн-проверка отключена"):L"Для проверки нужны оба ключа · введено: "+number(int(!cloud::keys[0].empty())+int(!cloud::keys[1].empty()))+L" из 2",x,y+245,w,39,17,ink,true);
 button(6,L"Настроить ключи",x,y+310,176,false);
 button(38,downloads::automatic?L"Автопроверка SHA-256: вкл.":L"Автопроверка SHA-256: выкл.",x+188,y+310,248,false);
 }else if(page==8){
 auto row=[&](int i,W title,W detail,bool warn){
 float b=y+i*61;box(x,b,w,55,white,10);
 text(title,x+15,b+3,w-232,25,15,ink,true);
 text(detail,x+15,b+26,w-232,23,13,warn?red:muted);
 };
 row(0,L"Диспетчер задач",sys.task,sys.taskRisk);
 row(1,L"Контроль учётных записей (UAC)",sys.uac,sys.uacRisk);
 button(45,L"Открыть",x+w-193,y+7,180,false);
 button(46,L"Настроить UAC",x+w-193,y+68,180,false);
 row(2,L"Microsoft Defender",sys.defender,sys.defRisk&&!sysguard::mute);
 button(41,sysguard::mute?L"Вернуть уведомления":L"Не беспокоить",x+w-193,y+129,180,false);
 row(3,L"Автозагрузка и файлы Windows",sysguard::changed?L"Есть изменения · проверьте список":(sys.partial||sys.limited)?L"Часть записей недоступна":L"Под наблюдением · "+number(sys.entries.size()),sysguard::changed);
 button(42,L"Показать записи",x+w-193,y+190,180,sysguard::changed);
 row(4,L"Выключение и перезагрузка",!sysguard::confirm?L"Без подтверждения":sysguard::allowedUntil>GetTickCount64()?L"Разрешено на одну минуту":L"Нужно подтверждение",false);
 button(43,sysguard::confirm?L"Изменить":L"Запрашивать",x+w-193,y+251,180,false);
 row(5,L"Антифишинг в Firefox",L"Расширение устанавливается отдельно",false);
 button(44,L"Папка расширения",x+w-193,y+312,180,false);
 }else if(page==5){
 if(lines.empty())text(L"Событий пока нет",x,y,w,40,18,muted);
 selection=std::clamp(selection,0,std::max(0,(int(lines.size())-1)/5));
 for(int i=0;i<5&&selection*5+i<int(lines.size());i++){
 box(x,y+i*58,w,51,white,10);text(lines[selection*5+i],x+14,y+i*58,w-28,51,14);}
 if(lines.size()>5){button(17,L"Назад",x,y+308,109,false);button(18,L"Далее",x+120,y+308,109,false);}
 }else{
 text(L"Личные ключи API",x,y,w,33,20,ink,true);
 text(L"При локальных признаках отправляется SHA-256 в оба сервиса.",x,y+40,w,30,15,muted);
 for(int i=0;i<2;i++){
 text(i?L"VirusTotal":L"Kaspersky",x,y+91+i*56,125,37,15,ink,true);
 }
 button(26,L"Сохранить",x,y+217,149);
 button(30,autoStart?L"Автозапуск: включён":L"Автозапуск: выключен",x+170,y+217,236,false);
 button(32,admin::running()?L"Процессы: проверка включена":L"Проверка процессов (UAC)",x,y+268,270,false);
 button(37,gameLabel(),x+418,y+217,185,false);
 button(47,updates::hourly?L"Базы: каждый час":L"Базы: раз в сутки",x+283,y+268,208,false);
 if(!status.empty())text(status,x,y+365,w,26,14,muted);
 W db;{Lock l(guard);db=updates::status;}
 button(29,L"Обновить базу",x,y+320,156,false);
 text(updates::running?L"Обновляем…":db+L" · "+number(dbSize()),x+170,y+320,w-170,40,14,muted);
 }
 }
};
}
