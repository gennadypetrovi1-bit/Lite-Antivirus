"use strict";
const api = browser.declarativeNetRequest;
const source = "https://phishing.army/download/phishing-army-domains.txt";
async function update() {
  const controller = new AbortController();
  const timer = setTimeout(()=>controller.abort(),90000);
  try {
    const response = await fetch(source,{credentials:"omit",redirect:"error",referrerPolicy:"no-referrer",signal:controller.signal});
    if (response.status !== 200 || !response.body) throw Error("download");
    let text="";
    const reader = response.body.getReader(), decoder = new TextDecoder();
    for (;;) {
      const {value,done} = await reader.read();
      if (done) break;
      text += decoder.decode(value,{stream:true});
      if (text.length > 8*1024*1024) {controller.abort();throw Error("size");}
    }
    const {rules,count} = buildRules(text+decoder.decode());
    const previous = await api.getDynamicRules();
    const oldCount=previous.reduce((n,r)=>n+(r.condition.requestDomains?.length||0),0);
    if (count < oldCount/2) throw Error("incomplete");
    await api.updateDynamicRules({removeRuleIds:previous.map(r=>r.id),addRules:rules});
    await browser.storage.local.set({count,updated:Date.now(),failed:false});
    return true;
  } catch {
    await browser.storage.local.set({failed:true});
    return false;
  } finally {clearTimeout(timer);}
}
let active;
function refresh(){
  if(!active) active=update().finally(()=>{active=null;});
  return active;
}
async function schedule() {
  browser.alarms.create("feed",{periodInMinutes:240});
  const {updated,failed}=await browser.storage.local.get(["updated","failed"]);
  if (!updated||failed||Date.now()-updated>=14400000) await refresh();
}
browser.runtime.onInstalled.addListener(schedule);
browser.runtime.onStartup.addListener(schedule);
browser.alarms.onAlarm.addListener(a=>{if(a.name==="feed")return refresh();});
browser.runtime.onMessage.addListener(msg=>{if(msg==="update")return refresh();});
