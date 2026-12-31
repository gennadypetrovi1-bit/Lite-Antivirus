"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const build=require("./browser/rules.js");
const lines=Array.from({length:1100},(_,i)=>"host"+i+".example");
let text="# Phishing Army\n"+lines.join("\n")+"\nexample.org/path\n*\n127.0.0.1\nhost0.example\n";
const {rules,count}=build(text);
assert.equal(count,1100);assert.equal(rules.length,3);
assert.throws(()=>build("invalid"));assert.throws(()=>build("# Phishing Army\nexample.org"));
let saved=[],meta={},onMessage;
const event={addListener(){}};
const browser={
 runtime:{onInstalled:event,onStartup:event,onMessage:{addListener(cb){onMessage=cb;}}},
 alarms:{onAlarm:event,create(){}},
 storage:{local:{async set(data){Object.assign(meta,data);}}},
 declarativeNetRequest:{
 async getDynamicRules(){return saved;},
 async updateDynamicRules({removeRuleIds,addRules}){
 assert.deepEqual(Array.from(removeRuleIds),saved.map(r=>r.id));
 saved=addRules;
 }}
};
const context={browser,buildRules:build,AbortController,setTimeout,clearTimeout,TextDecoder,fetch:async()=>new Response(text)};
vm.runInNewContext(fs.readFileSync("browser/background.js","utf8"),context);
(async()=>{
 assert.equal(await onMessage("update"),true);
 assert.equal(meta.count,1100);const good=saved;
 text="bad feed";assert.equal(await onMessage("update"),false);
 assert.equal(saved,good);assert(meta.failed);
 if(process.argv[2]){
 text=fs.readFileSync(process.argv[2],"utf8");
 assert.equal(await onMessage("update"),true);
 assert(saved.every(r=>r.action.type==="block"&&r.condition.requestDomains.length<=500));
 console.log("domains",meta.count,"rules",saved.length);
 }
 console.log("validation and previous rules retained OK");
})().catch(err=>{console.error(err);process.exitCode=1;});
