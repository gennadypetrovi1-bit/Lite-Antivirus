"use strict";
function buildRules(text) {
  if (!text.startsWith("#") || !text.slice(0,512).includes("Phishing Army"))
    throw Error("Неверный формат базы");
  const domains = new Set();
  for (const raw of text.split("\n")) {
    const host = raw.trim().toLowerCase();
    if (!host || host.startsWith("#")) continue;
    if (host.length > 253 || !host.includes(".") || /^[0-9.]+$/.test(host)) continue;
    if (!host.split(".").every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) continue;
    domains.add(host);
    if (domains.size > 300000) throw Error("Превышен размер базы");
  }
  if (domains.size < 1000) throw Error("Неполная база");
  const entries = Array.from(domains);
  const rules = [];
  for (let i=0; i<entries.length; i+=500) {
    rules.push({id:rules.length+1, priority:1, action:{type:"block"},
      condition:{requestDomains:entries.slice(i,i+500),resourceTypes:["main_frame","sub_frame"]}});
  }
  return {rules,count:entries.length};
}
if (typeof module !== "undefined") module.exports = buildRules;
