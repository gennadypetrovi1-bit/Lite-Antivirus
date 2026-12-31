const info=document.querySelector("#info"),button=document.querySelector("button");
async function show(){
 const {count,updated,failed}=await browser.storage.local.get(["count","updated","failed"]);
 const installed=await browser.declarativeNetRequest.getDynamicRules();
 info.textContent=(installed.length && updated ? "Доменов в базе — "+count+". Обновлено "+new Date(updated).toLocaleString("ru-RU") : "База ещё не загружена. Блокировка не работает.")+(failed?" Обновление не удалось.":"");
}
button.onclick=async()=>{button.disabled=true;info.textContent="Загружаем базу…";
 try{await browser.runtime.sendMessage("update");await show();}
 finally{button.disabled=false;}
};
show();
