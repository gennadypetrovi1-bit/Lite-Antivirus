const fs=require("node:fs"),crypto=require("node:crypto");
process.chdir(__dirname);
const read=name=>fs.readFileSync(name,"utf8").split(/\r?\n/);
const base=new Set(read("../hash-iocs.txt").filter(l=>/^[\da-f]{64};/i.test(l)).map(l=>l.slice(0,64).toLowerCase()));
base.add("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
const deny=new Set(["","abc","test","\n","\r\n","hello","hello world","Hello World!","0"," "].map(t=>crypto.createHash('sha256').update(t).digest("hex")));
const all=new Set(), sources=[];
for(const name of ["aa","ab","ac","malwarebazaar","urlhaus","mb-5","mb-10","mb-15","mb-20","mb-25","mb-29"]){
 const rows=read(name+".txt").map(s=>s.trim()).filter(s=>s&&!s.startsWith("#"));
 let added=0,rejected=0,duplicate=0;
 for(const row of rows){
 const s=row.replace(/\s+(MalwareBazaar\.Recent|URLhaus\.Payload)$/,"").toLowerCase();
 if(!/^[a-f0-9]{64}$/.test(s)||new Set(s).size<8||deny.has(s)){rejected++;continue}
 if(base.has(s)||all.has(s)){duplicate++;continue}
 all.add(s);added++;
 }
 sources.push({name,rows:rows.length,added,rejected,duplicate});
}
const index=Buffer.from([...all].sort().join(""),"hex");
const report={sources,embedded:base.size,added:all.size,total:base.size+all.size,bytes:index.length,sha256:crypto.createHash('sha256').update(index).digest('hex')};
console.log(report);
if(all.size<60000||index.length!==all.size*32)throw Error("Invalid index");
fs.writeFileSync("sha256.bin",index);
fs.writeFileSync("manifest.json",JSON.stringify(report,null,2));
