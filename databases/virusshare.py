"""Download only published text indexes. Build a sorted MD5 prefilter for local use."""
from pathlib import Path
import concurrent.futures, subprocess, hashlib, re, json, time, sys
root=Path(__file__).resolve().parent
cache=root.parent/'.build'/'virusshare'
cache.mkdir(parents=True,exist_ok=True)
def get(i):
 name=f'VirusShare_{i:05}.md5'
 url='https://virusshare.com/hashfiles/'+name
 path=cache/name
 for attempt in range(3):
  try:
   if path.exists(): data=path.read_bytes()
   else:
    data=subprocess.check_output(['curl.exe','-fsS','--max-time','55','--max-filesize','2400000',url])
   rows=[x.strip() for x in data.splitlines() if x.strip() and not x.startswith(b'#')]
   if len(rows)!=65536 or not all(re.fullmatch(b'[0-9a-fA-F]{32}',x) for x in rows): raise ValueError('bad list')
   if not path.exists(): path.write_bytes(data)
   print(i,'ok',flush=True)
   return dict(url=url,sha256=hashlib.sha256(data).hexdigest()),rows
  except Exception as e:
   print(i,str(e)[:80],flush=True)
   if getattr(e,'returncode',0)==22:break
   time.sleep(2)
 return None
deny={hashlib.md5(x.encode()).digest() for x in ('','abc','test','hello','hello world','Hello World!','0',' ','\n','\r\n')}
allhash=set()
sources=[]
with concurrent.futures.ThreadPoolExecutor(3) as pool:
 for result in pool.map(get,range(494,522)):
  if result is None:sys.exit('Incomplete index, keeping previous snapshot')
  info,rows=result
  sources.append(info)
  allhash.update(bytes.fromhex(x.decode()) for x in rows if len(set(x))>=6)
allhash-=deny
if len(allhash)<870000:sys.exit('Insufficient coverage')
out=bytearray(len(allhash)*16)
import struct
prefix=[0]*65537
for i,h in enumerate(sorted(allhash)):
 out[i*16:i*16+16]=h
 prefix[1+int.from_bytes(h[:2],'big')]+=1
for i in range(1,len(prefix)):prefix[i]+=prefix[i-1]
out=struct.pack('<65537I',*prefix)+out
report=dict(count=len(allhash),sha256=hashlib.sha256(out).hexdigest(),sources=sources)
(root/'prefilter.bin').write_bytes(out)
(root/'prefilter.json').write_text(json.dumps(report,indent=2))
print('Unique MD5:',len(allhash))
