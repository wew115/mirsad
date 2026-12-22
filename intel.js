'use strict';
// Only fixed public datasets are fetched. Never put visitor input in a request.
const feeds=[["recent", "Phishing Filter • 21–22 Dec 2026", "curbengh/phishing-filter/gh-pages/phishing-filter-domains.txt", "بلاغ سابق على المضيف • تنبيه تاريخي حتى لو حُذف من القائمة الحية", "d"],["cbhost", "Phishing Filter", "curbengh/phishing-filter/gh-pages/phishing-filter-domains.txt", "تنبيه عند تطابق اسم المضيف المنشور", "d"], ["cburl", "Phishing Filter", "curbengh/phishing-filter/gh-pages/phishing-filter-splunk.csv", "عنوان مطابق للمضيف والمسار المنشورين", "u"],["vo", "Volexity", "volexity/threat-intel/main/README.md", "مؤشرات ملفات من التقارير الأمنية • نسخة مضمّنة", "h"], ["hunt", "Phishunt", "0xDanielLopez/phishunt-feed/main/feed.txt", "نطاقات مُشتبه بها • إشارة تحذير", "d"], ["hz", "HaGeZi TIF", "hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt", "سمعة النطاقات • إشارة تحذير", "d"],["pa", "Phishing.Database", "Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE.manifest.txt", "النطاقات المبلّغ عنها • تحديث مباشر", "d"],["pt", "PhishTank", "Zaczero/pihole-phishtank/main/hosts.txt", "Zaczero • نطاقات التصيّد", "d"], ["uh", "URLhaus", "curbengh/urlhaus-filter/gh-pages/urlhaus-filter-hosts.txt", "curbengh • توزيع البرمجيات الضارة", "d"], ["sw", "ShadowWhisperer", "ShadowWhisperer/BlockLists/master/Lists/Malware", "نطاقات البرمجيات الضارة", "d"], ["sc", "ShadowWhisperer", "ShadowWhisperer/BlockLists/master/Lists/Scam", "نطاقات الاحتيال", "d"], ["mb", "MalwareBazaar", "romainmarcoux/malicious-hash/main/sources/bazaar.abuse.ch.sha256.txt", "Romain Marcoux • بصمات حديثة", "h"], ["up", "URLhaus", "romainmarcoux/malicious-hash/main/sources/urlhaus.abuse.ch.sha256.txt", "Romain Marcoux • بصمات الملفات", "h"], ["sb", "Signature Base", "Neo23x0/signature-base/master/iocs/hash-iocs.txt", "Florian Roth / Neo23x0 • مؤشرات الملفات", "h"], ["pd", "PhishDestroy", "phishdestroy/destroylist/main/rootlist/formats/primary_active/hosts.txt", "نطاقات التصيّد والاحتيال النشطة", "d"], ["pi", "Phishing.Database", "Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt", "عناوين IP مُبلّغ عنها", "d"], ["tu", "TweetFeed", "0xDanielLopez/TweetFeed/master/blocklists/urls.txt", "مسارات روابط أبلغ عنها المجتمع", "u"], ["pu", "Phishing.Database", "Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt", "عناوين تصيّد بمساراتها • نسخة محلية", "u"], ["tf", "TweetFeed", "0xDanielLopez/TweetFeed/master/blocklists/sha256.txt", "بصمات أبلغ عنها المجتمع", "h"], ["tm", "Tueri", "MicroHealthLLC/threat-signatures/main/dist/product/sha256.txt", "مؤشرات منشورة من Cisco Talos وESET عبر MicroHealth", "h"]];
const live=new Map(),backup=new Map();
async function dataset(url,limit,ms){
 const ctrl=new AbortController(), timer=setTimeout(()=>ctrl.abort(),ms);
 try{
  const res=await fetch(url,{credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',signal:ctrl.signal,cache:'no-cache'});
  if(!res.ok||+res.headers.get('content-length')>limit)throw Error();
  const stream=res.body.getReader(), decoder=new TextDecoder();let total=0,text='';
  try{for(;;){
   const {value,done}=await stream.read();if(done)break;
   if((total+=value.length)>limit){await stream.cancel();throw Error()}
   text+=decoder.decode(value,{stream:true})
  }}finally{stream.releaseLock()}
  return text+decoder.decode();
 }finally{clearTimeout(timer)}
}
const utf8=new TextEncoder();
function hexBytes(s){
 return String.fromCharCode(...s.match(/../g).map(x=>parseInt(x,16)))
}
async function hexDigest(value){
 const b=new Uint8Array(await crypto.subtle.digest('SHA-256',utf8.encode(value)));
 return Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
}
// Similarity is a warning only. Never propagate a match to a whole hosting platform.
const platforms=new Set('blogspot.com wordpress.com github.io pages.dev workers.dev weebly.com vercel.app netlify.app web.app firebaseapp.com wixsite.com azurewebsites.net gitbook.io glitch.me square.site notion.site replit.app my.canva.site'.split(' '));
function tenant(host){
 const labels=host.split('.');
 for(const n of [2,3]){
   const zone=labels.slice(-n).join('.'),name=labels.at(-n-1);
   if(name&&platforms.has(zone)&&name.length>=6&&!name.startsWith('xn--')&&/^[a-z0-9-]+$/.test(name))
    return [zone,name];
 }
}
function close11(s,t,k){
 if(Math.abs(s.length-t.length)>k)return false;
 let a=Array.from({length:t.length+1},(_,i)=>i);
 for(const x of s){
  const b=[a[0]+1];
  for(let j=0;j<t.length;j++)b.push(Math.min(b[j]+1,a[j+1]+1,a[j]+Number(x!==t[j])));
  if(Math.min(...b)>k)return false;
  a=b;
 }
 return a[t.length]<=k;
}
function cluster11(set){
 const family=new Map(),prefix=new Map();
 function store(table,k,v){
    if(!table.has(k))table.set(k,new Set());
    const group=table.get(k);if(group.size<256)group.add(v)
 }
 for(const d of set){
    const pair=tenant(d);if(!pair)continue;
    const [zone,name]=pair,base=name.replace(/-?\d{2,}$/,'');
    if(base!==name&&base.length>=6)store(family,zone+':'+base.slice(0,4),name);
    if(name.length>=10)store(prefix,zone+':'+name.slice(0,8),name)
 }
 return d=>{
   const pair=tenant(d);if(!pair)return false;
   const [zone,name]=pair,base=name.replace(/-?\d{2,}$/,'');
   if(base!==name&&base.length>=6){
    let cases=0;
    for(const x of family.get(zone+':'+base.slice(0,4))||[]){
     if(x===name)continue;
     const other=x.replace(/-?\d{2,}$/,'');
     if(base===other&&++cases>=3)return true;
     if(base.length>=12&&other.length>=12&&close11(base,other,1))return true
    }
   }
   if(name.length>=12){
    for(const x of prefix.get(zone+':'+name.slice(0,8))||[]){
     if(x!==name&&x.slice(-2)===name.slice(-2)&&close11(name,x,2))return true
    }
   }
   return false
 }
}


async function activeParts(){
 const dir='https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/';
 const manifest=await dataset(dir+'phishing-domains-ACTIVE.manifest.txt',2048,7500);
 const names=[...new Set(manifest.trim().split(/\r?\n/))];
 if(!names.length||names.length>3||!names.every((n,i)=>n==='phishing-domains-ACTIVE'+(i+1)+'.txt'))throw Error();
 const parts=await Promise.all(names.map(n=>dataset(dir+n,11000000,30000)));
 if(parts.some(x=>x.length<100)||parts.join('').length>16500000)throw Error();
 return parts.join('\n')
}
function latest([id,name,path,description,type]){
 if((id==='pu'||id==='vo'||id==='recent'))return Promise.resolve(null);
 const old=live.get(id);
 if(old&&Date.now()<old.expires)return old.job;
 const state={expires:Date.now()+1800000};
 state.job=(async()=>{
   const raw=id==='pa'?await activeParts():await dataset('https://raw.githubusercontent.com/'+path,12500000,['pa','hz','cburl','cbhost','pd'].includes(id)?29000:16000);
   const set=new Set();
   let batch=[];
   for(let line of raw.split('\n')){
    line=line.trim();
    if(!line||/^[#!]/.test(line))continue;
    if(id==='cburl'){
       if(line.length>4096)continue;
       const row=/^"([a-z0-9_.-]{1,253})","(\/[^"]{1,2047})",/i.exec(line);
       if(!row||row[2].includes('*')||row[2].includes('\\')||row[2].startsWith('//'))continue;
       try{
         for(const scheme of ['https://','http://']){
           const u=new URL(scheme+row[1]+row[2]);u.hash='';
           if(u.hostname!==row[1].toLowerCase()||u.href.length>2048)continue;
           const normalized=u.href.replace(/%([\da-f]{2})/ig,(v,h)=>{
             const c=String.fromCharCode(parseInt(h,16));return /^[a-z0-9_.~-]$/i.test(c)?c:v.toUpperCase()});
           batch.push(hexDigest(normalized).then(key=>set.add(key)));
           if(batch.length>=256){await Promise.all(batch);batch=[]}
         }
       }catch{}
       continue
    }
    if(id==='hunt'&&/^https?:/i.test(line)){
       try{const dest=new URL(line);if(dest.pathname!=='/'||dest.search||dest.hash)continue;line=dest.hostname}catch{continue}
    }
    if(type==='u'){
      if(!/^https?:\/\//i.test(line)||line.length>2048)continue;
      try{
        const u=new URL(line);
        u.hash='';u.username='';u.password='';
        u.hostname=u.hostname.replace(/\.$/,'');
        const item=u.href.replace(/%([\da-f]{2})/ig,(v,h)=>{
          const c=String.fromCharCode(parseInt(h,16));return /^[a-z0-9_.~-]$/i.test(c)?c:v.toUpperCase()
        });
        batch.push(hexDigest(item).then(key=>set.add(key)));
        if(batch.length===256){await Promise.all(batch);batch=[]}
      }catch{}
    }else if(type==='h'){
     const m=/^([a-f0-9]{64})(?:;|\s|$)/.exec(line.toLowerCase());
     if(m&&m[1]!=='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')set.add(m[1]);
    }else{
     const d=line.toLowerCase().replace(/^(?:127\.0\.0\.1|0\.0\.0\.0)\s+/,'').split(/\s+/)[0].replace(/\.$/,'');
     if(id==='pi'?/^(?:\d{1,3}\.){3}\d{1,3}$/.test(d):d.length<=253&&/^[a-z0-9_.-]+\.[a-z][a-z0-9-]+$/.test(d))set.add(d)
    }
   }
   await Promise.all(batch);
   if(set.size<100||set.size>(id==='pa'?750000:550000))throw Error();
   return {similar:type==='d'&&id!=='pi'?cluster11(set):null,contains:value=>set.has(value),count:set.size,asof:new Date().toISOString(),mode:'live'};
 })().catch(()=>{state.expires=Date.now()+30000;return null});
 live.set(id,state);return state.job
}
async function saved(type,id){
 if(!backup.has(type))backup.set(type,(dataset('./intel-'+type+'.json?v=14',14500000,24000)
 .then(s=>JSON.parse(s))).catch(()=>{backup.delete(type);return null}));
 const obj=await backup.get(type),info=obj?.feeds?.[id];
 if(!info)return null;
 if(id==='recent' && Date.now()>Date.parse(info.asof)+30*86400000)return null;
 const size=info.width;
 if(!Number.isInteger(size)||size<9||size>32)return null;
 if(!info.bytes){info.bytes=atob(info.data);delete info.data}
 if(info.bytes.length!==size*info.count||info.count<100)return null;
 return {count:info.count,asof:info.asof||obj.asof,mode:(id==='pu'||id==='vo'||id==='recent')?'bundle':'snapshot',contains:async value=>{
  const key=hexBytes((type==='d'?await hexDigest(value):value).slice(0,size*2));
  let a=0,b=info.count-1;
  while(a<=b){const mid=(a+b)>>1,entry=info.bytes.slice(mid*size,(mid+1)*size);
   if(entry===key)return true;
   if(entry<key)a=mid+1;else b=mid-1
  }
  return false
 }};
}
self.onmessage=async({data})=>{
 const {ids,groups,token,parents}=data;
 await Promise.all(feeds.filter(f=>ids.includes(f[0])).map(async f=>{
  const [id,,,,type]=f;let payload={token,id,mode:'error'};
  try{
   const list=(!data.bundled&&await latest(f))||await saved(type,id);
   if(list){
    const {mode,count,asof}=list;
    let hits=0,member=false,parent=false;
    const values=groups[type];
    for(let i=0;i<values.length;i++)if(await list.contains(values[i])){
       hits++;if(type==='h'&&i>0)member=true
    }
    if(!hits&&type==='d'&&id!=='pi'){
      for(const domain of parents)if(await list.contains(domain)){parent=true;break}
    }
    const similar=Boolean(!hits&&!parent&&list.similar&&values.some(list.similar));
    payload={token,id,mode,count,asof,hits,member,parent,similar};
   }
  }catch{}
  self.postMessage(payload)
 }));
};

