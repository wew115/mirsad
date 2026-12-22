importScripts('./python/pyodide.js');
const boot = (async()=>{
 // Bundled gzip WASM saves download size. Limit the loader override to this one asset.
 const nativeFetch = self.fetch.bind(self);
 const wasmURL=new URL('./python/pyodide.asm.wasm',self.location).href;
 self.fetch=async(resource,init)=>{
   const target=new URL(resource?.url||resource,self.location).href;
   if(target!==wasmURL)return nativeFetch(resource,init);
   const response=await nativeFetch(wasmURL+'?v=5',init);
   if(!response.ok)throw Error('Runtime unavailable');
   const bytes=new Uint8Array(await response.arrayBuffer());
   const body=bytes[0]===31&&bytes[1]===139?
     new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')):bytes;
   return new Response(body,{headers:{'Content-Type':'application/wasm'}});
 };
 const runtime = await loadPyodide({indexURL:new URL('./python/',self.location).href});
 self.fetch=nativeFetch;
 const response=await fetch('./scanner.py.txt?v=14',{integrity:'sha384-Lo6EHheWld+AHDr0PUIO2IA9/dUpiZVpICmRnFLjWTAda4yHHSJ10DJNLYDWXMvE',credentials:'omit',redirect:'error'});
 if(!response.ok)throw Error('Missing scanner');
 runtime.runPython(await response.text());
 self.postMessage({ready:true});
 return runtime;
})().catch(e=>{self.postMessage({failed:true,error:'تعذّر تحميل المحرك.'});return null});
self.onmessage=async({data:{kind,body}})=>{
 const py=await boot;
 if(!py)return self.postMessage({error:'تعذّر تحميل المحرك.'});
 let check,bytes,job;
 try{
  if(!['file','url','hash','message'].includes(kind))throw Error();
  if(kind!=='file'&&(typeof body!=='string'||body.length>(kind==='message'?10000:2048)))throw Error();
  if(kind==='file'){
   if(!(body instanceof File)||body.name.length>512||body.size===0)return self.postMessage({error:'اختر ملفًا غير فارغ باسم أقصر من ٥١٣ حرفًا.'});
   job=py.runPython('FileScan()');
   const block=1024*1024;
   let previous=-1;
   for(let start=0;start<body.size;start+=block){
     const buffer=await body.slice(start,start+block).arrayBuffer();
     if(buffer.byteLength!==Math.min(block,body.size-start))throw Error('Read interrupted');
     const chunk=py.toPy(new Uint8Array(buffer));
     try{job.add(chunk)}finally{chunk.destroy?.()}
     const progress=Math.floor(100*(start+buffer.byteLength)/body.size);
     if(progress!==previous){self.postMessage({progress});previous=progress}
   }
   self.postMessage(JSON.parse(job.finish(body.name)));
   return;
  }
  bytes=py.toPy(new Uint8Array());
  check=py.globals.get('browser_scan');
  const result=check(kind,body,bytes);
  self.postMessage(JSON.parse(result));
 }catch(e){
  self.postMessage({error:'تعذّرت قراءة العنصر. أعد اختياره وتأكد من توفره على جهازك.'});
 }finally{job?.destroy();check?.destroy();bytes?.destroy?.()}
};
