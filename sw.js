// Header policy applies to navigations controlled by this service worker.
function protectNavigation(response,request){
 if(request.mode!=='navigate'||response.type==='error'||!response.ok||!response.headers.get('content-type')?.includes('text/html'))return response;
 const headers=new Headers(response.headers);
 headers.append('Content-Security-Policy',"frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'");
 headers.set('Referrer-Policy','no-referrer');
 headers.set('Permissions-Policy','camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()');
 headers.set('Cross-Origin-Opener-Policy','same-origin');
 headers.set('Cross-Origin-Resource-Policy','same-origin');
 headers.set('X-Frame-Options','DENY');
 headers.delete('content-length');headers.delete('content-encoding');
 return new Response(response.body,{status:response.status,headers})
}

const resources={"/engine.js": "sha384-0/mYmP5eSHz1L/xCbx2bG9DyMhhsnyhJcprbk6YXB200ka51Xq99UwdwNhnNENdF", "/icon192.png": "sha384-6E2d0VVpUOmtlCdjVeNOPPsH2M17IAxwhgAJ8Mw+FZtfiw6TNACaLe7fn4hvlYmI", "/icon512.png": "sha384-fqgdbUqhVidNcG4UajVOsYuU6weBz//oqU8GNkpFTUW4aTsN/y3hrThgxT/AKlKp", "/intel-d.json": "sha384-a9XDHBEiYsrX9DaMNTG0X7ENE0NXCkaWODTUANn2tF734M6sXoVc1YMre2ljH6O3", "/intel-h.json": "sha384-qtl5YiZKpncxOE5avXQ1jJ/R5QhC3T2Xikq++dWbdtGI1LfpiKX9Z1SR0xHS0o0/", "/intel-u.json": "sha384-gBd4hjwl6qKw2A8ePm4IbWJcfCoNRC2oWzApIkHF+lpg9anMustYEwZ4c4baBUIH", "/intel.js": "sha384-w9nvc90VqUi5UPQzPjR4aZPkdSIVyJP9sZLho6HJaDjrXLvikidRh5icY4/RFR6j", "/manifest.json": "sha384-tCjQTaUQLFCMJGyj9ijrenjr+QPIk36XnD2bG6zHnBoAc2Eg9Yug0FQtSAjow9CH", "/NOTICE.txt": "sha384-jdYF4uBnMO+r53Z6it03CLFszVEizYTWGJAC4zdbfyk4IKOtoS9kgZwz7hJpbR0o", "/ocr.js": "sha384-r1ru3tcf6FhnCFR4B7pIFG+BhFF9LlFtz/P1y4pblWn3AGs9y3lBx5SKLNf4+rED", "/qr.js": "sha384-b5Ya4Bq3qCyz39m2ISh+4DxjAIljdeFwK/BsXLuj9gugaNwAcj/ia15fxNZL9Nlx", "/read.js": "sha384-NTudOOg5KwHCBQWG9YhZyTfGelt6+B84JNK0F87JbrshkrmZKh7UhgdQZAk9nibm", "/scanner.py.txt": "sha384-Lo6EHheWld+AHDr0PUIO2IA9/dUpiZVpICmRnFLjWTAda4yHHSJ10DJNLYDWXMvE", "/shield.svg": "sha384-DYbclvMIfnttw2kmE8rYQasAuUFXo1p8aTFef5MrOCzvb62pIcHMSysXkbAlOSV/", "/SOURCES.txt": "sha384-OSjRY6tKCIRpPx9+7f7lbrE4guHlPcXXyfU76rEm6vkNEec9C08wSi7IaBjHl42v", "/assets/400.woff2": "sha384-cdZJcgTHjGXLxfk2LyatuHcCMdafb4KT0/o5DtfuzR2UJtkqsbdUm/GHRbKJ7ANL", "/assets/700.woff2": "sha384-7pbycsWfGV+t0xJau05b09sWg3eJaUZUn1jafR69UhVosA9uGgGh4tpCF/bsu6Zp", "/assets/OFL.txt": "sha384-nJMRAEm3/jyDfD3kNrW7WQuX4T8Rgt62WYm/Dnse/hVOIYHZma62B6vzS5rnudJu", "/python/LICENSE.txt": "sha384-snyqEDVVOTmS5uHeHCZj8+z4M5BU4a7olhQGyMvJ1ne6eLS6tu/nIQFDgY+SB9Fr", "/python/pyodide-lock.json": "sha384-1cFE0bj3+mm1a83kcqiWxoaBhrf6jPPJJORlx1TComnZ0WaHwE4znlohwPXL5tUL", "/python/pyodide.asm.js": "sha384-duklx6jiV10lTDHfkTuIKrtiN4YMBf1m76H8dYooG3PXDICkvvgLS8JdeXPas4FH", "/python/pyodide.asm.wasm": "sha384-pnGxF7AtzkUUoIXGzlpQt/PYKjTFmOT6NlGPhE3FCE9lfAo6tyMSTcE1Z+dhZbV6", "/python/pyodide.js": "sha384-90so5tCKvl0xs9agU29IMKlAVzhfzFX7QO//YxQkRhJG58bBZrFN+2ZTRB026X5X", "/python/python_stdlib.zip": "sha384-VLeJs79hxVEBNt1hRU5Wo7VmBcyb4sdW564EJAvEWDin3Aa3QXLHm3E5mOg2GiFH"};
const id='mirsad-cache-214',allow=['','index.html','en.html','shield.svg','engine.js','scanner.py.txt','intel.js','qr.js','ocr.js','read.js','manifest.json','icon192.png','icon512.png','assets/400.woff2','assets/700.woff2','python/pyodide.js','python/pyodide.asm.js','python/pyodide.asm.wasm','python/python_stdlib.zip','python/pyodide-lock.json','intel-h.json','intel-u.json','intel-d.json'];
self.addEventListener('install',ev=>ev.waitUntil((async()=>{
 const store=await caches.open(id);
 await Promise.all(['','index.html','en.html','manifest.json','shield.svg','icon192.png','icon512.png'].map(async file=>{
  try {await store.add(new Request('./'+file,{integrity:resources['/'+file]||'',credentials:'omit',redirect:'error'}))}catch{}
 }));
 await self.skipWaiting()
})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{for(const key of await caches.keys())if(key.startsWith('mirsad-cache-')&&key!==id)await caches.delete(key);await clients.claim()})()));
self.addEventListener('fetch',e=>{
 const u=new URL(e.request.url);
 if(e.request.method!=='GET'||u.origin!==location.origin||!allow.includes(u.pathname.slice(1)))return;
 const task=(async()=>{
  const cache=await caches.open(id),saved=await cache.match(u.pathname);
  if(saved&&/^(\/intel-|\/python\/)/.test(u.pathname))return [saved];
  try{
   const response=await (resources[u.pathname]?fetch(e.request,{integrity:resources[u.pathname],credentials:'omit',redirect:'error'}):fetch(e.request));
   if(response.ok&&!response.redirected)return [response,cache.put(u.pathname,response.clone()).catch(()=>{})];
   return [saved||response]
  }catch{return [saved||Response.error()]}
 })();
 e.respondWith(task.then(x=>protectNavigation(x[0],e.request)));e.waitUntil(task.then(x=>x[1]))
});
