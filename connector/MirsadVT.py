"""Personal Mirsad companion. Only selected indicators go to VirusTotal."""
import base64, collections, getpass, ipaddress, json, os, re, secrets, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request
from urllib.error import HTTPError
from urllib.parse import urlsplit

ORIGIN = 'https://mirsad.deed.page'
HOST = '127.0.0.1:18877'

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kw):
        return None

def route(target):
    if not isinstance(target,str):
        raise ValueError
    if re.fullmatch('[0-9a-f]{64}',target):
        return 'files/'+target
    if len(target)>2048 or not target.isascii() or re.search(r'[\s\\\x00-\x1f\x7f?#]',target):
        raise ValueError
    parsed=urlsplit(target)
    host=parsed.hostname
    if (parsed.scheme not in ('https','http') or not host or '.' not in host or
        parsed.username is not None or host.endswith(('.internal','.local','.lan','.localhost','.home')) or
        not re.fullmatch(r'[a-z0-9.-]+',host) or parsed.port not in (None,80,443)):
        raise ValueError
    if re.fullmatch('[0-9.]+',host) and not ipaddress.ip_address(host).is_global:
        raise ValueError
    return 'urls/'+base64.urlsafe_b64encode(target.encode()).decode().rstrip('=')

def lookup(path,key):
    req=Request('https://www.virustotal.com/api/v3/'+path,headers={'x-apikey':key,'Accept':'application/json'})
    with build_opener(ProxyHandler({}),NoRedirect).open(req,timeout=9) as res:
        if res.status!=200 or res.url!=req.full_url:
            raise ValueError
        raw=res.read(2097153)
        if len(raw)>2097152:raise ValueError
        obj=json.loads(raw)['data']
    at=obj['attributes']
    engines=at['last_analysis_results']
    if not isinstance(engines,dict) or not 1<=len(engines)<=500:raise ValueError
    info={'last_analysis_date':at.get('last_analysis_date'),
          'last_analysis_results':{k:{'category':v['category']} for k,v in engines.items()}}
    if path.startswith('files/'):
        if obj['id']!=path[6:] or at.get('sha256')!=path[6:]:raise ValueError
        info['sha256']=obj['id']
    else:
        info['url']=at['url']
    return {'data':{'attributes':info}}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def setup(self):
        super().setup()
        self.connection.settimeout(5)
    def allowed(self):
        return (self.path=='/report' and self.headers.get('Host')==HOST and
                self.headers.get('Origin')==ORIGIN)
    def reply(self,code,data=None):
        buf=json.dumps(data or {}).encode()
        self.send_response(code)
        if self.allowed():
            self.send_header('Access-Control-Allow-Origin',ORIGIN)
            self.send_header('Access-Control-Allow-Methods','POST')
            self.send_header('Access-Control-Allow-Headers','Content-Type, X-Mirsad-Code')
            self.send_header('Access-Control-Allow-Private-Network','true')
        self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Length',str(len(buf)))
        self.end_headers()
        self.wfile.write(buf)
    def do_OPTIONS(self):
        return self.reply(200 if self.allowed() else 403)
    def do_POST(self):
        if not self.allowed():return self.reply(403)
        service=self.server
        now=time.monotonic()
        if now>service.expires or service.attempts>=6:return self.reply(423)
        if not secrets.compare_digest(self.headers.get('X-Mirsad-Code','').encode(),service.pin.encode()):
            service.attempts+=1
            return self.reply(403)
        try:
            n=int(self.headers.get('Content-Length','-1'))
            if self.headers.get('Content-Type')!='application/json' or not 1<=n<=4096 or self.headers.get('Transfer-Encoding'):
                raise ValueError
            path=route(json.loads(self.rfile.read(n))['target'])
        except Exception:return self.reply(400)
        while service.calls and now-service.calls[0]>61:service.calls.popleft()
        if len(service.calls)>=4 or service.total>=100:return self.reply(429)
        service.calls.append(now)
        service.total+=1
        try:body=lookup(path,service.key)
        except HTTPError as e:return self.reply(e.code if e.code in (401,403,404,429) and e.code!=403 else 502)
        except Exception:return self.reply(502)
        self.reply(200,body)

def run():
    key=os.environ.pop('VT_API_KEY','').strip() or getpass.getpass('VirusTotal API key (hidden): ').strip()
    if not re.fullmatch('[a-fA-F0-9]{64}',key):raise SystemExit('Invalid key format')
    with HTTPServer(('127.0.0.1',18877),Handler) as server:
        server.key=key
        server.pin=str(secrets.randbelow(90000000)+10000000)
        server.expires=time.monotonic()+7200
        server.attempts=server.total=0
        server.calls=collections.deque()
        server.timeout=3
        print('Pairing code:',server.pin,flush=True)
        print('Open',ORIGIN,'in Chrome. Use the code in the report. Ctrl+C to stop. Session expires in 2 hours.')
        try:
            while time.monotonic()<server.expires:server.handle_request()
        except KeyboardInterrupt:pass
if __name__=='__main__':run()

