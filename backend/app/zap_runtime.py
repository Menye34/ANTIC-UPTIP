"""Fixed per-job ZAP API workflow inside the scanner's existing containment.

Executed with isolated Python. No request body, URL, job or API action is taken
from an analyst. The only HTTP request to the target is a root GET with redirects
disabled. No spider, active scan, browser, script or add-on installation API.
"""
PROGRAM = r'''
import hashlib,http.client,json,os,secrets,stat,subprocess,sys,time,urllib.parse
c=CONFIG;key=secrets.token_hex(32);process=None;diagnostic=None;stage='java_start'
base='127.0.0.1';started=time.monotonic();deadline=started+150
ready_deadline=min(started+60,deadline-30)
ready_attempts=0;api_error=None;api_status=None
limits=5*1024*1024

class RuntimeFailure(Exception):pass

def call(component,kind,action,values=None,*,until=None):
 global api_error,api_status
 remaining=min(deadline,until if until is not None else deadline)-time.monotonic()
 if remaining<=0:raise RuntimeFailure('runtime_deadline')
 data=urllib.parse.urlencode({'apikey':key,**(values or {})}).encode()
 connection=http.client.HTTPConnection(base,8097,timeout=min(10,remaining))
 try:
  connection.request('POST','/JSON/'+component+'/'+kind+'/'+action+'/',body=data,
                     headers={'Content-Type':'application/x-www-form-urlencoded'})
  response=connection.getresponse();api_status=response.status;content=response.read(limits+1)
  if response.status!=200 or len(content)>limits:raise RuntimeFailure('api_response_invalid')
  try:value=json.loads(content)
  except (ValueError,UnicodeError):raise RuntimeFailure('api_response_invalid') from None
  if not isinstance(value,dict) or 'code' in value:raise RuntimeFailure('api_response_invalid')
  return value
 finally:connection.close()

try:
 argv=[c['java'],'-Xmx512m','-Xss512k','-XX:+UseSerialGC',
       '-XX:MaxMetaspaceSize=192m','-XX:CompressedClassSpaceSize=64m',
       '-XX:ReservedCodeCacheSize=64m','-XX:MaxDirectMemorySize=64m',
       '-XX:ActiveProcessorCount=2','-XX:+DisableAttachMechanism',
       '-XX:-UsePerfData','-Djava.awt.headless=true','-Djava.net.preferIPv4Stack=true',
       '-Djava.io.tmpdir='+c['workspace']+'/tmp','-Duser.home='+c['workspace']+'/home',
       '-jar',c['jar'],'-installdir',c['install'],'-dir',c['workspace']+'/home',
       '-silent','-daemon','-host','127.0.0.1','-port','8097',
       '-config','api.key='+key,'-config','api.disablekey=false',
       '-config','connection.timeoutInSecs=10']
 # No new session/group: the existing supervisor owns this entire job tree.
 diagnostic=os.open(c['workspace']+'/jvm-startup.log',os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600)
 process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=diagnostic,
                          stderr=diagnostic,env=c['environment'],cwd='/')
 stage='api_ready'
 ready=False
 while time.monotonic()<ready_deadline:
  if process.poll() is not None:raise RuntimeFailure('java_exited')
  ready_attempts+=1
  try:
   version=call('core','view','version',until=ready_deadline)
   if version.get('version')!='2.17.0':
    stage='version';raise RuntimeFailure('version_mismatch')
   ready=True;break
  except (ConnectionError,OSError,http.client.HTTPException) as error:
   api_error=('connection_refused' if isinstance(error,ConnectionRefusedError) else
              'timeout' if isinstance(error,TimeoutError) else 'transport_error')
   time.sleep(min(.25,max(0,ready_deadline-time.monotonic())))
 if not ready:raise RuntimeFailure('startup_timeout')
 if c['version_probe']:
  print('UPTIP ZAP version 2.17.0',flush=True)
 else:
  plan=c['plan'];url=plan['endpoint_preview']
  # sendRequest's explicit false is necessary: scope regex alone is not a
  # redirect boundary. Network containment is a separate independent boundary.
  request='GET '+url+' HTTP/1.1\r\nHost: '+plan['target']+':'+str(plan['port'])+'\r\nUser-Agent: UPTIP-ZAP-Passive/1\r\nConnection: close\r\n\r\n'
  stage='request'
  messages=call('core','action','sendRequest',{'request':request,'followRedirects':'false'})
  rows=messages.get('sendRequest')
  if not isinstance(rows,list) or len(rows)!=1:raise RuntimeError('request_unverified')
  header=rows[0].get('responseHeader','')
  if not header.startswith('HTTP/'):raise RuntimeError('response_unverified')
  status=int(header.split(' ',2)[1])
  if not 100<=status<=599:raise RuntimeError('response_unverified')
  # Redirects are preserved as responses, never followed. HTTP is not silently
  # promoted into application identity or a confirmed vulnerability.
  stage='passive_wait'
  for _ in range(300):
   pending=call('pscan','view','recordsToScan').get('recordsToScan')
   if pending=='0':break
   if not isinstance(pending,str) or not pending.isdigit():raise RuntimeError('passive_state')
   time.sleep(.1)
  else:raise RuntimeError('passive_timeout')
  stage='report'
  call('reports','action','generate',{'title':'UPTIP Passive HTTP Assessment',
       'template':'traditional-json','reportFileName':'result.json','reportDir':c['workspace'],
       'display':'false','sites':url.rstrip('/')})
  stage='report_read'
  fd=os.open(c['workspace']+'/result.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
  try:
   info=os.fstat(fd)
   if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=limits:raise RuntimeError('report_limit')
   report=os.read(fd,limits+1)
   if len(report)!=info.st_size:raise RuntimeError('report_read')
  finally:os.close(fd)
  # Exact raw ZAP JSON becomes the existing queue's digest-protected stdout.
  sys.stdout.buffer.write(report);sys.stdout.buffer.flush()
 stage='shutdown'
 call('core','action','shutdown')
 process.wait(timeout=10)
 if process.returncode!=0:raise RuntimeError('shutdown')
 if not c['version_probe']:
  print(json.dumps({'schema_version':1,'profile_id':'zap-http-passive',
   'parameter_digest':plan['parameter_digest'],'request_url':url,'method':'GET',
   'response_status':status,'redirects_followed':False,'passive_queue_drained':True,
   'report_sha256':hashlib.sha256(report).hexdigest()}),file=sys.stderr,flush=True)
except BaseException as error:
 # Fixed diagnostic only: API keys, response bodies and Java argv never logged.
 reason='runtime_unverified'
 # Both Java streams stay in private RAM. Only fixed classifications leave it.
 raw=os.pread(diagnostic,65536,0).lower() if diagnostic is not None else b''
 flags=[]
 for token,code in [(b'could not reserve enough space','jvm_memory_limit'),
  (b'native memory allocation','jvm_memory_limit'),(b'unrecognized vm option','jvm_option_unsupported'),
  (b'permission denied','runtime_permission_denied'),(b'operation not permitted','runtime_permission_denied'),
  (b'read-only file system','unexpected_workspace_write'),(b'no space left on device','workspace_limit')]:
  if token in raw and code not in flags:flags.append(code)
 if isinstance(error,RuntimeFailure):reason=str(error)
 elif flags:reason=flags[0]
 print(json.dumps({'stage':stage,'reason':reason,'java_exit':process.poll() if process else None,
  'failure_flags':flags,'elapsed_ms':int((time.monotonic()-started)*1000),
  'ready_attempts':ready_attempts,'api_error':api_error,'api_status':api_status}),file=sys.stderr,flush=True)
 raise SystemExit(1)
finally:
 if process is not None and process.poll() is None:
  process.terminate()
  try:process.wait(timeout=2)
  except subprocess.TimeoutExpired:process.kill();process.wait(timeout=2)
 if diagnostic is not None:os.close(diagnostic)
'''
