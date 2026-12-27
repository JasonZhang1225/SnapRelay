"""Run with ADB serial, Android screenshot path, tablet TS IP and Mac LAN IP."""
import subprocess as sp, sys, time, uuid, pathlib, threading, json, base64, hashlib
serial,path,peer,lan = sys.argv[1:]
host = sp.check_output(['tailscale','ip','-4'],text=True).strip()
folder = pathlib.Path.home()/'.snaprelay'
token = (folder/'token').read_text().strip()
pub = sp.check_output(['/usr/bin/openssl','x509','-inform','der','-in',str(folder/'lan.der'),'-noout','-pubkey'])
der = sp.check_output(['/usr/bin/openssl','pkey','-pubin','-outform','der'],input=pub)
pin='sha256//'+base64.b64encode(hashlib.sha256(der).digest()).decode()
def status():
    lines = sp.check_output(['tailscale','status'],text=True).splitlines()
    return next((s.strip() for s in lines if s.split()[:1]==[peer]),'unknown')
def track():
    last = ''
    while True:
        state = status().split(', tx')[0]
        if state != last:
            print('STATUS',time.time(),state,flush=True)
            last=state
        time.sleep(1)
def upload(count,local=False):
    url = f'https://{lan if local else host}:18766/upload'
    config=[]
    for i in range(count):
        uid=str(uuid.uuid4())
        if i: config.append('next')
        config += ['insecure','pinnedpubkey = "'+pin+'"']
        fmt=f'END {uid} %{{http_code}} %{{size_upload}} %{{time_connect}} %{{time_pretransfer}} %{{time_posttransfer}} %{{time_starttransfer}} %{{time_total}} new=%{{num_connects}} tls=%{{time_appconnect}} link={"LAN" if local else "TS"}\\n'
        config += ['http1.1','silent','show-error','max-time = 55','connect-timeout = 8','output = "/dev/null"',
                   f'header = "Authorization: Bearer {token}"',f'header = "X-Snap-Id: {uid}"',
                   'header = "Content-Type: image/jpeg"','header = "Expect:"','data-binary = '+json.dumps('@'+path),
                   'write-out = "'+fmt+'"','url = "'+url+'"']
    print('BEGIN',time.time(),url,status(),flush=True)
    p=sp.Popen(['adb','-s',serial,'shell','-T','curl --no-buffer --config - | tee /data/local/tmp/snaprelay-timing.txt'],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
    p.stdin.write('\n'.join(config)+'\n')
    p.stdin.close()
    for line in p.stdout: print(line.strip(),status(),flush=True)
    if p.wait(): raise RuntimeError('adb failed')
threading.Thread(target=track,daemon=True).start()
upload(5)
print('PING',flush=True)
sp.run(['tailscale','ping','--c=5','--timeout=3s',peer])
upload(5,True)
print('IDLE 60',time.time(),status(),flush=True)
time.sleep(60)
upload(1)
upload(1,True)
