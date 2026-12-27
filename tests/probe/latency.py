"""Run only with the SnapRelay config page foreground. Uses actual HyperOS screenshots."""
import subprocess as sp, sys, time, pathlib, re, csv
device,log=sys.argv[1:3]
def shell(command):
    return sp.check_output(['adb','-s',device,'shell',command],text=True).strip()
def clock():
    pairs=[]
    with sp.Popen(['adb','-s',device,'shell','-T','while read x; do date +%s%3N; done'],stdin=sp.PIPE,stdout=sp.PIPE,text=True) as proc:
      for _ in range(8):
        a=time.time_ns()/1e6
        print('t',file=proc.stdin,flush=True)
        remote=int(proc.stdout.readline())
        b=time.time_ns()/1e6
        pairs.append((b-a, remote-(a+b)/2))
    return min(pairs)
pid=shell('pidof com.miui.screenshot').split()[0]
with open('latency.csv','w',newline='') as out:
    w=csv.writer(out)
    w.writerow('trigger_ms,system_request_ms,bytes,root_ready_ms,http_ms,request_to_clipboard_est_ms,request_to_ack_ms,trigger_to_ack_ms,clock_error_bound_ms,request_id'.split(','))
    for i in range(5):
        rtt,offset=clock()
        if 'dev.snaprelay/' not in shell('dumpsys window | grep "mCurrentFocus="'): raise RuntimeError('Stay on the SnapRelay screen')
        trigger=int(shell('date +%s%3N; input keyevent KEYCODE_SYSRQ'))
        time.sleep(4.7)
        system=shell("logcat -d -v epoch --pid="+pid+" -t 500 | grep 'handleMessage: request = ScreenshotRequest' | tail -1")
        req=round(float(system.split()[0])*1000)
        assert req>=trigger
        logs=shell("logcat -d -v epoch -s SnapRelay:I | tail -30")
        roots=re.findall(r'event=root_decoded id=(\S+) epoch_ms=(\d+) .*?bytes=(\d+)',logs)
        key,ready,n=roots[-1]
        assert int(ready)>req
        ack,ms=re.search(r'event=upload_complete id='+key+r' epoch_ms=(\d+) .*http=200 .*total_ms=(\d+)',logs).groups()
        server=pathlib.Path(log).read_text()
        written=re.findall(r'clipboard_written epoch_ms=(\d+) .*id='+key,server)
        assert len(written)==1
        row=[trigger,req,n,int(ready)-req,ms,round(int(written[0])+offset-req),int(ack)-req,int(ack)-trigger,round(rtt/2+1),key]
        print(row,flush=True)
        w.writerow(row)
        out.flush()
