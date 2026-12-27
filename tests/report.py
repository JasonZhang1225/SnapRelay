"""Match Android curl results against Mac Swift events by X-Snap-Id."""
import csv, pathlib, re, sys
bench, server = [pathlib.Path(p).read_text() for p in sys.argv[1:3]]
rows = []
for line in bench.splitlines():
    if not line.startswith('END '): continue
    _, uid, code, size, con, pre, sent, first, total, route = line.split(maxsplit=9)
    con, pre, sent, first, total = [float(t)*1000 for t in (con,pre,sent,first,total)]
    marks = {event:int(t) for event,t in re.findall(r'(image_received|clipboard_start|clipboard_written) epoch_ms=\d+ elapsed_ms=(\d+) id='+uid,server)}
    receive = marks.get('image_received')
    start = marks.get('clipboard_start')
    written = marks.get('clipboard_written')
    new,tls,link = re.search(r'new=(\d+) tls=([\d.]+) link=(\w+)',route).groups()
    route = re.search(r'(direct [^,]+|relay "[^"]+")',route)
    rows.append([len(rows)+1,link,new,code,size,round(max(0,float(tls)*1000-con),3),round(con,3),round(sent-pre,3) if sent else '',round(first-sent,3) if first and sent else '',round(total,3), receive, start-receive if start!=None else '',written-start if written!=None else '',round(int(size)*8/total/1000,3),route[0] if route else 'unknown',uid])
with open('benchmark.csv','w',newline='',encoding='utf-8-sig') as f:
    writer = csv.writer(f)
    writer.writerow(['run','link','new_connection','http','bytes','tls_ms','tcp_ms','request_send_ms','wait_first_byte_ms','total_ms','mac_receive_ms','decode_prepare_ms','pasteboard_ms','goodput_mbps','tailscale','id'])
    writer.writerows(rows)
for row in rows: print(*row[:-1])
