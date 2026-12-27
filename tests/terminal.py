"""After a normal GUI quit, launch the installed app inside a real PTY and hang it up."""
import os,pty,subprocess,time,pathlib
exe=os.path.expanduser('~/Applications/SnapRelay.app/Contents/MacOS/SnapRelay')
pid,master=pty.fork()
if pid==0:
    os.execl('/bin/bash','bash','-c','tty; "$HOME/Applications/SnapRelay.app/Contents/MacOS/SnapRelay" && echo STARTED; exec sleep 40')
buf=b''
while b'STARTED' not in buf: buf+=os.read(master,1024)
print(buf)
time.sleep(1)
os.close(master)
print("PTY closed",os.waitpid(pid,0))
time.sleep(1)
subprocess.run(['ps','-o','pid,ppid,tty,command','-p',subprocess.check_output(['pgrep','-x','SnapRelay'],text=True).strip()],check=True)
