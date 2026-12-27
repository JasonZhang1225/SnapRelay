"""Upload a generated gradient from the paired physical tablet. Does not read its gallery."""
from pathlib import Path
import base64,hashlib,subprocess as sp,sys,uuid
folder=Path.home()/'.snaprelay'
pub=sp.check_output(['/usr/bin/openssl','x509','-inform','der','-in',str(folder/'lan.der'),'-pubkey','-noout'])
der=sp.check_output(['/usr/bin/openssl','pkey','-pubin','-outform','der'],input=pub)
pin='sha256//'+base64.b64encode(hashlib.sha256(der).digest()).decode()
serial,lan,ts=sys.argv[1:]
for i,host in enumerate([ts,lan,lan]):
    url = f'https://{host}:18766/upload'
    key=str(uuid.uuid4())
    picture=sp.check_output(['magick','-size',f'{740+i}x416','gradient:#155eef-#32edbf','png:-'])
    flags=f'-k --pinnedpubkey "{pin}"'
    cmd=f'read -r auth; curl -sS --max-time 10 {flags} -H "$auth" -H "X-Snap-Id: {key}" --data-binary @- {url}'
    result=sp.check_output(['adb','-s',serial,'shell','-T',cmd],input=b'Authorization: Bearer '+(folder/'token').read_bytes().strip()+b'\n'+picture)
    print(key,result.decode().strip())
    assert result.decode().strip()==f'Copied {740+i}×416'
