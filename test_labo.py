from labo import *
from datetime import timedelta
from unittest.mock import patch
from tempfile import TemporaryDirectory
import labo
now=datetime.now(timezone.utc)
def row(age,status):
    return dict(timestamp=(now-timedelta(seconds=age)).isoformat(),service='proxmox',node='pve',vmid=101,status=status)
a=dict(timestamp=now.isoformat(),rule=dict(id='100101',level=5),location='/var/log/proxmox-collector/status.json')
rows=[row(60,'stopped'),row(30,'running'),a]
c,al,ch=inspect_rows(rows,now)
assert len(al)==len(ch)==1 and c[1][1]=='running'
assert inspect_rows([row(130,'running')],now)[0][1][1]=='à vérifier'
assert inspect_rows([row(30,'running')],now)[2]==[]
assert readrows('invalide\n{}')==[{}]
raw='active\nID: 001, Name: data, IP: any, Active\n'+'\n'.join(map(json.dumps,rows))
with TemporaryDirectory() as d,patch.object(labo,'BASE',Path(d)),patch.object(labo,'ssh',return_value=raw):
    htmltext=live().read_text(encoding='utf8')
    assert all(x in htmltext for x in ['Active','running','100101','après arrêt','à vérifier'])
    assert '&lt;x&gt;' in page('x.html','<x>','',[],[],'').read_text(encoding='utf8')
print('Tests locaux OK')
