import os
from datetime import datetime, timezone
from pathlib import Path
import json, subprocess, sys, html, webbrowser, re
BASE=Path(__file__).resolve().parent
def ssh(host,cmd):
    print("Connexion",host,"— saisis tes mots de passe uniquement dans ce terminal.",flush=True)
    p=subprocess.Popen(["ssh","-tt","-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=10",host,cmd],stdout=subprocess.PIPE)
    buf=bytearray()
    while True:
        chunk=p.stdout.read(1)
        if not chunk: break
        buf.extend(chunk)
        if buf.endswith(b"LAB_SUDO>"):
            print("Mot de passe sudo de soc :",flush=True)
        if buf.endswith(b"LAB_READY"):
            print("Lecture du SOC...",flush=True)
    if p.wait(): raise RuntimeError("Échec SSH ou commande refusée. Vérifie la VM et les identifiants.")
    return bytes(buf).decode("utf8","replace").replace("\r","")
def readrows(raw):
    result=[]
    for line in raw.splitlines():
        try: obj=json.loads(line)
        except ValueError: continue
        if isinstance(obj,dict): result.append(obj)
    return result
def inspect_rows(rows,now):
    last={}; alerts=[]; changes=[]
    for r in rows:
        if r.get("node")=="pve" and r.get("service")=="proxmox" and r.get("vmid") in (100,101):
            i=r["vmid"]
            if i==101 and r.get("status")=="running" and last.get(i,{}).get("status")=="stopped":
                changes.append(r["timestamp"])
            last[i]=r
        if str(r.get("rule",{}).get("id"))=="100101" and r.get("location")=="/var/log/proxmox-collector/status.json":
            alerts.append((r["timestamp"],r["rule"]["level"]))
    cards=[]
    for i in (100,101):
        r=last.get(i,{})
        stamp=r.get("timestamp","")
        try: age=(now-datetime.fromisoformat(stamp)).total_seconds()
        except (TypeError,ValueError): age=-1
        cards.append((str(i)+" / "+("data" if i==101 else "temoin"),r.get("status","inconnu") if 0<=age<=120 else "à vérifier",stamp or "Aucun relevé"))
    return cards,alerts,changes
def page(name,title,subtitle,cards,events,foot):
    esc=lambda s:html.escape(str(s))
    boxes=""
    for label,val,detail in cards:
        colour="ok" if val in ("active","running","Active","Validé") else "warn"
        boxes+=f'<article><small>{esc(label)}</small><h2 class="{colour}">{esc(val)}</h2><span>{esc(detail)}</span></article>'
    lines="".join(f'<tr><td>{esc(t)}</td><td>{esc(x)}</td><td>{esc(y)}</td></tr>' for t,x,y in events)
    out=BASE/name
    out.write_text("""<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Laboratoire SOC</title>
<style>*{box-sizing:border-box}body{background:#091828;color:#eef6ff;font:16px/1.5 system-ui;margin:5% auto;padding:0 5%;max-width:1200px}small,b{color:#6ddccc;letter-spacing:.12em;text-transform:uppercase;font-size:12px}h1{font-size:clamp(26px,4vw,44px);margin:10px 0}p,span{color:#bacddd}section{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin:32px 0}article,table{background:#10263b;border:1px solid #29445c;border-radius:14px}article{padding:20px}h2{margin:9px 0}.ok{color:#7fe9cb}.warn{color:#ffcc81}span{font-size:13px;overflow-wrap:anywhere}table{border-spacing:0;width:100%;font-size:14px}td,th{text-align:left;padding:14px;border-bottom:1px solid #29445c;overflow-wrap:anywhere}th{color:#8cbbdf}footer{margin-top:26px;color:#b3c8db;font-size:14px}</style>
<b>PFA &nbsp; / &nbsp; Sécurité cloud</b>"""+f'<h1>{esc(title)}</h1><p>{esc(subtitle)}</p><section>{boxes}</section><table><tr><th>Date</th><th>Source</th><th>Observation</th></tr>{lines}</table><footer>{esc(foot)}</footer></html>',encoding="utf8")
    return out
def history():
    return page("Bilan.html","Proxmox et Wazuh","Bilan historique tiré des captures du laboratoire • Aucun état en direct",
    [("Garage S3","Validé","Écriture authentifiée • HTTP 200"),("Agent 001","Validé","Journal Nginx reçu sur soc"),("API Proxmox","Validé","CT 100 et 101 • HTTPS 8006"),("Règle 100101","Validé","Alerte réelle • niveau 5")],
    [("09/12/2026","data","Dépôt de pfa-test.txt dans pfa-lab via Nginx sur 8443."),("12/12/2026","data → soc","Requête anonyme refusée (403) retrouvée dans les archives Wazuh."),("13/12/2026","soc → pve","Lecture des états toutes les 30 s. Décodage JSON et test de la règle."),("16/12/2026","Wazuh Manager","Alerte enregistrée à 19 h 30 UTC pour data arrêté."),("18/12/2026","Proxmox","data en marche, Nginx, Garage et agent actifs lors du contrôle.")],
    "À confirmer ensemble • stabilité des deux VM, retour de data à l’état running et reconnexion de l’agent. Ce rapport local ne remplace pas Wazuh Indexer et Dashboard.")
def live():
    print("Après le mot de passe SSH, sudo peut demander à nouveau le mot de passe de soc. Les caractères restent invisibles.",flush=True)
    host = os.environ.get("SOC_SSH", "soc@soc")
    if not re.fullmatch(r"[A-Za-z0-9_]+@[A-Za-z0-9][A-Za-z0-9.-]*",host): raise ValueError("SOC_SSH incorrect")
    raw=ssh(host,"sudo -p 'LAB_SUDO>' -v && { echo; echo LAB_READY; systemctl is-active wazuh-manager; sudo -n /var/ossec/bin/agent_control -l && sudo -n tail -n 240 /var/log/proxmox-collector/status.json && sudo -n tail -n 400 /var/ossec/logs/alerts/alerts.json; }")
    now=datetime.now(timezone.utc)
    cards,alerts,changes=inspect_rows(readrows(raw),now)
    agent=re.search(r'Name: data, IP: [^,]+, ([^\n]+)',raw)
    mgr=re.search(r'^(active|inactive|activating|failed|deactivating)$',raw,re.M)
    cards += [("Manager",mgr[1] if mgr else "inconnu",host),("Agent data",agent[1].strip() if agent else "inconnu","État vu par le Manager")]
    events=[(t,"Règle 100101","data arrêté • niveau "+str(l)) for t,l in alerts[-6:]]
    events += [(t,"Collecteur","data observé en marche après arrêt") for t in changes[-3:]]
    return page("Etat-SOC.html","État du laboratoire", "Instantané du "+now.isoformat(timespec="seconds")+" • Relancer pour actualiser",cards,sorted(events,reverse=True) or [("—","Échantillon","Aucune alerte 100101 ni reprise visible dans les lignes lues.")],"Lecture limitée aux 240 dernières lignes du collecteur et aux 400 dernières alertes. Un relevé de plus de 120 s est marqué à vérifier. Une reprise est déduite des relevés successifs, sans règle de reprise Wazuh.")
if __name__=="__main__":
    try:
        out=history() if "--bilan" in sys.argv else live()
        print(out)
        if "--sans-ouvrir" not in sys.argv: webbrowser.open(out.as_uri())
    except Exception as e:
        print("Aucun nouveau rapport.",e)
        sys.exit(1)
