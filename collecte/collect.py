import json
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

home = Path.home()
token = json.loads((home / ".config/proxmox/token.json").read_text())
tls = ssl.create_default_context(cafile=str(home / "pve-root-ca.pem"))
client = build_opener(ProxyHandler({}), HTTPSHandler(context=tls))

url = "https://192.168.160.20:8006/api2/json/cluster/resources?type=vm"
auth = f"PVEAPIToken={token['full-tokenid']}={token['value']}"
request = Request(url, headers={"Authorization": auth})

with client.open(request, timeout=25) as response:
    resources = json.load(response)["data"]

timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
for item in resources:
    if item["type"] == "lxc" and item["vmid"] in (100, 101):
        print(json.dumps({
            "timestamp": timestamp,
            "service": "proxmox",
            "node": item["node"],
            "vmid": item["vmid"],
            "name": item["name"],
            "status": item["status"]
        }))