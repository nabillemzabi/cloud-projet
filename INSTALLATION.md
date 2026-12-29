# Déploiement et vérification

Les adresses de laboratoire sont à adapter. Utiliser un réseau isolé et une installation de test. Sauvegarder les configurations existantes. Les fichiers XML de collecte sont des blocs à ajouter une seule fois, sans remplacer la configuration de Wazuh.

## 1. Stockage dans le conteneur data

Prévoir Debian, Nginx, Garage 2.6.0 dans /usr/local/bin/garage et un compte système garage. Créer /var/lib/garage/meta et /var/lib/garage/data avec le propriétaire garage et les droits 0750. Copier garage.toml.example vers /etc/garage.toml avec le propriétaire root, le groupe garage et les droits 0640. Remplacer la valeur RPC localement par 32 octets aléatoires codés en hexadécimal. Conserver ce fichier hors du projet.

Installer garage.service dans /etc/systemd/system puis exécuter en administrateur sur data.

~~~sh
systemctl daemon-reload
systemctl enable --now garage
garage status
garage layout show
~~~

Pour une instance neuve, affecter au nœud sa zone et une capacité compatible avec le disque puis appliquer la version proposée. Suivre le [guide Garage](https://garagehq.deuxfleurs.fr/documentation/quick-start/). Créer l’espace pfa-lab et accorder lecture et écriture à une clé dédiée. Conserver les identifiants dans le profil local du client S3.

Installer le certificat correspondant au nom du serveur et sa clé privée aux chemins du modèle Nginx. Copier nginx-garage.conf.example dans /etc/nginx/conf.d/garage.conf. Vérifier avec nginx -t avant de recharger Nginx. Garder le port 3900 local.

## 2. Journaux du stockage

Installer le gestionnaire Wazuh 4.14 sur Ubuntu et un agent de version compatible sur data. Renseigner le serveur dans la configuration de l’agent, inscrire data via TCP 1515 et autoriser le flux TCP 1514 vers le SOC. Ajouter agent-data.xml à /var/ossec/etc/ossec.conf sur data. Tester avec /var/ossec/bin/wazuh-logcollector -t avant de redémarrer wazuh-agent.

Sur le SOC, contrôler la connexion avec sudo /var/ossec/bin/agent_control -l. Générer une lecture sans identifiants depuis data après avoir défini S3_HOST avec le nom certifié.

~~~sh
id_test="preuve-$(date +%s)"
curl --cacert /etc/nginx/tls/garage.crt -sS -o /dev/null -w '%{http_code}\n' "https://$S3_HOST:8443/pfa-lab/$id_test"
grep -F "$id_test" /var/log/nginx/garage-access.json
~~~

Chercher le même identifiant dans /var/ossec/logs/archives/archives.json sur le SOC si l’archivage JSON est activé pour cet essai. Restaurer ensuite les paramètres initiaux. Un refus 403 ne produit pas forcément une alerte.

## 3. Lecture des états depuis le SOC

Sur Proxmox, réserver un compte de lecture et un jeton à privilèges séparés. Accorder uniquement VM.Audit au compte et au jeton sur /vms/100 et /vms/101. Transférer le résultat JSON de création du jeton par un canal sécurisé dans /home/soc/.config/proxmox/token.json (droits 0600, propriétaire soc). Le programme lit les champs full-tokenid et value. Vérifier l’empreinte du certificat public de l’autorité Proxmox avant de le placer dans /home/soc/pve-root-ca.pem. Adapter l’adresse dans collecte/collect.py au certificat du serveur.

Depuis la racine du projet sur le SOC, avec le compte soc, vérifier les deux lignes JSON avant d’activer le minuteur.

~~~sh
install -d -m 750 ~/proxmox-collector
install -m 750 collecte/collect.py ~/proxmox-collector/
python3 ~/proxmox-collector/collect.py
sudo install -d -o soc -g soc -m 0750 /var/log/proxmox-collector
sudo install -m 644 collecte/proxmox-collector.service collecte/proxmox-collector.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now proxmox-collector.timer
sudo journalctl -u proxmox-collector.service -n 8 --no-pager
sudo tail -n 4 /var/log/proxmox-collector/status.json
~~~

Comparer deux lectures à 35 secondes d’intervalle. Si le fichier ne progresse plus, vérifier le minuteur, les droits, la réponse de l’API et le certificat. Prévoir une rotation du fichier en exploitation prolongée.

## 4. Vérifier la règle sans interrompre les conteneurs

Sur le SOC, ajouter manager-soc.xml à /var/ossec/etc/ossec.conf. Vérifier que le numéro 100101 est libre avant de placer proxmox_data_rules.xml dans /var/ossec/etc/rules/ avec les droits de lecture du groupe wazuh. Si une règle existe déjà, comparer les versions avant toute modification.

~~~sh
sudo /var/ossec/bin/wazuh-logcollector -t
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-logtest
~~~

Présenter une ligne à la fois au simulateur.

~~~json
{"service":"proxmox","node":"pve","vmid":100,"status":"stopped"}
{"service":"proxmox","node":"pve","vmid":101,"status":"running"}
{"service":"proxmox","node":"pve","vmid":101,"status":"stopped"}
~~~

Seul le troisième événement doit sélectionner 100101 au niveau 5. En cas d’erreur, restaurer la sauvegarde. Après validation des contrôles, redémarrer wazuh-manager et vérifier son état. Une alerte réelle se vérifie dans /var/ossec/logs/alerts/alerts.json avec la source /var/log/proxmox-collector/status.json. Le simulateur ne démontre pas la réception en direct.

## 5. Tableau de bord depuis Windows

Vérifier d’abord l’empreinte SSH de la machine soc par sa console. Utiliser un compte autorisé à consulter les états et journaux via sudo. Dans PowerShell, adapter le nom du serveur si nécessaire.

~~~powershell
$env:SOC_SSH = "soc@soc"
python labo.py
~~~

Le fichier Etat-SOC.html est local. Relancer la commande pour actualiser les données. Le programme lit un échantillon des événements récents. Une reprise observée entre deux relevés ne constitue pas une alerte de rétablissement.
