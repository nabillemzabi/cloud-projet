# Cloud Project

Projet de fin d'année : supervision et détection des menaces dans un nuage privé.

[Architecture](#architecture) · [État du dépôt](#état-du-dépôt) · [Collecte et détection](#collecte-et-détection) · [Validation](#validation)

## Architecture

L'environnement utilise deux machines virtuelles VMware : Proxmox-Lab et soc. Le stockage compatible S3 Garage fonctionne sur Proxmox. Wazuh collecte les journaux, et un programme Python interroge l'API Proxmox pour la supervision.

- **Proxmox-Lab** : conteneur data avec Garage S3, nginx et l'agent Wazuh.
- **soc** : manager Wazuh et collecteur Python des états Proxmox.

## État du dépôt

Le dossier [collecte](collecte/) rassemble le collecteur Proxmox et ses unités systemd :
collect.py interroge l'API Proxmox ; le service l'exécute et le timer le lance périodiquement.

Les autres configurations, captures et images des VM ne sont pas encore ajoutées.

## Collecte et détection
Dans le conteneur data, nginx journalise les accès à Garage S3 en JSON. L'agent Wazuh transmet ces journaux au manager sur soc.

Le manager lit aussi les états produits par le collecteur Proxmox. Une règle signale l'arrêt du conteneur data.

## Validation

Les vérifications réalisées comprennent la réception d'un événement Garage par Wazuh, l'interrogation de l'API Proxmox et le test d'une règle d'alerte sur l'arrêt du conteneur data.

Une alerte a également été observée dans le journal du manager Wazuh.
