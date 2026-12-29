# Cloud Project

Projet de fin d'année : supervision et détection des menaces dans un nuage privé.

## Architecture

L'environnement utilise deux machines virtuelles VMware : Proxmox-Lab et soc. Le stockage compatible S3 Garage fonctionne sur Proxmox. Wazuh collecte les journaux, et un programme Python interroge l'API Proxmox pour la supervision.

## État du dépôt

Ce dépôt contient pour l'instant une présentation. Les scripts, configurations et images des machines virtuelles n'y sont pas encore ajoutés.
