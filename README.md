# Supervision d’un nuage privé avec Proxmox VE et Wazuh

Projet de fin d’année · EMSI · 5CIR1

Comment détecter l’arrêt du serveur de stockage quand son propre agent ne peut plus envoyer de journaux ? Le SOC interroge Proxmox en parallèle de la collecte Nginx. Il peut ainsi distinguer un refus HTTP, un conteneur arrêté et une collecte interrompue.

~~~mermaid
flowchart LR
  subgraph PVE[Proxmox VE]
    T[CT 100 · témoin]
    subgraph D[CT 101 · data]
      N[Nginx] --> G[Garage S3]
      N -->|JSON| A[Agent Wazuh]
    end
    P[API Proxmox]
  end
  subgraph S[SOC · Ubuntu]
    C[Collecteur Python] -->|status.json| M[Gestionnaire Wazuh]
    M --> R[Alerte 100101]
  end
  U[Client S3] -->|HTTPS 8443| N
  A -->|TCP 1514| M
  C -->|HTTPS 8006 toutes les 30 s| P
  P -->|États 100 et 101| C
~~~

## Essai local sans machine virtuelle

Avec Python 3.11 ou plus récent, depuis la racine du dépôt, sans dépendance externe ni identifiant, exécuter les commandes suivantes.

~~~sh
python test_collecte.py
python test_labo.py
python labo.py --bilan
~~~

Le bilan HTML présente les résultats historiques. Les tests utilisent des données simulées. La [procédure de déploiement](INSTALLATION.md) décrit la lecture réelle par SSH et les contrôles à effectuer sur les machines.

## Résultats du laboratoire

| Situation | Observation | Interprétation |
|---|---|---|
| Écriture S3 signée | HTTP 200 | Objet accepté dans pfa-lab |
| Lecture anonyme | HTTP 403 et identifiant retrouvé sur le SOC | Transmission du journal confirmée |
| CT 101 arrêté | Règle 100101, niveau 5 | Alerte enregistrée dans Wazuh |
| CT 101 de nouveau actif | Deux relevés en marche | Reprise observée, règle 100102 à développer |
| Relevé de plus de 120 secondes | État à vérifier dans le tableau local | Aucune conclusion sur la disponibilité du conteneur |

## Composants

- [Collecteur et minuteur](collecte/) pour les conteneurs 100 et 101.
- [Garage](garage.toml.example), [service](garage.service) et [passerelle Nginx](nginx-garage.conf.example).
- [Source de l’agent](agent-data.xml), [source du SOC](manager-soc.xml) et [règle 100101](proxmox_data_rules.xml).
- [Tableau de bord local](labo.py) et tests [de collecte](test_collecte.py) et [de restitution](test_labo.py).

Les modèles de configuration sont reconstitués à partir des essais. Les valider sur les machines cibles avant utilisation. La stabilité prolongée, la gestion automatisée des incidents et le déploiement de la chaîne complète d’indexation restent à vérifier. Le poste du laboratoire disposait de 8 Go de mémoire vive.

Les secrets, les données réelles et les images des machines restent hors du dépôt. Ne jamais joindre un jeton, une clé, un journal brut ou une capture non vérifiée à une demande d’assistance.
