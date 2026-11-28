# Documentation technique — FGT-DEMO

**Équipement :** FGT-DEMO — FortiOS 8.0.1 (build 0245, FGVMK6)
**Générée le :** 2026-11-28 par FortiAudit 0.7.0 (lecture seule)

## 1. Vue d'ensemble

Cet équipement est un pare-feu FortiGate (FGVMK6, FortiOS 8.0.1). Il sépare les zones suivantes :
- **lan** : port1, port4, port5, port6
- **wan** : port2
- **dmz** : port3

### Flux principaux autorisés

| Source | Destination | Services | Exemple |
|---|---|---|---|
| port1 | port2 | HTTPS, HTTP | LAN-to-WAN-Web |
| port1 | port2 | DNS | LAN-to-WAN-DNS |
| port1 | port2 | NTP | LAN-to-WAN-NTP |
| port1 | port3 | HTTPS | LAN-to-DMZ-Web |
| port1 | port3 | MySQL | LAN-to-DMZ-DB |
| port1 | port3 | SMTP | LAN-to-DMZ-Mail |
| port1 | port3 | DNS | LAN-to-DMZ-DNS |
| port3 | port2 | HTTPS, HTTP | DMZ-to-WAN-Web |
| port3 | port2 | DNS | DMZ-to-WAN-DNS |
| port3 | port2 | NTP | DMZ-to-WAN-NTP |
| port3 | port1 | ALL | DMZ-to-LAN-Backup |
| port4 | port2 | HTTPS, HTTP | GUEST-to-WAN-Web |
| port4 | port2 | DNS | GUEST-to-WAN-DNS |
| port5 | port2 | NTP | IOT-to-WAN-NTP |
| port5 | port2 | DNS | IOT-to-WAN-DNS |
| port6 | port1 | HTTPS, SSH | MGMT-to-LAN-Admin |
| port6 | port3 | HTTPS, SSH | MGMT-to-DMZ-Admin |
| port2 | port1 | ALL | VPN-to-LAN |
| port2 | port3 | HTTPS | VPN-to-DMZ |
| port2 | port3 | SMTP | WAN-to-DMZ-Mail |
| port1 | port2 | PING | LAN-to-WAN-PING |
| port3 | port2 | SMTP | DMZ-to-WAN-SMTP |

### Schéma réseau

```mermaid
flowchart LR
    FGT((FortiGate))
    port1["port1 : lan<br/>192.168.10.1"] --- FGT
    port2["port2 : wan<br/>DHCP"] --- FGT
    port3["port3 : dmz<br/>10.0.0.1"] --- FGT
    port4["port4 : lan<br/>172.16.0.1"] --- FGT
    port5["port5 : lan<br/>192.168.50.1"] --- FGT
    port6["port6 : lan<br/>192.168.99.1"] --- FGT
    port1 -->|"LAN-to-WAN-Web : HTTPS, HTTP (accept)"| port2
    port1 -->|"LAN-to-WAN-DNS : DNS (accept)"| port2
    port1 -->|"LAN-to-WAN-NTP : NTP (accept)"| port2
    port1 -->|"LAN-to-DMZ-Web : HTTPS (accept)"| port3
    port1 -->|"LAN-to-DMZ-DB : MySQL (accept)"| port3
    port1 -->|"LAN-to-DMZ-Mail : SMTP (accept)"| port3
    port1 -->|"LAN-to-DMZ-DNS : DNS (accept)"| port3
    port3 -->|"DMZ-to-WAN-Web : HTTPS, HTTP (accept)"| port2
    port3 -->|"DMZ-to-WAN-DNS : DNS (accept)"| port2
    port3 -->|"DMZ-to-WAN-NTP : NTP (accept)"| port2
    port3 -->|"DMZ-to-LAN-Backup : ALL (accept)"| port1
    port4 -->|"GUEST-to-WAN-Web : HTTPS, HTTP (accept)"| port2
    port4 -->|"GUEST-to-WAN-DNS : DNS (accept)"| port2
    port4 -.->|"GUEST-to-LAN-Deny : ALL (deny)"| port1
    port4 -.->|"GUEST-to-DMZ-Deny : ALL (deny)"| port3
    port5 -->|"IOT-to-WAN-NTP : NTP (accept)"| port2
    port5 -->|"IOT-to-WAN-DNS : DNS (accept)"| port2
    port5 -.->|"IOT-to-LAN-Deny : ALL (deny)"| port1
    port5 -.->|"IOT-to-DMZ-Deny : ALL (deny)"| port3
    port6 -->|"MGMT-to-LAN-Admin : HTTPS, SSH (accept)"| port1
    port6 -->|"MGMT-to-DMZ-Admin : HTTPS, SSH (accept)"| port3
    port6 -.->|"MGMT-to-WAN-Deny : ALL (deny)"| port2
    port2 -->|"VPN-to-LAN : ALL (accept)"| port1
    port2 -->|"VPN-to-DMZ : HTTPS (accept)"| port3
    port2 -->|"WAN-to-DMZ-Web : HTTPS (accept)"| port3
    port2 -->|"WAN-to-DMZ-Mail : SMTP (accept)"| port3
    port2 -.->|"WAN-to-LAN-Deny : ALL (deny)"| port1
    port2 -.->|"WAN-to-DMZ-DB-Deny : ALL (deny)"| port3
    port1 -->|"LAN-to-WAN-PING : PING (accept)"| port2
    port3 -->|"DMZ-to-WAN-SMTP : SMTP (accept)"| port2
```

## 2. Interfaces et adressage

| Interface | Adresse IP | Masque | Rôle | Mode | Accès d'administration |
|---|---|---|---|---|---|
| port1 | 192.168.10.1 | 255.255.255.0 | lan | — | ping, https, ssh |
| port2 | DHCP |  | wan | dhcp | aucun |
| port3 | 10.0.0.1 | 255.255.255.0 | dmz | — | ping, https |
| port4 | 172.16.0.1 | 255.255.255.0 | lan | — | ping |
| port5 | 192.168.50.1 | 255.255.255.0 | lan | — | ping |
| port6 | 192.168.99.1 | 255.255.255.0 | lan | — | ping, https, ssh |

## 3. Routage

| ID | Destination | Interface | Passerelle |
|---|---|---|---|
| 1 | 0.0.0.0 0.0.0.0 | port2 | 203.0.113.1 |
| 2 | 192.168.200.0 255.255.255.0 | port1 | 192.168.10.254 |

## 4. Politiques

| ID | Nom | Interfaces | Source | Destination | Service | Action | Journalisation | Profils |
|---|---|---|---|---|---|---|---|---|
| 1 | LAN-to-WAN-Web | port1 → port2 | LAN-net | all | HTTPS, HTTP | accept | all | ips-sensor, av-profile |
| 2 | LAN-to-WAN-DNS | port1 → port2 | LAN-net | all | DNS | accept | all | dnsfilter-profile |
| 3 | LAN-to-WAN-NTP | port1 → port2 | LAN-net | all | NTP | accept | all | aucun |
| 4 | LAN-to-DMZ-Web | port1 → port3 | LAN-net | Web-SRV | HTTPS | accept | all | ips-sensor, webfilter-profile |
| 5 | LAN-to-DMZ-DB | port1 → port3 | LAN-net | DB-SRV | MySQL | accept | all | ips-sensor |
| 6 | LAN-to-DMZ-Mail | port1 → port3 | LAN-net | Mail-SRV | SMTP | accept | all | av-profile |
| 7 | LAN-to-DMZ-DNS | port1 → port3 | LAN-net | DNS-SRV | DNS | accept | all | aucun |
| 8 | DMZ-to-WAN-Web | port3 → port2 | DMZ-net | all | HTTPS, HTTP | accept | all | ips-sensor |
| 9 | DMZ-to-WAN-DNS | port3 → port2 | DMZ-net | all | DNS | accept | all | aucun |
| 10 | DMZ-to-WAN-NTP | port3 → port2 | DMZ-net | all | NTP | accept | all | aucun |
| 11 | DMZ-to-LAN-Backup | port3 → port1 | DB-SRV | Backup-SRV | ALL | accept | all | aucun |
| 12 | GUEST-to-WAN-Web | port4 → port2 | GUEST-net | all | HTTPS, HTTP | accept | all | webfilter-profile |
| 13 | GUEST-to-WAN-DNS | port4 → port2 | GUEST-net | all | DNS | accept | all | aucun |
| 14 | GUEST-to-LAN-Deny | port4 → port1 | GUEST-net | LAN-net | ALL | deny | all | aucun |
| 15 | GUEST-to-DMZ-Deny | port4 → port3 | GUEST-net | DMZ-net | ALL | deny | all | aucun |
| 16 | IOT-to-WAN-NTP | port5 → port2 | IOT-net | all | NTP | accept | all | aucun |
| 17 | IOT-to-WAN-DNS | port5 → port2 | IOT-net | all | DNS | accept | all | aucun |
| 18 | IOT-to-LAN-Deny | port5 → port1 | IOT-net | LAN-net | ALL | deny | all | aucun |
| 19 | IOT-to-DMZ-Deny | port5 → port3 | IOT-net | DMZ-net | ALL | deny | all | aucun |
| 20 | MGMT-to-LAN-Admin | port6 → port1 | MGMT-net | LAN-net | HTTPS, SSH | accept | all | aucun |
| 21 | MGMT-to-DMZ-Admin | port6 → port3 | MGMT-net | Serveurs-DMZ | HTTPS, SSH | accept | all | aucun |
| 22 | MGMT-to-WAN-Deny | port6 → port2 | MGMT-net | all | ALL | deny | all | aucun |
| 23 | VPN-to-LAN | port2 → port1 | VPN-Pool | LAN-net | ALL | accept | all | ips-sensor |
| 24 | VPN-to-DMZ | port2 → port3 | VPN-Pool | Serveurs-DMZ | HTTPS | accept | all | ips-sensor |
| 25 | WAN-to-DMZ-Web | port2 → port3 | all | Web-SRV | HTTPS | accept | all | ips-sensor, av-profile, webfilter-profile |
| 26 | WAN-to-DMZ-Mail | port2 → port3 | all | Mail-SRV | SMTP | accept | all | av-profile |
| 27 | WAN-to-LAN-Deny | port2 → port1 | all | LAN-net | ALL | deny | all | aucun |
| 28 | WAN-to-DMZ-DB-Deny | port2 → port3 | all | DB-SRV | ALL | deny | all | aucun |
| 29 | LAN-to-WAN-PING | port1 → port2 | LAN-net | all | PING | accept | disable | aucun |
| 30 | DMZ-to-WAN-SMTP | port3 → port2 | Mail-SRV | all | SMTP | accept | all | av-profile |

## 5. Objets

### Objets d'adresse

| Nom | Type | Valeur |
|---|---|---|
| LAN-net | sous-réseau | 192.168.10.0 255.255.255.0 |
| DMZ-net | sous-réseau | 10.0.0.0 255.255.255.0 |
| GUEST-net | sous-réseau | 172.16.0.0 255.255.255.0 |
| IOT-net | sous-réseau | 192.168.50.0 255.255.255.0 |
| MGMT-net | sous-réseau | 192.168.99.0 255.255.255.0 |
| Web-SRV | sous-réseau | 10.0.0.10 255.255.255.255 |
| DB-SRV | sous-réseau | 10.0.0.20 255.255.255.255 |
| Mail-SRV | sous-réseau | 10.0.0.30 255.255.255.255 |
| DNS-SRV | sous-réseau | 10.0.0.53 255.255.255.255 |
| NTP-SRV | sous-réseau | 10.0.0.123 255.255.255.255 |
| VPN-Pool | sous-réseau | 10.8.0.0 255.255.255.0 |
| Backup-SRV | sous-réseau | 192.168.10.50 255.255.255.255 |
| OLD-Test-net | sous-réseau | 192.168.77.0 255.255.255.0 |

### Groupes d'adresses

| Nom | Membres |
|---|---|
| Serveurs-DMZ | Web-SRV, DB-SRV, Mail-SRV |

## 6. Administration

| Compte | Profil | Hôtes de confiance |
|---|---|---|
| admin | super_admin | 192.168.99.0 255.255.255.0 |
| secours | super_admin | 192.168.99.0 255.255.255.0 |
| lecture | prof_admin | 192.168.99.0 255.255.255.0 |

- **Délai d'inactivité :** 10 minutes.
- **Redirection HTTP vers HTTPS :** enable.
- **Bannière de pré-connexion :** enable.
- **Verrouillage :** 3 échecs, 900 secondes.
- **Versions TLS autorisées :** tlsv1-3.
- **Chiffrement fort :** enable.

## 7. Journalisation, SNMP et NTP

### Journalisation

- **Serveur Syslog :** 192.168.10.100 (enable).
- **Journalisation du refus implicite :** enable.

### SNMP

- **Agent SNMP :** enable.

| Utilisateur | Niveau de sécurité | Authentification | Chiffrement |
|---|---|---|---|
| snmp_demo | auth-priv | sha256 | aes256 |

### NTP

- **Synchronisation NTP :** enable.
- **Serveurs :** 10.0.0.123.

### DNS

- **Primaire :** 1.1.1.1 ; **secondaire :** 8.8.8.8.

## 8. Résultats de l'audit

**Score de conformité : 92.2 %** (22 réussies sur 25 scorées)

| Règle | Titre | Gravité | Statut | Éléments |
|---|---|---|---|---|
| FA-001 | Aucune politique accept avec source, destination et service tous ouverts | critical | PASS | — |
| FA-002 | Telnet et HTTP non autorisés sur les interfaces | high | PASS | — |
| FA-003 | Chaque compte admin a des hôtes de confiance | high | PASS | — |
| FA-004 | Politique de mots de passe activée, longueur minimale de 14 caractères | medium | PASS | — |
| FA-005 | SNMP v1 et v2c absents (préférer v3) | medium | PASS | — |
| FA-006 | NTP activé | medium | PASS | — |
| FA-007 | Journaux envoyés à un serveur distant | medium | PASS | — |
| FA-008 | Délai d'inactivité administrateur raisonnable | low | PASS | — |
| FA-009 | Politiques accept sans journalisation | medium | FAIL | 29 |
| FA-010 | Politiques désactivées ou sans nom | low | PASS | — |
| FA-011 | Redirection HTTP vers HTTPS pour l'administration | medium | PASS | — |
| FA-012 | Bannière de connexion activée | low | PASS | — |
| FA-013 | Verrouillage après échecs de connexion | high | PASS | — |
| FA-014 | Version TLS minimale pour l'administration | high | PASS | — |
| FA-015 | Chiffrement fort activé | high | PASS | — |
| FA-016 | SNMPv3 avec authentification et chiffrement | medium | PASS | — |
| FA-017 | Politiques en double | low | PASS | — |
| FA-018 | Politique masquée par une politique plus large | medium | PASS | — |
| FA-019 | Objets d'adresse jamais utilisés | low | FAIL | NTP-SRV, OLD-Test-net |
| FA-020 | Politiques accept avec profils de sécurité | medium | FAIL | 3, 7, 9, 10, 11, 13, 16, 17, 20, 21, 29 |
| FA-021 | Journalisation du refus implicite | medium | PASS | — |
| FA-022 | Accès d'administration interdit depuis le WAN | critical | PASS | — |
| FA-023 | Serveurs DNS configurés | low | PASS | — |
| FA-024 | Mise à jour automatique planifiée | low | PASS | — |
| FA-025 | Nombre limité de comptes super_admin | medium | PASS | — |

### À corriger

- [medium] FA-009 : Politiques accept sans journalisation (29)
  → Activer la journalisation sur la politique accept : set logtraffic all.
- [low] FA-019 : Objets d'adresse jamais utilisés (NTP-SRV, OLD-Test-net)
  → Supprimer les objets d'adresse inutilisés (vérifier d'abord qu'ils ne servent ni à une VIP ni à une route).
- [medium] FA-020 : Politiques accept avec profils de sécurité (3, 7, 9, 10, 11, 13, 16, 17, 20, 21, 29)
  → Appliquer au moins un profil de sécurité (IPS, antivirus, filtrage web, DNS ou contrôle d'applications) à chaque politique accept.

### Périmètre audité

L'audit a couvert 30 politiques (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30), 6 interfaces (port1, port2, port3, port4, port5, port6) et 14 objets (LAN-net, DMZ-net, GUEST-net, IOT-net, MGMT-net, Web-SRV, DB-SRV, Mail-SRV, DNS-SRV, NTP-SRV, VPN-Pool, Backup-SRV, OLD-Test-net, Serveurs-DMZ).
Toutes les règles ont été couvertes.
