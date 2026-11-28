# Documentation technique — FortiGate

**Équipement :** FortiGate — FortiOS 8.0.1 (build 0245, FGVMK6)
**Générée le :** 2026-11-28 par FortiAudit 0.7.0 (lecture seule)

## 1. Vue d'ensemble

Cet équipement est un pare-feu FortiGate (FGVMK6, FortiOS 8.0.1). Il sépare les zones suivantes :
- **lan** : port1
- **wan** : port2

### Flux principaux autorisés

| Source | Destination | Services | Exemple |
|---|---|---|---|
| port1 | port2 | HTTPS, DNS | LAN-to-WAN |
| port1 | port2 | PING | LAN-to-WAN-PING |

### Schéma réseau

```mermaid
flowchart LR
    FGT((FortiGate))
    port1["port1 : lan<br/>192.168.122.228"] --- FGT
    port2["port2 : wan<br/>DHCP"] --- FGT
    port1 -->|"LAN-to-WAN : HTTPS, DNS (accept)"| port2
    port1 -->|"LAN-to-WAN-PING : PING (accept)"| port2
```

## 2. Interfaces et adressage

| Interface | Adresse IP | Masque | Rôle | Mode | Accès d'administration |
|---|---|---|---|---|---|
| port1 | 192.168.122.228 | 255.255.255.0 | lan | — | ping, https, ssh |
| port2 | DHCP |  | wan | dhcp | aucun |

## 3. Routage

| ID | Destination | Interface | Passerelle |
|---|---|---|---|
| 1 | 0.0.0.0 0.0.0.0 | port2 | 192.168.122.1 |

## 4. Politiques

| ID | Nom | Interfaces | Source | Destination | Service | Action | Journalisation | Profils |
|---|---|---|---|---|---|---|---|---|
| 1 | LAN-to-WAN | port1 → port2 | LAN-net | all | HTTPS, DNS | accept | all | ips-sensor |
| 2 | LAN-to-WAN-PING | port1 → port2 | LAN-net | all | PING | accept | all | ips-sensor |

## 5. Objets

### Objets d'adresse

| Nom | Type | Valeur |
|---|---|---|
| LAN-net | sous-réseau | 192.168.122.0 255.255.255.0 |

### Groupes d'adresses

Aucun groupe d'adresses déclaré.

## 6. Administration

| Compte | Profil | Hôtes de confiance |
|---|---|---|
| admin | super_admin | 192.168.122.0 255.255.255.0 |

- **Délai d'inactivité :** 5 minutes.
- **Redirection HTTP vers HTTPS :** enable.
- **Bannière de pré-connexion :** enable.
- **Verrouillage :** 3 échecs, 900 secondes.
- **Versions TLS autorisées :** tlsv1-3.
- **Chiffrement fort :** enable.

## 7. Journalisation, SNMP et NTP

### Journalisation

- **Serveur Syslog :** 192.168.122.10 (enable).
- **Journalisation du refus implicite :** enable.

### SNMP

- **Agent SNMP :** enable.

| Utilisateur | Niveau de sécurité | Authentification | Chiffrement |
|---|---|---|---|
| snmp_exemple | auth-priv | sha256 | aes256 |

### NTP

- **Synchronisation NTP :** enable.
- **Serveurs :** 192.168.122.1.

### DNS

- **Primaire :** 8.8.8.8 ; **secondaire :** 8.8.4.4.

## 8. Résultats de l'audit

**Score de conformité : 100.0 %** (25 réussies sur 25 scorées)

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
| FA-009 | Politiques accept sans journalisation | medium | PASS | — |
| FA-010 | Politiques désactivées ou sans nom | low | PASS | — |
| FA-011 | Redirection HTTP vers HTTPS pour l'administration | medium | PASS | — |
| FA-012 | Bannière de connexion activée | low | PASS | — |
| FA-013 | Verrouillage après échecs de connexion | high | PASS | — |
| FA-014 | Version TLS minimale pour l'administration | high | PASS | — |
| FA-015 | Chiffrement fort activé | high | PASS | — |
| FA-016 | SNMPv3 avec authentification et chiffrement | medium | PASS | — |
| FA-017 | Politiques en double | low | PASS | — |
| FA-018 | Politique masquée par une politique plus large | medium | PASS | — |
| FA-019 | Objets d'adresse jamais utilisés | low | PASS | — |
| FA-020 | Politiques accept avec profils de sécurité | medium | PASS | — |
| FA-021 | Journalisation du refus implicite | medium | PASS | — |
| FA-022 | Accès d'administration interdit depuis le WAN | critical | PASS | — |
| FA-023 | Serveurs DNS configurés | low | PASS | — |
| FA-024 | Mise à jour automatique planifiée | low | PASS | — |
| FA-025 | Nombre limité de comptes super_admin | medium | PASS | — |


### Périmètre audité

L'audit a couvert 2 politiques (1, 2), 2 interfaces (port1, port2) et 1 objet (LAN-net).
Toutes les règles ont été couvertes.
