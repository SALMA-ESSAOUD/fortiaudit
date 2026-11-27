# Comparaison avec un autre outil open source (semaine 6, jeudi)

## L'outil comparé

Le cahier demande de passer `bad.conf` dans l'outil de
[priyam001](https://github.com/priyam001/Fortigate_CIS_check)
(Fortigate_CIS_check) et de noter les écarts de résultats.

## Résultat : dépôt inaccessible depuis ici

Le 27 novembre 2026, la page du dépôt n'a pas pu être récupérée
depuis cet environnement (délai d'attente dépassé lors de la
récupération). La comparaison n'a donc pas pu être établie, et
aucun écart sur `bad.conf` ne peut être affirmé ici.

Ce qu'il reste à faire : ouvrir le dépôt depuis la machine de
Salma (ou un autre réseau), lire son README et ses règles, passer
`bad.conf` dedans, et compléter cette note avec :
- ce que l'outil vérifie (nombre de règles, référentiel visé) ;
- ce que FortiAudit vérifie en plus (règles ANSSI FA-017 à FA-019
  et FA-021, bonne pratique FA-025, score pondéré, historique) ;
- ce que FortiAudit vérifie en moins, s'il y en a ;
- les écarts de résultats sur `bad.conf` (règles en échec dans
  l'un et pas dans l'autre, et pourquoi).

## Ce que FortiAudit vérifie (rappel, pour la comparaison)

- 25 règles : FA-001 à FA-025, avec le numéro CIS exact recopié
  depuis le PDF CIS FortiGate 7.4.x v1.0.1 (ou « ANSSI » pour les
  règles d'hygiène, « Bonne pratique » pour FA-025).
- Score pondéré déterministe (critique 10, haute 6, moyenne 3,
  basse 1), statuts PASS / FAIL / NA / MANUAL, profil trial pour
  les règles liées à la licence d'essai (FA-015, FA-020, FA-024).
- Rapports Markdown, HTML (sans dépendance), CSV et JSON, avec
  une remédiation sous chaque échec.
- Sur `bad.conf` : 25 échecs, score 0,0 %. Sur `good.conf` :
  25 réussites, score 100,0 %.
