# Démonstration en 3 minutes

Une commande suffit, depuis la racine du dépôt :

```bash
make demo
```

Elle audite les 4 configurations d'exemple et génère la documentation
de démonstration dans `demo/docs/` (`doc.md` et `doc.html`).

## Le scénario (3 minutes)

1. **Le problème (30 secondes)** : un pare-feu dérive. Une règle
   ajoutée à la hâte, une vieille politique oubliée, un délai jamais
   réglé — et personne ne le voit jusqu'à l'audit, ou jusqu'à
   l'incident. Vérifier un FortiGate à la main, c'est lire des
   milliers de lignes en espérant ne rien rater.
2. **L'audit (1 minute)** : `good.conf` marque 100 %, `bad.conf`
   0 %, `rich.conf` 51,7 %, `demo.conf` 92,2 %. Chaque échec est
   suivi de sa correction, en une ligne. Le score est déterministe :
   la même configuration donne toujours le même score.
3. **La documentation (1 minute)** : `fortiaudit doc` écrit le
   document technique du pare-feu — vue d'ensemble, tableaux,
   schéma réseau généré depuis la configuration, score de l'audit.
4. **Les limites (30 secondes)** : on termine toujours par les
   limites — voir `LIMITATIONS.md`. Un outil qui sait ce qu'il ne
   fait pas est un outil en qui on peut avoir confiance.

## Les 3 commandes (sans `make`)

```bash
fortiaudit audit tests/fixtures/good.conf    # → Score de conformité : 100.0 %
fortiaudit audit tests/fixtures/bad.conf     # → Score de conformité : 0.0 %
fortiaudit doc tests/fixtures/demo.conf --out demo/docs
```

## Ce que la démo prouve

- L'audit juge une configuration correcte (100 %) et une
  configuration cassée (0 %) avant de toucher un vrai pare-feu.
- Le score de la démo (92,2 %) n'est **pas** le score du laboratoire
  réel (84,4 %, 88,5 % avec le profil trial) : la démo vient d'une
  configuration fictive de 6 interfaces et 30 politiques.
- `demo/docs/` est régénéré à chaque `make demo` : il n'est pas
  commité, il sert à vérifier que le programme dit la vérité.
