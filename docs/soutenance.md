# Préparation de la soutenance

Durée conseillée : **20 min de présentation** et démonstrations, puis questions. Les deux
membres présentent et **chacun doit pouvoir répondre sur toutes les parties**.

## 1. Déroulé proposé

| Min | Partie | Support | Intervenant |
|-----|--------|---------|-------------|
| 0–2 | Contexte, application Ticket Desk, objectifs | README, schéma d'architecture | Membre A |
| 2–5 | Modèle de menaces : actifs, frontières de confiance, STRIDE | [`threat-model.md`](threat-model.md), [`supply-chain-flow.png`](img/supply-chain-flow.png) | Membre A |
| 5–8 | Pipeline initial → durci (zizmor 11 → 0) | [`ci-cd-pipeline.md`](ci-cd-pipeline.md), `docs/ci/ci-initial.yml` vs `ci.yml` | Membre B |
| 8–14 | Démonstrations (voir §2) | Onglet GitHub Actions + terminal | A et B |
| 14–17 | Résultats avant/après, SBOM, provenance | [`rapport-technique.md` §15](rapport-technique.md) | Membre B |
| 17–20 | Limites, risques résiduels, améliorations | Rapport §16 | Membre A |

## 2. Démonstrations (préparer les onglets à l'avance)

Les runs sont déjà exécutés, il suffit de les montrer. Une démonstration en direct est en
option : un pipeline complet prend environ 6 min.

| # | Démo | Où montrer | Ce qu'il faut dire |
|---|------|------------|--------------------|
| D1 | Run vert complet sur `main` (G1 → G6) | Actions → dernier run de `main` | Ordre des gates : G6 dépend de tous les autres ; l'artefact n'est publié qu'après vérification |
| D2 | **S1** injection SQL bloquée | Run #18, annotation sur `TicketService.java:84` | Deux règles indépendantes (maison et registre) ; la correction par paramètre lié repasse au vert |
| D3 | **S2** secret bloqué, puis correctif naïf **toujours bloqué** | Run #19, puis le run de `5bcf44d` | L'historique Git garde le secret : rotation et réécriture. Faux négatif sur `PAYMENT_API_KEY` |
| D4 | **S3** Log4Shell bloqué, puis priorisation KEV/EPSS | Run S3, résumé du job G4, artefact `sca-sbom-reports` | Présence ≠ exposition ≠ exploitabilité ; KEV → P1 |
| D5 | **S4** conteneur root bloqué | Run S4, DS-0002 | Moindre privilège ; JAR en `0444` appartenant à root |
| D6 | **S5** `pull_request_target` bloqué | Run S5, puis comparaison avec le workflow corrigé | « Pwn request » : code non fiable avec des secrets ; correction par `pull_request` et `permissions: {}` |
| D7 | **S6** provenance : original accepté, copie modifiée rejetée | Run `main`, job G6, annotations « Provenance vérifiée » et « Test négatif » | Identité du signataire, Fulcio, Rekor, SLSA Build L2 |

Démonstration locale optionnelle (`gh` authentifié) :

```bash
gh run download <run-id> -R ZAKARIA-ELOMARI/task-api -n task-api-release -D rel
gh attestation verify rel/task-api.jar -R ZAKARIA-ELOMARI/task-api \
  --signer-workflow ZAKARIA-ELOMARI/task-api/.github/workflows/ci.yml --source-ref refs/heads/main
cp rel/task-api.jar /tmp/x.jar && printf 'x' >> /tmp/x.jar
gh attestation verify /tmp/x.jar -R ZAKARIA-ELOMARI/task-api   # doit échouer
```

## 3. Messages clés (à retenir par cœur)

1. **La sécurité de l'application ne suffit pas :** le code, les dépendances, l'image, le
   pipeline et l'artefact sont tous des surfaces d'attaque.
2. **Chaque gate correspond à une menace du modèle STRIDE**, et chaque menace soit a un
   contrôle, soit est acceptée explicitement.
3. **Bloquer ce qui est corrigeable, tracer le reste :** CVE CRITICAL avec correctif, et
   exceptions datées et revues.
4. **Tout est figé :**
   - actions par SHA ;
   - images par digest ;
   - Maven Wrapper par SHA-256 ;
   - lockfile npm avec empreintes `integrity`.
5. **Provenance :** savoir *qui* a construit *quoi*, *à partir de quel commit*. Cela prouve
   l'origine, **pas** l'absence de vulnérabilité.

## 4. Questions probables et réponses

### Modélisation des menaces
- **Pourquoi STRIDE ?** C'est une méthode exhaustive par catégorie, appliquée à chaque
  frontière de confiance (TB1 à TB7). On l'a étendue à la chaîne
  d'approvisionnement : runner, registres, artefacts.
- **Quelle est la menace la plus critique ?** Le pipeline (T08 à T11) : il détient le jeton
  d'écriture et l'identité OIDC qui signe les artefacts. Le compromettre, c'est publier des
  versions piégées **signées**.

### Pipeline CI/CD
- **Pourquoi figer les actions par SHA et pas par tag ?** Un tag est mutable : c'est
  l'attaque `tj-actions/changed-files` de 2025. Un SHA est immuable. Dependabot met les SHA à
  jour, avec un délai de 7 jours (*cooldown*) pour laisser le temps de détecter une version
  malveillante.
- **`permissions: {}`, c'est quoi ?** Le jeton GITHUB_TOKEN n'a aucun droit par défaut.
  Chaque job déclare le strict nécessaire, et seul G6 a `id-token: write` et
  `attestations: write`.
- **Pourquoi `persist-credentials: false` ?** Sinon le jeton reste écrit dans `.git/config`
  et devient lisible par toutes les étapes suivantes, y compris le code tiers.
- **`pull_request` ou `pull_request_target` ?** Voir S5 : `pull_request_target` exécute
  dans le contexte de la branche cible, avec les secrets. C'est dangereux s'il récupère le
  code de la PR.

### SAST
- **Faux positifs et faux négatifs de Semgrep ?** C'est une analyse par motifs, sans flux de
  données inter-fichiers en version open source. Elle ne voit pas, par exemple, une
  autorisation métier oubliée (IDOR). D'où les tests d'autorisation JUnit (G1).
- **Pourquoi des règles maison ?** Pour encoder **nos** exigences : CSRF actif, PBKDF2,
  absence de mot de passe par défaut. Elles sont **testées** (`semgrep --test`, 6/6).

### Secrets
- **Le secret est supprimé dans le commit suivant : est-ce suffisant ?** Non (S2). Il faut
  d'abord la **rotation**, puis la réécriture de l'historique. Le commit reste accessible par
  SHA sur GitHub.
- **Pourquoi Gitleaks n'a-t-il pas vu `PAYMENT_API_KEY` ?** Il fonctionne par motifs et par
  entropie ; une clé générique de format inconnu passe. Il faut donc des règles maison, plus
  le *push protection* de GitHub.

### SCA, SBOM et priorisation
- **CVSS, EPSS, KEV ?**
  - CVSS mesure la **gravité** théorique.
  - EPSS donne la **probabilité** d'exploitation sous 30 jours.
  - KEV liste les vulnérabilités **exploitées** en pratique.
  - On combine les trois avec l'exposition réelle.
- **Pourquoi analyser le SBOM du JAR et pas `pom.xml` ?** C'est l'inventaire de ce qui est
  **livré**. Cela évite aussi le blocage par Maven Central (HTTP 429 rencontré).
- **Pourquoi un SBOM ?** Pour répondre en quelques minutes à « sommes-nous affectés par la
  prochaine Log4Shell ? », sans reconstruire. Il est attesté, donc lié cryptographiquement à
  l'artefact.
- **Pourquoi le SBOM de l'image trouve-t-il moins de CVE que l'analyse directe (5 contre 19) ?**
  Syft ne rattache pas les sous-paquets Alpine à leur paquet source. Un SBOM dépend de
  l'outil qui le produit : il faut garder l'analyse directe de l'image.

### Docker
- **Qu'apportent le multi-stage et l'image JRE Alpine ?** On est passé de 1,11 Go à 423 Mo,
  et de 602 CVE à 0. Pas de JDK, Maven ni npm en production.
- **Pourquoi un digest et `apk upgrade` en même temps ?** Le digest rend le build
  reproductible et vérifiable. `apk upgrade` applique les correctifs publiés depuis l'image
  de base. Il y a un compromis : la reproductibilité baisse un peu ; à terme, on mettrait le
  digest à jour via Dependabot.

### Provenance
- **Que contient l'attestation ?** Le digest du JAR, le dépôt, le commit, le workflow, la
  ref, l'événement déclencheur et le runner. Le tout est signé par un certificat Fulcio lié à
  l'identité OIDC du workflow, et enregistré dans Rekor.
- **Quel niveau SLSA ?** Build L2 : provenance signée par la plateforme hébergée. L3
  demanderait d'isoler la génération dans un *reusable workflow*.
- **Et si le dépôt devient privé ?** Les Artifact Attestations demandent alors GitHub
  Enterprise Cloud. Repli : **Cosign** (`cosign attest-blob` ou `sign-blob` *keyless* avec
  OIDC).

### Limites
- La protection de `main`, la signature des commits et le *push protection* sont des
  réglages GitHub à activer par le propriétaire du dépôt.
- Ni DAST ni test d'intrusion.
- H2 en mémoire, pas de HTTPS en local.
- Le SAST ne détecte pas les erreurs de logique métier.

## 5. Répartition et révision

| Membre | Parties présentées | À réviser en priorité pour les questions croisées |
|--------|--------------------|---------------------------------------------------|
| A | 1, 2, 9 (S1, S2, S5), 10 | SBOM, EPSS/KEV, provenance (Sigstore) |
| B | 3 à 8, S3, S4, S6 | STRIDE, secrets (rotation), `pull_request_target` |

**Vérifications la veille :**
- les runs cités sont toujours visibles (rétention de 90 jours pour les journaux) ;
- les artefacts (rétention de 30 jours) sont encore disponibles ;
- si ce n'est pas le cas, **relancer** `workflow_dispatch` sur `main` et les branches de labo.
