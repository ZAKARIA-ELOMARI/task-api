# Scénarios expérimentaux (Partie 9)

Chaque scénario est joué sur une **branche de laboratoire** `lab/sN-…`, jamais sur `main` ni
dans un déploiement public. Pour chacun, le défaut est introduit dans un commit, la CI
s'exécute, puis un commit de correction est poussé pour vérifier le retour au vert.

Le pipeline est déclenché par un `push` sur `lab/**`. Le job G6 (provenance) ne s'exécute que
sur `main` : sur les branches de labo, il apparaît donc `skipped`.

Tous les secrets utilisés sont **fictifs** (`Labo-Fictif-NePasUtiliser-2026`).

Lien des runs : `https://github.com/ZAKARIA-ELOMARI/task-api/actions/runs/<id>`

| # | Branche | Commit du défaut | Run (défaut) | Commit correctif | Run (correctif) |
|---|---------|------------------|--------------|------------------|-----------------|
| S1 | `lab/s1-sast-sqli` | `00b5445` | [#18 `52578258317`](https://github.com/ZAKARIA-ELOMARI/task-api/actions/runs/52578258317) ❌ | `758922a` | RUN_S1_FIX |
| S2 | `lab/s2-secret` | `80f0549` | [#19 `52578271251`](https://github.com/ZAKARIA-ELOMARI/task-api/actions/runs/52578271251) ❌ | `5bcf44d` (naïf) puis `944b01c` | RUN_S2_FIX |
| S3 | `lab/s3-vulnerable-dependency` | `252d0aa` | RUN_S3 | `bb35f30` | RUN_S3_FIX |
| S4 | `lab/s4-docker-root` | `cc23ec5` | RUN_S4 | `7bf46e7` | RUN_S4_FIX |
| S5 | `lab/s5-workflow-pr-target` | `e0325c3` | RUN_S5 | `2bf100d` | RUN_S5_FIX |
| S6 | `main` (contrôle intégré) | — | RUN_S6 | — | — |

---

## S1 — Injection SQL (SAST)

1. **Risque simulé.** Un développeur ajoute une recherche de tickets
   (`GET /api/tickets/search?q=`). Il construit la requête SQL native par **concaténation** de
   la saisie utilisateur. Une injection SQL (CWE-89, OWASP A03) permettrait alors de lire les
   tickets des autres utilisateurs (menace T03 du modèle de menaces) ou de contourner le
   filtre par propriétaire.
2. **Outil et configuration.**
   - Semgrep 1.190.0, image figée par digest.
   - Registres : `p/java`, `p/owasp-top-ten`, etc.
   - Règle maison `sql-built-by-string-concatenation`
     ([`.semgrep/task-api-rules.yml`](../.semgrep/task-api-rules.yml)), de sévérité ERROR.
   - Gate G3 : bloque sur ERROR.
3. **Procédure.** Commit `00b5445` :
   ```java
   String sql = "SELECT * FROM tickets WHERE title LIKE '%" + q + "%'";
   entityManager.createNativeQuery(sql, Ticket.class)
   ```
   Le commit est poussé sur `lab/s1-sast-sqli`.
4. **Résultat observé.** Run #18 : **G3 échoue**, avec deux règles indépendantes sur
   `TicketService.java:84` :
   - la règle maison `sql-built-by-string-concatenation` ;
   - la règle du registre `formatted-sql-string`.

   Les annotations apparaissent directement sur le commit. G2 échouait aussi dans ce run ;
   c'est le cas réel R3 décrit plus bas.
5. **Impact.** Lecture ou modification de données d'autres utilisateurs (confidentialité et
   intégrité des tickets), voire de la table des comptes.
6. **Correction.** Commit `758922a` : requête JPQL **paramétrée**.
   ```java
   em.createQuery("… WHERE lower(t.title) LIKE :pattern", Ticket.class)
     .setParameter("pattern", "%" + q.toLowerCase() + "%")
   ```
   Le filtre de visibilité habituel est conservé.
7. **Nouveau test.**
   - Le run du correctif est vert, G3 compris.
   - La règle maison est couverte par des tests unitaires Semgrep
     ([`.semgrep/task-api-rules.java`](../.semgrep/task-api-rules.java),
     `semgrep --test` : 6/6). Une régression de la règle serait donc détectée.

## S2 — Secret exposé dans le dépôt

1. **Risque simulé.** Pour « faciliter le démarrage », un développeur ajoute un
   `compose.yaml` qui contient en clair le mot de passe administrateur et une clé d'API de
   paiement (valeurs fictives). Dans un dépôt **public**, la fuite serait mondiale et
   irréversible (menace T04).
2. **Outil et configuration.**
   - Gitleaks 8.30.1 analyse **tout l'historique** de la branche (`fetch-depth: 0`,
     `--log-opts=HEAD`).
   - Les règles par défaut sont complétées par la règle maison `task-api-admin-password`
     ([`.gitleaks.toml`](../.gitleaks.toml)).
   - Gate G2 : bloque sur tout secret détecté.
3. **Procédure.**
   - Commit `80f0549`, qui ajoute `APP_ADMIN_PASSWORD` avec une valeur fictive en clair, et
     `PAYMENT_API_KEY: …`.
   - Puis un correctif **naïf** (`5bcf44d`), qui remplace les valeurs par
     `${APP_ADMIN_PASSWORD}` dans un nouveau commit.
4. **Résultat observé.**
   - Run #19 : **G2 échoue** sur `compose.yaml:10`, avec la règle `task-api-admin-password`.
     La valeur est masquée dans les journaux (`--redact`).
   - Après le correctif naïf, **G2 échoue toujours** : le secret reste dans l'historique
     (commit `80f0549`).
   - **Faux négatif :** la clé générique `PAYMENT_API_KEY` n'a **pas** été détectée par les
     règles par défaut. Gitleaks ne trouve que ce qui correspond à un motif connu ou à une
     règle maison : cela justifie la règle spécifique au projet.
5. **Impact.**
   - Prise de contrôle du compte administrateur : lecture et suppression de tous les tickets.
   - Usage frauduleux de l'API de paiement.
   - Supprimer le fichier ne suffit pas : toute personne ayant cloné le dépôt garde le secret.
6. **Correction.**
   - **Rotation** du secret. C'est la seule réponse réelle à une fuite ; elle est inutile ici
     car la valeur est fictive.
   - **Réécriture de l'historique** de la branche : commit `944b01c`, reconstruit depuis
     `main`, puis `push --force` sur la branche de labo.
   - Le fichier lit les secrets depuis l'environnement.

   Limite : GitHub conserve l'objet `80f0549`, accessible par son SHA. Sur un vrai secret,
   il faudrait en plus contacter le support GitHub ; la rotation reste la mesure décisive.
7. **Nouveau test.**
   - Le run de `944b01c` est vert.
   - Une exception éventuelle ne se fait que par **empreinte** (`.gitleaksignore`), fichier
     soumis à CODEOWNERS.
   - La règle maison est testée en local (`scripts/security-scans.sh secrets`).

## S3 — Dépendance vulnérable

1. **Risque simulé.** Un développeur ajoute `log4j-core` **2.14.1**, une bibliothèque
   copiée d'un ancien projet. Elle est affectée par Log4Shell (CVE-2021-44228, CVSS 10,
   **inscrite au catalogue CISA KEV**) et par les CVE qui l'ont suivie. C'est la menace T05
   (dépendance compromise ou vulnérable).
2. **Outil et configuration.**
   - Syft produit le SBOM CycloneDX **du JAR construit par G1**.
   - Trivy 0.77.0 analyse ce SBOM (`trivy sbom`).
   - [`prioritize_vulns.py`](../scripts/prioritize_vulns.py) calcule la priorité à partir de
     l'EPSS et du KEV.
   - Gate G4 : bloque sur toute CVE CRITICAL corrigeable.
3. **Procédure.** Commit `252d0aa` (ajout de la dépendance dans `pom.xml`), poussé sur
   `lab/s3-vulnerable-dependency`.
4. **Résultat observé.** RESULT_S3
5. **Impact.** Exécution de code à distance via une recherche JNDI, si la bibliothèque est un
   jour utilisée pour journaliser une saisie utilisateur. Ici, l'analyse d'exposition
   ([`sca-dependances.md`](sca-dependances.md)) montre que la bibliothèque est **présente
   mais jamais appelée** : Spring Boot journalise avec Logback. Le gate bloque pourtant, car
   la présence suffit pour qu'un futur changement la rende exploitable.
6. **Correction.** Commit `bb35f30` : la dépendance inutile est **supprimée**. Si elle avait
   été nécessaire, il aurait fallu monter en ≥ 2.17.1.
7. **Nouveau test.**
   - Run du correctif : G4 vert.
   - SBOM : `log4j-core` absent.
   - Les 8 tests fonctionnels passent toujours.

## S4 — Image Docker exécutée en root

1. **Risque simulé.** La directive `USER app:app` est supprimée « pour déboguer », et le
   conteneur tourne en **root** (menace T14). Une faille de l'application (RCE) donnerait les
   droits root dans le conteneur, ce qui facilite une évasion et permet de modifier le JAR.
2. **Outil et configuration.**
   - Trivy `config` (misconfigurations du Dockerfile), plus `trivy image` sur l'image construite.
   - Gate G5 : bloque sur toute misconfiguration HIGH/CRITICAL et sur toute CVE système
     CRITICAL corrigeable.
3. **Procédure.** Commit `cc23ec5` (ligne `USER` retirée), poussé sur `lab/s4-docker-root`.
4. **Résultat observé.** RESULT_S4
5. **Impact.**
   - Un attaquant ayant exécuté du code obtient root dans le conteneur.
   - Il peut installer des outils (`apk add`) et remplacer `app.jar`.
   - La surface d'évasion est accrue (en combinaison avec un montage de volume ou une capacité
     excessive).
6. **Correction.** Commit `7bf46e7` : `USER app:app` est rétabli. L'utilisateur est sans
   shell (`/sbin/nologin`) et le JAR appartient à root en lecture seule (`0444`).
7. **Nouveau test.**
   - Run du correctif : G5 vert.
   - Vérification locale :
     `docker run --rm --entrypoint id task-api:final` → `uid=101(app) gid=102(app)`, contre `uid=0(root)` pour l'image initiale.

## S5 — Workflow CI/CD vulnérable (« pwn request »)

1. **Risque simulé.** Un workflow d'aperçu utilise `pull_request_target`. Ce déclencheur
   s'exécute **dans le contexte du dépôt cible**, avec ses secrets et un `GITHUB_TOKEN` en
   écriture. Or ce workflow récupère et exécute le **code de la PR** (`npm ci`, donc les
   scripts `postinstall` de l'attaquant). Ce sont les menaces T08, T09 et T11, fréquentes dans les attaques
   réelles de chaîne d'approvisionnement.
2. **Outil et configuration.**
   - Semgrep `p/github-actions` (règle `pull-request-target-code-checkout`).
   - Gate G3.
   - En complément local : zizmor 1.33.1 (`dangerous-triggers`, `excessive-permissions`,
     `artipacked`).
3. **Procédure.** Commit `e0325c3` : ajout de `.github/workflows/lab-preview.yml`. Par
   sécurité, son filtre de branche (`lab/aucune-branche-cible`) ne correspond à **aucune**
   branche : le workflow ne peut pas se déclencher réellement.
4. **Résultat observé.** RESULT_S5
5. **Impact.**
   - N'importe quel compte GitHub ouvrant une PR depuis un fork exécute son code avec un jeton
     `contents: write`.
   - Il peut pousser sur `main`, modifier les workflows, empoisonner le cache ou les artefacts,
     puis publier une version piégée.
6. **Correction.** Commit `2bf100d` :
   - `pull_request`, qui s'exécute sans secrets et avec un jeton en lecture seule pour les forks ;
   - `permissions: {}` au niveau du workflow, `contents: read` au niveau du job ;
   - `persist-credentials: false` ;
   - `npm ci --ignore-scripts`.
7. **Nouveau test.** Run du correctif : G3 vert. zizmor ne signale plus rien sur le workflow
   corrigé.

## S6 — Artefact modifié (provenance)

1. **Risque simulé.** Entre le build et le déploiement, le JAR est **remplacé ou modifié**
   (menaces T15 et T16) :
   - artefact altéré dans un stockage intermédiaire ;
   - miroir compromis ;
   - poste de développeur qui republie un JAR construit localement.
2. **Outil et configuration.**
   - `actions/attest-build-provenance` produit la provenance SLSA v1 (signature Sigstore
     *keyless* : OIDC, Fulcio, Rekor).
   - `actions/attest` produit l'attestation du SBOM.
   - `gh attestation verify` sert de gate G6, avec les options `--repo`, `--signer-workflow`,
     `--source-ref refs/heads/main` et `--deny-self-hosted-runners`.
3. **Procédure.** Intégrée au job G6 et rejouée à **chaque** push sur `main` :
   1. vérification de l'artefact original ;
   2. copie du JAR, à laquelle on ajoute des octets (`printf 'tampered' >> copie`) ;
   3. vérification de la copie, **qui doit échouer**.
4. **Résultat observé.** RESULT_S6
5. **Impact évité.** Sans vérification de provenance, un JAR piégé avec le même nom de
   fichier serait déployé sans que rien ne le distingue de l'original.
6. **Correction.** Aucune : c'est un contrôle préventif. Un artefact sans attestation valide
   n'est pas publié, puisque `task-api-release` n'est téléversé **qu'après** la vérification.
7. **Nouveau test.**
   - Le test négatif fait partie du gate : si la copie modifiée était acceptée, G6 échouerait.
   - Vérification manuelle reproductible : [Annexe B du rapport](rapport-technique.md#annexe-b--reproduire-les-résultats).

---

## Cas réels rencontrés pendant le projet

### R1 — CVE CRITICAL sur `main` (Tomcat)

1. **Risque.** Une vulnérabilité publiée **après** l'écriture du code : CVE-2026-118028,
   dans `tomcat-embed-core` 11.0.27 (CVSS 9.1).
2. **Outil.** Trivy sur le SBOM, gate G4.
3. **Procédure.** Aucune : c'est le premier run complet des gates sur `main`.
4. **Résultat.** Run #13 [`52575766017`](https://github.com/ZAKARIA-ELOMARI/task-api/actions/runs/52575766017) :
   **G4 échoue**, ce qui montre que la politique fonctionne sur du code « propre ».
   Priorisation : EPSS 0,52 %, absente du KEV, fonctionnalité `RewriteValve` non utilisée.
   Score 9,6 → **P2**.
5. **Impact.** Contournement de règles de réécriture, sans effet tant que la valve n'est pas
   configurée.
6. **Correction.** Spring Boot 4.1.3 → **4.1.4**, qui embarque Tomcat 11.0.30
   (commit `7447349`). Une exception datée aurait été l'alternative.
7. **Nouveau test.** Run #15
   [`52577304833`](https://github.com/ZAKARIA-ELOMARI/task-api/actions/runs/52577304833) :
   tout est vert, G6 compris.

### R2 — Faux positif Gitleaks

Toujours dans le run #13, **G2 échoue** sur `admin123456`. Cette valeur se trouve dans la
fixture de test des règles Semgrep (`.semgrep/task-api-rules.java`) : elle est volontairement
non conforme, pour vérifier que la règle `hardcoded-password-literal` la détecte.

- **Analyse :** valeur de test, sans usage réel, donc faux positif.
- **Correction :** exception **par empreinte** dans `.gitleaksignore` (commit, fichier,
  règle, ligne), et non par chemin ni par règle entière. Un nouveau secret dans le même
  fichier resterait donc détecté.
- **Gouvernance :** le fichier est ajouté à CODEOWNERS.

### R3 — Contamination entre branches du gate G2

Le run S1 (#18) a échoué sur G2 à cause du secret de la branche **S2**. Avec `fetch-depth: 0`,
le dépôt cloné contient toutes les branches, et `gitleaks git` analysait l'ensemble des refs
(`git log --all`).

Conséquences : faux échec d'une branche saine, et perte de lisibilité des résultats.

Correction : `--log-opts=HEAD`, qui limite l'analyse à l'historique de la branche analysée
(commit `7028fd5`). Le secret de S2 reste détecté sur sa propre branche.

Leçon : le **périmètre** d'un contrôle doit être explicité, sous peine de faux positifs ou
de faux négatifs.
