# Partie 3 : Pipeline CI/CD (GitHub Actions)

**Projet :** Ticket Desk (`task-api`) · Module Sécurité des applications, ENSET Mohammedia
**Fichiers :** [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) ·
[`.github/dependabot.yml`](../.github/dependabot.yml) ·
[`.github/CODEOWNERS`](../.github/CODEOWNERS) ·
[`.mvn/wrapper/maven-wrapper.properties`](../.mvn/wrapper/maven-wrapper.properties)
**Preuves :** [`docs/evidence/part3/`](evidence/part3/)

Ce document décrit la Partie 3, c'est-à-dire le socle du pipeline (job `build`, devenu
G1). Les Parties 4 à 10 l'ont ensuite étendu à six jobs bloquants (§9 ci-dessous). Le
détail des analyses se trouve dans le [rapport technique](rapport-technique.md).

---

## 1. Pipeline initial (§5.1 du sujet)

### Architecture

```mermaid
flowchart LR
    ev([push sur main<br/>pull_request vers main<br/>déclenchement manuel]) --> co
    subgraph job["Job build : ubuntu-24.04, contents: read, 20 min max"]
        co[1 · checkout<br/>sans persistance du jeton] --> node[2 · setup-node 22<br/>cache npm]
        node --> fe[3 · npm ci --ignore-scripts<br/>npm run build]
        fe --> cp[4 · copie de dist/ dans<br/>resources/static]
        cp --> java[5 · setup-java 21 Temurin<br/>cache Maven]
        java --> mvn[6 · ./mvnw -B -ntp verify<br/>compilation + 8 tests JUnit + JAR]
        mvn --> sha[7 · sha256sum du JAR<br/>→ résumé du run]
        sha --> up1[8 · artefact test-reports]
        sha --> up2[9 · artefact task-api-jar<br/>JAR + .sha256, 7 jours]
    end
```

### Correspondance avec le travail demandé

| Exigence (§5.1) | Réalisation |
|-----------------|-------------|
| 1. Créer `.github/workflows` | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |
| 2. Configurer un workflow GitHub Actions | Workflow `CI`, job `build` |
| 3. Déclencher sur les PR et les modifications du code | `push` sur `main`, `pull_request` vers `main`, plus `workflow_dispatch` pour les démonstrations |
| 4. Automatiser la compilation | Étapes 3 (frontend Vite) et 6 (`./mvnw verify`) |
| 5. Exécuter les tests JUnit | `verify` lance les 8 tests d'intégration. Les rapports Surefire sont publiés même en cas d'échec |
| 6. Générer un fichier JAR | Artefact `task-api-jar` : `task-api.jar` et son empreinte SHA-256 |
| 7. Examiner les journaux | Voir §5 |

**Remarque :** le JAR produit par la CI contient l'interface React, comme celui construit par le
`Dockerfile`. Un `mvn verify` local, sans l'étape npm, produit un JAR qui ne contient que l'API.

---

## 2. Analyse des risques liés aux événements Pull Request

Le dépôt est public, pour le moment. N'importe qui peut donc ouvrir une PR depuis un fork
(frontière **TB5** de la [modélisation des menaces](threat-model.md)).

| Déclencheur | Code exécuté | Jeton / secrets | Risque | Choix |
|-------------|--------------|-----------------|--------|-------|
| `pull_request` | Code de la PR (fork compris) | Depuis un fork : `GITHUB_TOKEN` en **lecture seule**, **aucun secret** | Faible : le code non fiable tourne sans privilège | ✅ Utilisé |
| `pull_request_target` | Workflow de la branche de base, **avec accès en écriture et aux secrets** | Jeton en écriture + secrets | 🔴 Critique s'il récupère le code de la PR (`ref: head.sha`) : exécution de code arbitraire avec privilèges (« pwn request ») | ❌ Interdit |
| `workflow_run` | Déclenché après un autre workflow, dans un contexte privilégié | Jeton en écriture + secrets | 🟠 Élevé s'il télécharge et exécute des artefacts produits par une PR | ❌ Non utilisé |
| `push` | Code déjà fusionné sur `main` | Selon `permissions:` | Maîtrisé si `main` est protégée | ✅ Utilisé |

Autres mesures :
- Aucune expression `${{ github.event.* }}` contrôlée par l'utilisateur (titre de PR, nom de
  branche…) n'est injectée dans un bloc `run:`. Cela évite l'injection de commandes
  (`template-injection`).
- Les PR obsolètes sont annulées (`concurrency`), ce qui limite la consommation de runners.
- Le cache est isolé par branche : GitHub n'expose pas à `main` les caches créés par une PR,
  et la clé de cache dépend du hash du lockfile (menace T12).
- **À configurer dans les paramètres :** exiger l'approbation des workflows lancés par des
  contributeurs externes (voir §6).

---

## 3. Mesures de durcissement (§5.2 du sujet)

| # | Mesure | Menace (threat model) | Implémentation |
|---|--------|-----------------------|----------------|
| 1 | **Moindre privilège** : aucun droit par défaut, droits déclarés job par job | T09 | `permissions: {}` au niveau du workflow, `contents: read` pour le job `build` |
| 2 | **Pas de persistance du jeton** dans `.git/config` (sinon une étape ultérieure ou un artefact peut le lire) | T09, T11 | `persist-credentials: false` sur `checkout` |
| 3 | **Actions figées par SHA complet** (40 caractères), version en commentaire | T10 | Les 4 actions sont figées. SHA vérifiés avec `git ls-remote` ([preuve](evidence/part3/actions-sha-verification.txt)) |
| 4 | **Actions de confiance uniquement** : seules les actions officielles `actions/*` (éditeur GitHub) sont utilisées | T10 | Pas d'action tierce dans le pipeline |
| 5 | **Déclencheurs sûrs** : `pull_request` et non `pull_request_target` | T08, T11 | Voir §2 |
| 6 | **Pas d'injection de template** dans les scripts `run:` | T08 | Aucune donnée d'événement interpolée |
| 7 | **Installation npm stricte** : lockfile seul (hash `integrity`), scripts `postinstall` désactivés | T06 | `npm ci --ignore-scripts` |
| 8 | **Intégrité de l'outil de build** : le wrapper vérifie la SHA-256 de Maven | T07 | `distributionSha256Sum` ([preuve](evidence/part3/mvnw-checksum-test.txt)). `mvnw` passé en exécutable (mode 755) |
| 9 | **Runner figé et limité** : image `ubuntu-24.04` (et non `latest`), `timeout-minutes: 20` | T12, T17 | Job `build` |
| 10 | **Intégrité de l'artefact** : empreinte SHA-256 publiée avec le JAR et affichée dans le résumé du run | T15 | Étape « Calculer l'empreinte du JAR ». La signature et la provenance viendront en Partie 9 |
| 11 | **Mises à jour contrôlées** des actions, dépendances Maven/npm et images Docker, avec un délai de 7 jours avant adoption | T05, T06, T10, T13 | [`dependabot.yml`](../.github/dependabot.yml) (`cooldown`) |
| 12 | **Revue obligatoire des fichiers sensibles** (workflows, wrapper, `pom.xml`, lockfile, Dockerfile) | T07, T08 | [`CODEOWNERS`](../.github/CODEOWNERS). Effectif une fois la règle de branche activée (§6) |
| 13 | **Rétention limitée** des artefacts | T11 | `retention-days: 7` |

### Comparaison avant/après (audit avec zizmor)

L'outil [zizmor](https://github.com/zizmorcore/zizmor) (v1.33.1, profil `auditor`, le plus
strict) a été lancé sur une version naïve du workflow, conservée dans
[`docs/ci/ci-initial.yml`](ci/ci-initial.yml) et non exécutée, puis sur le workflow durci.

| Version | Résultat | Preuve |
|---------|----------|--------|
| Initiale | **11 findings** : 6 high, 3 medium, 1 low, 1 informational | [zizmor-ci-initial.txt](evidence/part3/zizmor-ci-initial.txt) |
| Durcie | **0 finding** | [zizmor-ci-hardened.txt](evidence/part3/zizmor-ci-hardened.txt) |
| Durcie (syntaxe, actionlint) | 0 erreur | [actionlint-ci-hardened.txt](evidence/part3/actionlint-ci-hardened.txt) |

| Finding (version initiale) | Gravité | Correction dans `ci.yml` |
|----------------------------|---------|--------------------------|
| `dangerous-triggers` : `pull_request_target` | error | Remplacé par `pull_request` |
| `template-injection` : `${{ github.event.pull_request.title }}` dans `run:` | error | Supprimé |
| `unpinned-uses` ×4 : `@v4` | error | Figé par SHA complet |
| `excessive-permissions` ×2 : permissions par défaut | warning | `permissions: {}` + `contents: read` |
| `artipacked` : jeton persisté dans `.git/config` | warning | `persist-credentials: false` |
| `concurrency-limits` | help | Bloc `concurrency` |
| `anonymous-definition` | info | Chaque étape a un nom |

Commande pour reproduire :

```bash
docker run --rm -v "$PWD:/repo" -w /repo ghcr.io/zizmorcore/zizmor:latest \
  --offline --persona=auditor docs/ci/ci-initial.yml .github/workflows/ci.yml
```

---

## 4. Vérifier la provenance des actions utilisées

Avant de figer une action :

1. **Éditeur** : vérifier que le dépôt appartient à une organisation de confiance (`actions/`
   = GitHub). Sur le Marketplace, chercher le badge « Verified creator ».
2. **Résoudre le tag en SHA** depuis le dépôt officiel :
   ```bash
   git ls-remote https://github.com/actions/checkout 'refs/tags/v7.0.1*'
   ```
   Pour un tag annoté, prendre la ligne `^{}`.
3. **Écrire** `uses: owner/repo@<sha-40> # vX.Y.Z`. Dependabot met à jour le SHA et le
   commentaire ensemble.
4. **Ne jamais** référencer une branche (`@main`) ni un tag seul : un tag peut être déplacé
   vers du code malveillant (cas `tj-actions/changed-files`, mars 2025).

---

## 5. Examiner les journaux d'exécution

- **Interface :** onglet *Actions* → workflow *CI* → run → job *Build, tests et artefact JAR*.
  Chaque étape a un nom explicite et son journal se déplie.
- **Résumé du run :** la SHA-256 du JAR y est affichée. Les artefacts `task-api-jar` et
  `test-reports` sont téléchargeables en bas de page.
- **Points à contrôler :**
  - la section *Set up job* → *GITHUB_TOKEN Permissions* doit afficher uniquement
    `Contents: read` ;
  - l'étape « Compiler, tester et empaqueter » doit afficher
    `Tests run: 8, Failures: 0, Errors: 0` ;
  - le téléchargement de Maven par le wrapper n'échoue pas (empreinte valide) ;
  - aucun secret n'apparaît en clair.
- **En ligne de commande** (GitHub CLI) :
  ```bash
  gh run list --workflow ci.yml
  gh run view <run-id> --log
  gh run download <run-id> -n task-api-jar
  sha256sum -c task-api.jar.sha256
  ```

---

## 6. Protections de branche et paramètres du dépôt (à appliquer par le propriétaire)

Ces réglages se font dans l'interface GitHub. Ils demandent les droits d'administration du
dépôt et ne peuvent pas être livrés sous forme de fichier.

**Settings → Rules → Rulesets → New branch ruleset**, cible `main` (ou *Branches → Add
classic branch protection rule*) :

| Règle | Valeur | Menace |
|-------|--------|--------|
| Require a pull request before merging | ✅, 1 approbation | T02 |
| Dismiss stale approvals when new commits are pushed | ✅ | T02 |
| Require review from Code Owners | ✅ | T08 |
| Require status checks to pass | ✅ `Build, tests et artefact JAR` | T17 |
| Require branches to be up to date before merging | ✅ | T17 |
| Require signed commits | ✅ (si chaque membre a configuré sa signature) | T01 |
| Block force pushes / Restrict deletions | ✅ | T02 |
| Do not allow bypassing (inclure les administrateurs) | ✅ | T17 |

**Settings → Actions → General :**

| Réglage | Valeur | Menace |
|---------|--------|--------|
| Actions permissions | *Allow GitHub-owned actions and select non-GitHub actions* (ou *Allow …, and require actions to be pinned to a full-length commit SHA*) | T10 |
| Approval for running fork pull request workflows | *Require approval for all external contributors* | T08, T11 |
| Workflow permissions | *Read repository contents and packages permissions* | T09 |
| Allow GitHub Actions to create and approve pull requests | ❌ décoché | T09 |

**Settings → Code security :** activer *Dependabot alerts*, *Secret scanning* et
*Push protection* (menace T04).

---

## 7. Résultats

### Premier run sur `main` (commit `88ae671`)

Run [#1 `52565648926`](https://github.com/ZAKARIA-ELOMARI/task-api/actions/runs/52565648926) :
✅ **succès en 34 s**, runner `ubuntu-24.04`.

| Étape | Résultat |
|-------|----------|
| Récupérer le code → Préparer Java 21 | ✅ |
| Compiler, tester et empaqueter (`./mvnw -B -ntp verify`) | ✅ 8 tests, 0 échec |
| Calculer l'empreinte du JAR | ✅ |
| Artefact `task-api-jar` | 52,6 Mo, digest d'archive `sha256:dcdfb4eb…87da4a`, expiration 05/01/2027 |
| Artefact `test-reports` | 5,8 Ko |

### Le pipeline a joué son rôle de filtre sur les PR Dependabot

Juste après l'ajout de `dependabot.yml`, Dependabot a ouvert 10 PR. Chacune a déclenché le
workflow `CI` via `pull_request` :

| PR | Mise à jour | CI | Analyse |
|----|-------------|----|---------|
| #5, #7 | `react` 18 → 19 et `react-dom` 18 → 19, **séparément** | ❌ | Versions incompatibles entre elles : le build est bloqué avant fusion |
| #9, #10 | `@vitejs/plugin-react` 4 → 6, `vite` 6 → 8 | ❌ | Versions majeures cassantes |
| #2 | Maven 3.10.2 → 3.10.3 (wrapper) | ✅ | Dependabot met aussi à jour `distributionSha256Sum`. Le relecteur (CODEOWNERS) doit vérifier cette empreinte auprès d'Apache |
| #1, #3, #4 | Images Docker (JRE 25, Maven + JDK 27, Node 26) | ✅ | ⚠️ Faux vert : la CI ne construit pas encore l'image (Partie 8) |
| #6, #8 | Plugin `maven-wrapper` 3.4.0, Spring Boot 4.2.1 | ✅ | Mises à jour mineures fusionnables après revue |

Mesures prises :
- `react` et `react-dom` sont regroupés ;
- les versions **majeures** sont ignorées pour npm, Maven et Docker : ce sont des choix
  d'architecture à faire à la main, pas des mises à jour de routine.

Les PR majeures déjà ouvertes sont à fermer, avec le commentaire
`@dependabot ignore this major version`.

---

## 8. Limites (état final)

- ~~Aucune analyse de sécurité~~ : fait. Six gates G1 à G6 (§9).
- ~~Empreinte SHA-256 publiée par le même run~~ : traité. Le JAR est désormais **attesté**
  (provenance SLSA signée par Sigstore, liée à l'identité du workflow) et vérifié par G6,
  avec un test négatif.
- Les dépendances Maven ne sont toujours pas verrouillées par checksum (contrairement à
  npm). Le SBOM attesté et l'analyse SCA compensent en partie ; la vérification des
  checksums Maven (`-C` / *strict checksums*) reste une piste d'amélioration.
- La protection de `main` (status checks requis, revue obligatoire) est un réglage du dépôt :
  sans elle, un gate rouge n'empêche pas techniquement une fusion. C'est une action manuelle
  du propriétaire.
- SLSA Build L2 seulement. L3 demanderait un *reusable workflow* isolé pour la provenance.

---

## 9. Architecture finale (Parties 4 à 10)

```mermaid
flowchart LR
    ev([push main / lab/**<br/>pull_request vers main<br/>workflow_dispatch]) --> G1 & G2 & G3 & G5
    G1[G1 · Build et tests<br/>JUnit, JAR + SHA-256] --> G4[G4 · Dépendances et SBOM<br/>Syft → Trivy sbom, npm<br/>EPSS / KEV]
    G5[G5 · Image Docker<br/>build multi-étapes<br/>Trivy config + image]
    G2[G2 · Secrets<br/>Gitleaks, historique]
    G3[G3 · SAST<br/>Semgrep, règles maison]
    G1 & G2 & G3 & G4 & G5 --> G6[G6 · Provenance<br/>attest + verify<br/>test négatif<br/>main uniquement]
    G6 --> rel[(artefact<br/>task-api-release)]
```

| Job | Permissions | Outil (figé par digest) | Bloque si |
|-----|-------------|-------------------------|-----------|
| G1 Build et tests | `contents: read` | Maven Wrapper (SHA-256), Node 22 | Test ou compilation en échec |
| G2 Secrets | `contents: read` | Gitleaks 8.30.1 | Tout secret dans l'historique de la branche |
| G3 SAST | `contents: read` | Semgrep 1.190.0 | Résultat ERROR |
| G4 Dépendances | `contents: read` | Syft 1.58.0, Trivy 0.77.0 | CVE CRITICAL corrigeable |
| G5 Image | `contents: read` | Trivy 0.77.0, Syft | Misconfiguration HIGH/CRITICAL, CVE OS CRITICAL corrigeable |
| G6 Provenance | `contents: read`, `id-token: write`, `attestations: write` | `actions/attest-build-provenance`, `actions/attest`, `gh` | Vérification impossible ou copie modifiée acceptée |

Les mêmes contrôles s'exécutent en local avec
[`scripts/security-scans.sh`](../scripts/security-scans.sh) (`all`), et la politique de
blocage est implémentée dans [`scripts/security_gate.py`](../scripts/security_gate.py).
Les noms des jobs (`G1 · Build et tests`, etc.) sont ceux à déclarer comme *status checks
requis* dans la règle de protection de `main`.
