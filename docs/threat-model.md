# Modélisation des menaces de la chaîne d'approvisionnement logicielle

**Projet :** Ticket Desk (`task-api`) · Module Sécurité des applications, ENSET Mohammedia
**Partie 2 :** Analyse des menaces · **Méthode :** STRIDE · **Référence :** OWASP A03:2025 – Software Supply Chain Failures, SLSA v1.0
**Version :** 1.0 (29/12/2026), état du dépôt au commit `425f400`

---

## 0. Périmètre, méthode et hypothèses

### Périmètre

L'analyse porte sur la **chaîne de production et de livraison** de l'application, et non sur
l'application en exécution. Les huit composants imposés par le sujet sont couverts :

| # | Composant | Réalisation dans le projet |
|---|-----------|----------------------------|
| C1 | Dépôt Git | `github.com/ZAKARIA-ELOMARI/task-api`, public (temporairement, le temps du projet), branche `main` |
| C2 | Code source | Backend Java 21 / Spring Boot 4.1.3, frontend React 18 / Vite 6 |
| C3 | Dépendances logicielles | `pom.xml` (parent Spring Boot), `frontend/package-lock.json`, Maven Wrapper |
| C4 | Pipeline CI/CD | GitHub Actions (`.github/workflows/`, à créer en Partie 3) |
| C5 | Secrets et identifiants | `GITHUB_TOKEN`, jeton OIDC, GitHub Secrets, `APP_ADMIN_PASSWORD` |
| C6 | Environnement de construction | Runners hébergés par GitHub, images `maven`, `node` |
| C7 | Image Docker | `Dockerfile` (multi-étapes) et `Dockerfile.initial` (référence) |
| C8 | Artefact final | `task-api.jar`, image Docker, SBOM, attestation de provenance |

**Hors périmètre :** l'infrastructure de production (l'application n'est pas déployée
publiquement, conformément aux consignes), Kubernetes et les microservices.

### Méthode

1. Modéliser le flux de développement et de livraison (§1).
2. Recenser les actifs à protéger (§2).
3. Placer les frontières de confiance (§3) et en déduire les surfaces d'attaque (§4).
4. Appliquer **STRIDE** à chaque composant qui traverse une frontière (§5) :

   | Lettre | Catégorie | Propriété violée |
   |--------|-----------|------------------|
   | **S** | Spoofing (usurpation) | Authenticité |
   | **T** | Tampering (altération) | Intégrité |
   | **R** | Repudiation (répudiation) | Non-répudiation / traçabilité |
   | **I** | Information disclosure (fuite) | Confidentialité |
   | **D** | Denial of service (déni de service) | Disponibilité |
   | **E** | Elevation of privilege (élévation de privilèges) | Autorisation |

5. Coter chaque menace : **Risque = Probabilité (1–3) × Impact (1–3)**.

   | Score | Niveau | Traitement |
   |-------|--------|------------|
   | 9 | 🔴 Critique | Contrôle bloquant (Security Gate) obligatoire |
   | 6 | 🟠 Élevé | Contrôle automatisé dans le pipeline |
   | 3–4 | 🟡 Moyen | Contrôle ou durcissement planifié |
   | 1–2 | 🟢 Faible | Accepté et documenté |

6. En déduire les contrôles prioritaires (§6).

### Hypothèses de confiance

- La plateforme GitHub (stockage Git, Actions, runners hébergés, Sigstore public) est
  considérée comme fiable. Sa compromission est un risque résiduel (§7).
- Les membres du groupe sont de bonne foi, mais leurs **comptes** et leurs **postes** peuvent
  être compromis.
- Toute entrée venant de l'extérieur de l'organisation est **non fiable** : contributions
  par fork, paquets publics, images publiques, actions du Marketplace.

---

## 1. Processus de développement et de livraison

Le schéma montre la chaîne **cible** : celle obtenue à la fin des Parties 3 à 10.
Les flèches numérotées suivent le cycle de vie d'une modification. Les cadres en
pointillés rouges sont les frontières de confiance (TB).

```mermaid
flowchart LR
    dev([Équipe de développement])
    ext([Contributeur externe<br/>fork du dépôt public])
    ai[Assistant IA<br/>plugins IDE]

    subgraph TB1["TB1 · Poste de développement"]
        ide[IDE + Git local<br/>mvnw · npm · docker]
    end

    subgraph TB2["TB2 · GitHub : dépôt task-api"]
        repo[(Branche main<br/>code · pom.xml · lockfile<br/>Dockerfile · workflows)]
        pr[Pull requests]
        sec[[GitHub Secrets<br/>GITHUB_TOKEN · OIDC]]
    end

    subgraph TB4["TB4 · GitHub Actions : runner éphémère"]
        build[Build Maven + npm<br/>tests JUnit]
        scans[Semgrep · Gitleaks<br/>Trivy SCA/image · Syft]
        gate{Security Gates}
    end

    subgraph TB3["TB3 · Registres publics : hors organisation"]
        mvn[Maven Central]
        npmr[npm registry]
        hub[Docker Hub]
        mkt[GitHub Marketplace<br/>actions tierces]
    end

    subgraph TB6["TB6 · Stockage des artefacts"]
        art[(Artefacts du run<br/>JAR · SBOM · rapports)]
        ghcr[(GHCR<br/>image Docker)]
        att[(Attestations<br/>Sigstore / Rekor)]
    end

    run([Consommateur<br/>java -jar · docker run])

    dev -->|"1 · écrit le code"| ide
    ai -.->|"code généré non vérifié"| ide
    ide -->|"2 · push / PR (authentifié)"| repo
    ext -.->|"2b · PR non fiable (TB5)"| pr
    pr --> repo
    repo -->|"3 · événement push / pull_request"| build
    sec -.->|"jetons à portée minimale"| build
    mvn -->|"4 · dépendances, plugins"| build
    npmr -->|"4"| build
    hub -->|"4 · images de base"| build
    mkt -->|"4 · actions"| build
    build -->|"5 · analyses"| scans
    scans --> gate
    gate -->|"6 · publication si gates OK (TB6)"| art
    gate -->|"6"| ghcr
    gate -->|"6 · provenance signée"| att
    art -->|"7 · vérification puis exécution (TB7)"| run
    ghcr -->|"7"| run
    att -.->|"gh attestation verify"| run

    style TB1 fill:#fff5f5,stroke:#d33,stroke-dasharray:5 5
    style TB2 fill:#f5f8ff,stroke:#d33,stroke-dasharray:5 5
    style TB3 fill:#fff0f0,stroke:#d33,stroke-dasharray:5 5
    style TB4 fill:#f4fbf4,stroke:#d33,stroke-dasharray:5 5
    style TB6 fill:#fbf8ef,stroke:#d33,stroke-dasharray:5 5
```

Version image (pour le rapport) : [`img/supply-chain-flow.png`](img/supply-chain-flow.png).

| Étape | Description | Composants |
|-------|-------------|-----------|
| 1 | Écriture du code, éventuellement assistée par un outil d'IA | C2 |
| 2 | Push ou pull request vers GitHub. Les forks externes ouvrent des PR non fiables | C1 |
| 3 | GitHub déclenche le workflow sur `push` et `pull_request` | C4 |
| 4 | Le runner télécharge Maven, les dépendances Maven et npm, les images de base et les actions tierces | C3, C6 |
| 5 | Compilation, tests, SAST, détection de secrets, SCA, scan d'image, génération du SBOM | C4, C6 |
| 6 | Si les Security Gates passent : publication du JAR, de l'image, du SBOM et de l'attestation | C7, C8 |
| 7 | Le consommateur vérifie la provenance puis exécute l'artefact | C8 |

> **État actuel (avant les Parties 3 à 10) :** les étapes 1, 2 et 7 existent déjà. Le build
> et les tests ne sont lancés qu'à la main, sur le poste du développeur. Les étapes 3 à 6
> n'existent pas encore : il n'y a ni pipeline, ni scan, ni attestation.

---

## 2. Actifs sensibles

| ID | Actif | Emplacement | Propriété critique | Conséquence d'une compromission |
|----|-------|-------------|--------------------|---------------------------------|
| A1 | Code source (branche `main`) | GitHub | Intégrité | Porte dérobée livrée à tous les utilisateurs |
| A2 | Historique Git | GitHub, clones locaux | Confidentialité, intégrité | Secrets passés exposés, traçabilité perdue |
| A3 | Définitions de workflows | `.github/workflows/*.yml` | Intégrité | Contrôle total du pipeline et de ses jetons |
| A4 | Manifestes de dépendances | `pom.xml`, `package-lock.json`, `maven-wrapper.properties` | Intégrité | Code tiers malveillant intégré au build |
| A5 | Recettes de conteneur | `Dockerfile`, `.dockerignore`, images de base | Intégrité | Image piégée ou trop permissive |
| A6 | Secrets CI/CD | GitHub Secrets, `GITHUB_TOKEN`, jeton OIDC | Confidentialité | Écriture sur le dépôt, publication d'artefacts frauduleux |
| A7 | Secrets applicatifs | Variables `APP_ADMIN_EMAIL` / `APP_ADMIN_PASSWORD` | Confidentialité | Prise de contrôle du compte administrateur |
| A8 | Artefact JAR | Artefacts GitHub Actions | Intégrité, authenticité | Exécution d'un binaire substitué |
| A9 | Image Docker | GHCR, Docker local | Intégrité, authenticité | Conteneur malveillant exécuté |
| A10 | SBOM et rapports de sécurité | Artefacts du pipeline | Intégrité | Décisions prises sur un inventaire faux |
| A11 | Attestations de provenance | Sigstore, API GitHub | Intégrité, authenticité | Faux sentiment de confiance |
| A12 | Comptes GitHub des membres | GitHub | Authenticité | Toutes les menaces ci-dessus deviennent possibles |

---

## 3. Frontières de confiance

Une frontière de confiance sépare deux zones dont le **niveau de confiance** ou les
**privilèges** diffèrent. Chaque donnée qui la traverse doit être authentifiée ou vérifiée.

| ID | Frontière | Ce qui la traverse | Vérification attendue |
|----|-----------|--------------------|-----------------------|
| **TB1** | Poste du développeur → GitHub | Commits, tags | Authentification forte (2FA, clé SSH), commits signés, protection de branche |
| **TB2** | Assistant IA / plugins IDE → poste | Code et noms de dépendances générés | Revue humaine, SAST, vérification que les paquets existent |
| **TB3** | Registres publics → organisation | Dépendances Maven/npm, Maven, images de base, actions | Versions figées, lockfile, checksums, digest `@sha256`, SHA de commit, SCA |
| **TB4** | Dépôt → runner CI | Code à construire, définition du workflow | Permissions minimales, runner éphémère, déclencheurs maîtrisés |
| **TB5** | Contribution non fiable (fork) → contexte privilégié | Code d'une PR externe | Pas de secrets ni de jeton en écriture sur `pull_request`, pas de `pull_request_target` qui exécute le code de la PR, approbation manuelle des workflows de forks |
| **TB6** | Runner → stockage des artefacts | JAR, image, SBOM, attestations | Gates réussis, attestation signée (OIDC → Sigstore), digest enregistré |
| **TB7** | Stockage → consommateur | Artefact téléchargé ou image tirée | `gh attestation verify` ou `cosign verify` avant exécution, tirage par digest |

> **Lien avec le schéma de référence :** TB1 → TB1, TB2 → TB11, TB3 → TB3, TB4 → TB4,
> TB6 → TB6, TB7 → TB7. Les frontières TB5/TB8/TB9/TB12 du schéma de référence (GitOps,
> comptes AWS, accès utilisateurs, accès opérateurs) n'ont pas d'équivalent ici, car il
> n'y a pas de déploiement en production. TB5 désigne ici les contributions par fork,
> une frontière propre au dépôt **public**.

---

## 4. Surfaces d'attaque

| ID | Surface | Point d'entrée | Attaquant type | TB | Constat actuel |
|----|---------|----------------|----------------|----|----------------|
| SA1 | Comptes GitHub des membres | Hameçonnage, PAT volé, session de navigateur | Externe | TB1 | 2 contributeurs, commits non signés (`%G? = N`) |
| SA2 | Branche `main` | `git push` direct | Membre ou compte compromis | TB1 | ❌ `main` **non protégée** (API GitHub : `protected: false`) |
| SA3 | Pull requests | PR depuis un fork | N'importe qui (dépôt **public**) | TB5 | Pas encore de workflow, donc pas encore exposé |
| SA4 | Fichiers de workflow | Modification de `.github/workflows/` dans une PR | Membre ou contributeur | TB4/TB5 | À protéger dès la Partie 3 (CODEOWNERS) |
| SA5 | Actions tierces | Tag mutable (`@v4`) réécrit par un attaquant | Mainteneur compromis | TB3 | À figer par SHA en Partie 3 |
| SA6 | Dépendances Maven | Résolution depuis Maven Central, dépendances transitives | Mainteneur compromis, CVE connue | TB3 | Versions gérées par le BOM Spring Boot, sans vérification de checksum imposée |
| SA7 | Dépendances npm | Registre npm, scripts `postinstall` | Typosquatting, paquet compromis | TB3 | ✅ `package-lock.json` (hash `integrity`) et `npm ci`, mais plages `^` dans `package.json` |
| SA8 | Outil de build | Maven Wrapper (`mvnw`) téléchargé à la volée | Miroir ou réseau compromis | TB3 | ❌ `distributionSha256Sum` absent de `maven-wrapper.properties` |
| SA9 | Images de base | `FROM node:22-alpine`, `maven:3.9-…`, `eclipse-temurin:21-jre-alpine` | Tag réécrit, CVE système | TB3 | ❌ tags mutables, pas de digest |
| SA10 | Secrets | Code, `application.properties`, `requests.http`, historique, logs CI | Toute personne qui lit le dépôt public | TB1/TB4 | ✅ pas de secret en dur, admin configuré par variable d'environnement. Pas encore de scan |
| SA11 | Cache et artefacts CI | `actions/cache`, `upload-artifact` | Workflow de moindre confiance | TB4/TB6 | À configurer en Partie 3 |
| SA12 | Artefacts publiés | JAR ou image téléchargés | Attaquant en position intermédiaire, registre compromis | TB7 | ❌ aucune signature ni provenance |
| SA13 | Code généré par IA | Suggestions de code et de dépendances | Paquet « halluciné » enregistré par un attaquant (slopsquatting) | TB2 | Revue humaine uniquement |

---

## 5. Matrice des menaces (STRIDE)

P = probabilité, I = impact, R = P × I. La colonne **Partie** indique où le contrôle est
mis en œuvre dans le projet.

| ID | Composant | STRIDE | Menace | Scénario concret | P | I | R | Contrôles | Partie |
|----|-----------|--------|--------|------------------|---|---|---|-----------|--------|
| **T01** | C1 Dépôt | **S** | Usurpation d'identité d'un contributeur | Un compte compromis, ou un `git config user.email` usurpé, publie des commits au nom d'un membre | 2 | 3 | 🟠 6 | 2FA obligatoire, commits signés exigés, revue obligatoire | P3 |
| **T02** | C1 Dépôt | **T** | Modification non autorisée du code source | Push direct sur `main`, non protégée, sans revue ni tests | 3 | 3 | 🔴 9 | Protection de branche : PR + 1 revue, status checks requis, pas de force-push | P3 |
| **T03** | C2 Code | **T** | Introduction d'un défaut de sécurité | Injection SQL, désactivation de CSRF, désérialisation… ajoutée par erreur ou par une IA | 2 | 2 | 🟡 4 | SAST Semgrep bloquant sur ERROR, revue de code | P4, P10 |
| **T04** | C5 Secrets | **I** | Fuite de secret dans le code ou l'historique | `APP_ADMIN_PASSWORD` ou une clé API commités puis poussés sur le dépôt **public** | 3 | 3 | 🔴 9 | Gitleaks bloquant (historique complet + PR), push protection GitHub, variables d'environnement, rotation | P5, P10 |
| **T05** | C3 Dépendances | **T** | Dépendance comportant une vulnérabilité connue | CVE critique dans Tomcat, Spring ou une dépendance transitive | 3 | 2 | 🟠 6 | Trivy SCA, priorisation CVSS + EPSS + CISA KEV, mise à jour, Dependabot | P6, P10 |
| **T06** | C3 Dépendances | **T / E** | Dépendance malveillante | Paquet npm compromis (ver « Shai-Hulud », 2025), typosquatting, paquet halluciné par une IA | 2 | 3 | 🟠 6 | `npm ci` + lockfile, revue de tout ajout, SBOM, scan Trivy, pas de scripts d'installation inutiles | P6, P7 |
| **T07** | C6 Build | **T** | Outil de build altéré | `mvnw` télécharge une distribution Maven modifiée, faute de `distributionSha256Sum` (cf. porte dérobée xz-utils, CVE-2024-3094) | 1 | 3 | 🟡 3 | Ajouter `distributionSha256Sum`, ou utiliser le Maven préinstallé par `setup-java` | P3 |
| **T08** | C4 Pipeline | **T / E** | Modification du pipeline (Poisoned Pipeline Execution) | Une PR modifie `ci.yml` pour exfiltrer des secrets ou publier une image piégée | 2 | 3 | 🟠 6 | CODEOWNERS sur `.github/`, revue obligatoire, pas de `pull_request_target`, approbation des workflows de forks | P3 |
| **T09** | C5 Secrets | **E** | Jeton CI trop privilégié | `GITHUB_TOKEN` avec `contents: write` utilisé par une étape compromise pour pousser du code | 2 | 3 | 🟠 6 | `permissions: contents: read` par défaut, droits accordés job par job (`id-token`, `attestations`, `packages`) | P3 |
| **T10** | C4 Pipeline | **T** | Action tierce compromise | Un tag d'action réécrit vers du code malveillant (cas réel : `tj-actions/changed-files`, CVE-2025-30066, mars 2025) | 2 | 3 | 🟠 6 | Actions figées par **SHA complet**, éditeurs vérifiés uniquement, mise à jour via Dependabot | P3 |
| **T11** | C5 Secrets | **I** | Fuite de secrets CI | Secret affiché dans les logs, transmis à une PR de fork, ou exfiltré (cas réel : Codecov, 2021) | 2 | 3 | 🟠 6 | Pas de secrets sur `pull_request` de forks, OIDC à courte durée plutôt que des secrets permanents, masquage | P3, P5 |
| **T12** | C6 Build | **T** | Environnement de build contaminé | Cache `actions/cache` empoisonné par un workflow de moindre confiance | 1 | 3 | 🟡 3 | Runners hébergés éphémères, clé de cache = hash du lockfile, pas de cache partagé avec les PR | P3 |
| **T13** | C7 Image | **T** | Composant non fiable dans l'image | Image de base au tag mutable remplacée, ou porteuse de CVE système (OpenSSL, musl…) | 2 | 2 | 🟡 4 | Images officielles figées par digest `@sha256`, scan Trivy de l'image, reconstruction régulière | P8, P10 |
| **T14** | C7 Image | **E / I** | Configuration dangereuse du conteneur | `Dockerfile.initial` : exécution en root, JDK + Maven + sources dans l'image finale, `COPY . .` | 3 | 2 | 🟠 6 | Build multi-étapes, image JRE minimale, utilisateur non-root, `.dockerignore`, Trivy config | P8 |
| **T15** | C8 Artefact | **T / S** | Substitution d'un artefact | Un JAR ou une image modifié(e) après le build, dans le stockage ou en transit | 2 | 3 | 🟠 6 | Attestation de provenance (GitHub Artifact Attestations / Sigstore), vérification avant exécution, tirage par digest | P9, P10 |
| **T16** | C8 Artefact | **R** | Absence de vérification de provenance | Impossible de prouver quel commit, quel workflow et quel compte ont produit l'artefact | 3 | 2 | 🟠 6 | Provenance SLSA signée, SBOM attaché, logs CI conservés | P7, P9 |
| **T17** | C4 Pipeline | **D / E** | Contournement des contrôles | Un gate désactivé, ou un merge malgré un échec, livre un artefact non contrôlé | 2 | 2 | 🟡 4 | Gates bloquants requis par la protection de branche, exceptions documentées, justifiées et datées | P10 |
| **T18** | C3 Dépendances | **D** | Indisponibilité d'un registre public | Maven Central, npm ou Docker Hub indisponible ou limité en débit : build impossible | 1 | 1 | 🟢 1 | Risque accepté (projet pédagogique). Cache de dépendances, miroir en contexte professionnel | — |

### Couverture des menaces imposées par le sujet

| Menace demandée (§4.1 du sujet) | Menaces correspondantes |
|---------------------------------|-------------------------|
| Modification non autorisée du code source | T01, T02, T03 |
| Introduction de dépendances malveillantes ou vulnérables | T05, T06 |
| Fuite de secrets CI/CD | T04, T09, T11 |
| Modification du pipeline | T08, T17 |
| Utilisation de composants non fiables | T07, T10, T13 |
| Substitution d'un artefact | T15 |
| Absence de vérification de provenance | T16 |

### Synthèse des risques

| Niveau | Menaces |
|--------|---------|
| 🔴 Critique (9) | T02, T04 |
| 🟠 Élevé (6) | T01, T05, T06, T08, T09, T10, T11, T14, T15, T16 |
| 🟡 Moyen (3–4) | T03, T07, T12, T13, T17 |
| 🟢 Faible (1–2) | T18 |

---

## 6. Contrôles de sécurité prioritaires

Les contrôles sont classés par réduction de risque. La colonne **Gate** indique si le
contrôle bloque le pipeline (Partie 10).

| Priorité | Contrôle | Menaces traitées | Outil / mécanisme | Partie | Gate | État |
|----------|----------|------------------|-------------------|--------|------|------|
| **P1** | Protéger `main` : PR obligatoire, 1 revue, status checks requis, pas de force-push | T01, T02, T08, T17 | Branch protection / rulesets GitHub | P3 | — | ⚠️ Manuel (propriétaire du dépôt) ; CODEOWNERS ✅ |
| **P1** | Détecter les secrets dans le code et tout l'historique | T04, T11 | Gitleaks (CI + local), push protection GitHub | P5 | ✅ Bloquant | ✅ G2 (push protection : manuel) |
| **P1** | Durcir le workflow : `permissions` minimales, actions figées par SHA, pas de `pull_request_target`, CODEOWNERS sur `.github/` | T08, T09, T10, T11 | GitHub Actions | P3 | — | ✅ Fait ([ci-cd-pipeline.md](ci-cd-pipeline.md)) |
| **P2** | Analyser les dépendances et prioriser les CVE (CVSS, EPSS, KEV) | T05, T06 | Syft + Trivy `sbom`/`fs`, EPSS/KEV | P6 | ✅ Bloquant sur CRITICAL corrigeable | ✅ G4 ([sca-dependances.md](sca-dependances.md)) |
| **P2** | Analyse statique du code | T03 | Semgrep (+ 6 règles maison testées) | P4 | ✅ Bloquant sur ERROR | ✅ G3 |
| **P2** | Signer et vérifier la provenance des artefacts | T15, T16 | GitHub Artifact Attestations, `gh attestation verify`, Cosign en secours | P9 | ✅ Pas de publication sans attestation | ✅ G6 (+ test négatif) |
| **P2** | Durcir le Dockerfile | T13, T14 | Multi-étapes, non-root, `.dockerignore`, JAR `0444` | P8 | — | ✅ Fait |
| **P3** | Figer les images de base par digest et scanner l'image | T13 | `FROM …@sha256:…`, Trivy `image` + `config` | P8 | ✅ Bloquant (misconfig HIGH/CRITICAL, CVE CRITICAL corrigeable) | ✅ G5 |
| **P3** | Générer et archiver un SBOM CycloneDX | T06, T16 | Syft | P7 | — | ✅ SBOM du JAR et de l'image, SBOM attesté |
| **P3** | Vérifier l'intégrité de l'outil de build | T07 | `distributionSha256Sum` dans `maven-wrapper.properties` | P3 | — | ✅ Fait |
| **P3** | Isoler le cache CI | T12 | Clé de cache liée au lockfile | P3 | — | ✅ Fait |
| **P3** | Tests automatisés obligatoires | T03, T17 | JUnit (`mvn verify`) | P1, P3 | ✅ Bloquant | ✅ 8 tests, exécutés en CI |

### Politique de Security Gates retenue (mise en œuvre en Partie 10)

Le sujet impose au moins deux gates. Six sont en place dans [`ci.yml`](../.github/workflows/ci.yml) :

1. **G1 Build et tests** : tout test JUnit en échec bloque le pipeline.
2. **G2 Secrets** : toute découverte Gitleaks dans l'historique de la branche bloque.
3. **G3 SAST** : tout résultat Semgrep de sévérité `ERROR` bloque.
4. **G4 Dépendances** : toute CVE `CRITICAL` **corrigeable** du JAR ou du frontend bloque.
   Les exceptions vont dans `.trivyignore.yaml`, avec une justification et une date
   d'expiration.
5. **G5 Image** : toute misconfiguration HIGH/CRITICAL du Dockerfile, ou toute CVE système
   CRITICAL corrigeable, bloque.
6. **G6 Provenance** : aucun artefact n'est publié sans attestation vérifiée. Le test négatif
   sur une copie modifiée fait partie du gate.

---

## 7. Risques résiduels et limites

- **Compromission de GitHub** (plateforme, runners hébergés, Sigstore) : hors de notre
  contrôle, acceptée comme hypothèse de confiance.
- **Membre malveillant disposant des droits d'administration** : il peut désactiver la
  protection de branche. Atténuation : au moins deux administrateurs, journal d'audit
  GitHub.
- **Faux négatifs des outils** : Semgrep, Gitleaks et Trivy ne détectent que des motifs
  connus. Une attaque de type zero-day ou une porte dérobée subtile (cf. xz-utils) peuvent
  passer. La revue humaine reste nécessaire.
- **Une attestation valide ne garantit pas l'absence de vulnérabilité** : elle prouve
  seulement *qui* a construit *quoi* et *comment* (§11 du sujet).
- **Dépôt public** : toute fuite est immédiatement mondiale. Un secret poussé, même
  supprimé ensuite, doit être considéré comme compromis et **révoqué**.
- **Visibilité temporaire et plan GitHub** : le dépôt n'est public que pour la durée du
  projet. Les Artifact Attestations sont disponibles sur les dépôts publics, mais pas sur
  un dépôt privé sans GitHub Enterprise Cloud. Après un retour en privé, il faudrait
  passer à Cosign (§11.2 du sujet). Les secrets exposés pendant la phase publique
  restent compromis même après le passage en privé.
