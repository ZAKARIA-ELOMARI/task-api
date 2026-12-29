# Rapport technique : DevSecOps et sécurisation de la chaîne d'approvisionnement logicielle

**Module :** Sécurité des applications · ENSET Mohammedia · Projet de module n° 2
**Application :** Ticket Desk (`task-api`) · **Dépôt :** <https://github.com/ZAKARIA-ELOMARI/task-api>
**Équipe :** ZAKARIA-ELOMARI, Hamza-Elbk · **Date :** 29/12/2026
**Référence :** OWASP A03:2025 – Software Supply Chain Failures · SLSA v1.0 · STRIDE

> Les sections renvoient à des documents détaillés du dépôt et à des **preuves vérifiables** :
> runs GitHub Actions publics, rapports d'outils dans [`docs/evidence/`](evidence/), commits.
> Chaque chiffre de ce rapport peut être reproduit avec `scripts/security-scans.sh all`.

## Sommaire

1. [Présentation du projet](#1-présentation-du-projet)
2. [Architecture de l'application](#2-architecture-de-lapplication)
3. [Architecture du pipeline CI/CD](#3-architecture-du-pipeline-cicd)
4. [Modélisation des menaces](#4-modélisation-des-menaces)
5. [Méthodologie de sécurité](#5-méthodologie-de-sécurité)
6. [Analyse statique du code](#6-analyse-statique-du-code-sast--semgrep)
7. [Analyse des secrets](#7-analyse-des-secrets--gitleaks)
8. [Analyse des dépendances](#8-analyse-des-dépendances-sca--trivy)
9. [Analyse des images Docker](#9-analyse-des-images-docker)
10. [Génération et analyse du SBOM](#10-génération-et-analyse-du-sbom)
11. [Vérification de provenance](#11-vérification-de-provenance)
12. [Politique de sécurité du pipeline](#12-politique-de-sécurité-du-pipeline-security-gates)
13. [Scénarios expérimentaux](#13-scénarios-expérimentaux)
14. [Corrections appliquées](#14-corrections-appliquées)
15. [Résultats avant et après](#15-résultats-avant-et-après)
16. [Limites et risques résiduels](#16-limites-et-risques-résiduels)
17. [Conclusion](#17-conclusion)
- [Annexe A : correspondance avec les exigences et livrables](#annexe-a--correspondance-avec-les-exigences-et-les-livrables)
- [Annexe B : reproduire les résultats](#annexe-b--reproduire-les-résultats)

---

## 1. Présentation du projet

Une application peut être compromise sans qu'aucune ligne de son code ne soit fautive : par
une dépendance vulnérable, un secret publié, une action CI piégée, une image de base non
fiable ou un artefact substitué. Le projet consiste à prendre une application simple et à
**sécuriser toute sa chaîne de production**, du poste du développeur jusqu'à l'artefact
livré.

**Objectifs atteints :**

| # | Objectif du sujet | Réalisation |
|---|-------------------|-------------|
| 1 | Application minimale fonctionnelle | API REST Spring Boot + interface React, CRUD complet, 8 tests d'intégration |
| 2 | Pipeline CI/CD | GitHub Actions, 7 jobs, déclenché sur `push`, `pull_request` et manuellement |
| 3 | Analyse statique | Semgrep : 6 règlesets publics + 6 règles propres au projet, testées unitairement |
| 4 | Détection de secrets | Gitleaks sur l'historique Git, règle propre au projet, valeurs masquées |
| 5 | Dépendances vulnérables | Trivy sur le SBOM du JAR et le lockfile npm, priorisation CVSS/EPSS/KEV |
| 6 | Sécurité des images | Trivy (configuration + paquets système), Dockerfile durci |
| 7 | Inventaire des composants | SBOM CycloneDX 1.7 (Syft) du JAR et de l'image, attesté |
| 8 | Sécuriser le pipeline | Moindre privilège, actions figées par SHA, audit zizmor : 11 → 0 constat |
| 9 | Intégrité et provenance | Attestation SLSA (Sigstore) vérifiée automatiquement, test d'un artefact modifié |
| 10 | Décisions automatiques | 6 Security Gates bloquants, avec un mécanisme d'exception encadré |

**Périmètre :** pas de déploiement public, pas de Kubernetes ni de microservices, conformément
au sujet. Toutes les expérimentations utilisent des secrets **fictifs** et des branches de
laboratoire `lab/*`, jamais fusionnées.

---

## 2. Architecture de l'application

```mermaid
flowchart LR
    nav([Navigateur]) -->|HTTPS en production<br/>cookie de session HttpOnly + jeton CSRF| spa[Interface React 18<br/>servie par Spring Boot]
    spa -->|/api/*| sec[Spring Security<br/>session, CSRF, CSP, rôles]
    sec --> ctl[Contrôleurs REST<br/>AuthController, TicketController]
    ctl --> svc[Services<br/>règles d'autorisation métier]
    svc --> repo[Spring Data JPA]
    repo --> db[(H2 en mémoire)]
    boot[AdminBootstrap<br/>APP_ADMIN_EMAIL / APP_ADMIN_PASSWORD] -.->|au démarrage| repo
```

| Élément | Choix |
|---------|-------|
| Langage / framework | Java 21, Spring Boot **4.1.4** (Tomcat 11.0.30), Maven (wrapper vérifié par SHA-256) |
| Données | H2 en mémoire (`create-drop`), entités `User` (rôles `ADMIN`, `TECHNICIAN`) et `Ticket` |
| Interface | React 18 + Vite 6, intégrée au JAR (`resources/static`) |
| Conteneur | Dockerfile multi-étapes durci ([§9](#9-analyse-des-images-docker)) |
| Tests | 8 tests d'intégration MockMvc (authentification, CSRF, autorisations, CRUD) |

**API REST :**

| Méthode | Route | Accès |
|---------|-------|-------|
| POST | `/api/auth/signup`, `/api/auth/login` | Public (CSRF requis) |
| POST / GET | `/api/auth/logout`, `/api/auth/me` | Authentifié |
| GET / POST | `/api/tickets` | Authentifié (liste filtrée par rôle) |
| GET / PUT / DELETE | `/api/tickets/{id}` | Créateur, technicien assigné ou admin. DELETE : créateur ou admin |
| GET | `/api/technicians` | Admin |

**Sécurité applicative intégrée :**
- mots de passe hachés en PBKDF2 ;
- session avec cookie `HttpOnly` / `SameSite=Lax` et protection CSRF ;
- en-têtes CSP et `X-Frame-Options: DENY` ;
- une inscription publique ne crée que des techniciens, et aucun compte administrateur
  n'existe par défaut ;
- un utilisateur qui n'a pas accès à un ticket reçoit `404` (pas de divulgation de son
  existence).

---

## 3. Architecture du pipeline CI/CD

Détails et durcissement : [`ci-cd-pipeline.md`](ci-cd-pipeline.md) · Workflow :
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)

```mermaid
flowchart LR
    ev([push main / lab/**<br/>pull_request → main<br/>manuel]) --> G1 & G2 & G3 & G5
    G1[G1 · Build et tests<br/>npm ci, mvnw verify,<br/>JAR + SHA-256] --> G4[G4 · Dépendances et SBOM<br/>Syft CycloneDX,<br/>Trivy SBOM + npm]
    G2[G2 · Secrets<br/>Gitleaks, historique]
    G3[G3 · SAST<br/>Semgrep]
    G5[G5 · Image Docker<br/>Trivy config + image,<br/>SBOM image]
    G1 & G2 & G3 & G4 & G5 --> G6{{G6 · Provenance<br/>main uniquement}}
    G6 --> att[(Attestations SLSA + SBOM<br/>Sigstore / GitHub)]
    G6 --> rel[(Livraison vérifiée<br/>task-api-release)]
```

| Job | Rôle | Permissions du `GITHUB_TOKEN` |
|-----|------|-------------------------------|
| G1 · Build et tests | Frontend, `./mvnw verify` (8 tests), arbre des dépendances, JAR + empreinte | `contents: read` |
| G2 · Secrets | Gitleaks sur l'historique de la branche | `contents: read` |
| G3 · SAST | Semgrep (publics + projet) | `contents: read` |
| G4 · Dépendances | SBOM Syft du JAR, Trivy, priorisation EPSS/KEV | `contents: read` |
| G5 · Image Docker | Trivy config, build, Trivy image (OS), SBOM image | `contents: read` |
| G6 · Provenance | Attestations, vérification, test négatif, livraison | `contents: read`, `id-token: write`, `attestations: write` |

**Outils, tous figés par version et empreinte :**

| Outil | Version | Référence figée |
|-------|---------|-----------------|
| Semgrep | 1.190.0 | `semgrep/semgrep@sha256:7addb2e7…` |
| Gitleaks | 8.30.1 | `ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0…` |
| Trivy | 0.77.0 | `aquasec/trivy@sha256:6c905f47…` |
| Syft | 1.58.0 | `anchore/syft@sha256:1be4f32a…` |
| Actions GitHub | checkout v7.0.1, setup-java v6.3.0, setup-node v7.2.0, upload/download-artifact v7.0.2/v8.0.2, attest-build-provenance v4.2.2, attest v4.2.2 | SHA de commit complet, vérifié par `git ls-remote` |

**Choix d'architecture :**
- **Un script commun** pour la CI et le poste local : [`scripts/security-scans.sh`](../scripts/security-scans.sh)
  lance les mêmes images avec les mêmes options. Les gates sont décidés par
  [`scripts/security_gate.py`](../scripts/security_gate.py) (résumé, annotations, code retour).
- **Les outils tournent dans des conteneurs non-root, sans socket Docker.** L'image est passée
  à Trivy et Syft sous forme d'archive `docker save` : un outil compromis ne peut pas piloter
  le démon Docker du runner.
- **G6 n'atteste que ce qui a franchi tous les gates**, et uniquement sur `main`. Les PR et
  les branches de laboratoire n'obtiennent jamais de provenance.

---

## 4. Modélisation des menaces

Document complet : [`threat-model.md`](threat-model.md), avec le diagramme des flux, 12 actifs,
7 frontières de confiance, 13 surfaces d'attaque et une matrice STRIDE de 18 menaces.

**Méthode :** STRIDE appliqué à chaque composant qui traverse une frontière de confiance
(poste → GitHub → runner → registres publics → stockage d'artefacts → consommateur).
Le risque est coté *probabilité × impact* (1 à 3 chacun).

**État des menaces à la fin du projet :**

| Niveau initial | Menaces | Contrôle mis en place | État |
|----------------|---------|-----------------------|------|
| 🔴 9 | T02 modification non autorisée du code | Protection de branche + CODEOWNERS | ⚠️ CODEOWNERS livré ; la règle de branche est à activer par le propriétaire ([§16](#16-limites-et-risques-résiduels)) |
| 🔴 9 | T04 fuite de secret | G2 Gitleaks + règle projet + exceptions par empreinte | ✅ |
| 🟠 6 | T05 / T06 dépendance vulnérable ou malveillante | G4 (SBOM + Trivy), `npm ci --ignore-scripts`, Dependabot avec délai de 7 j | ✅ |
| 🟠 6 | T08 / T09 / T10 / T11 pipeline, jeton, actions, secrets CI | `permissions: {}`, SHA figés, `pull_request` seul, zizmor 0 constat, Semgrep `p/github-actions` | ✅ |
| 🟠 6 | T14 configuration de conteneur | Dockerfile durci, G5 | ✅ |
| 🟠 6 | T15 / T16 substitution, absence de provenance | G6 : attestation SLSA + vérification + test négatif | ✅ |
| 🟠 6 | T01 usurpation de contributeur | Commits signés, 2FA | ⚠️ Configuration personnelle de chaque membre |
| 🟡 3–4 | T03, T07, T12, T13, T17 | G3, wrapper vérifié, cache isolé, digests, gates requis | ✅ (T17 dépend de la protection de branche) |

---

## 5. Méthodologie de sécurité

1. **Shift-left et défense en profondeur.** Chaque frontière de confiance du modèle de
   menaces reçoit au moins un contrôle automatisé. Aucun contrôle unique n'est supposé
   suffisant : par exemple, S2 a montré un faux négatif de Gitleaks.
2. **Cycle appliqué à chaque outil :**
   - **analyse** ;
   - **tri** : vrai positif, faux positif, ou vrai positif non exploitable ;
   - **priorisation** : CVSS, EPSS, KEV, exposition ;
   - **correction** ;
   - **nouvelle analyse** ;
   - **preuve** : run public, rapport archivé.
3. **Décision automatisée, mais explicable.** Un gate ne bloque que sur un critère écrit
   ([§12](#12-politique-de-sécurité-du-pipeline-security-gates)), et chaque blocage produit
   une annotation qui désigne le fichier, la ligne et la règle.
4. **Exceptions limitées.** Une exception est toujours :
   - limitée à une ligne, une empreinte ou un identifiant ;
   - justifiée dans le fichier et dans ce rapport ;
   - relue (CODEOWNERS) ;
   - si possible datée.
5. **Expérimentation isolée.** Chaque défaut volontaire est introduit dans une branche
   `lab/*`, avec un commit « défaut » puis un commit « correction ». Le pipeline est relancé
   à chaque étape.
6. **Reproductibilité.** Les outils sont figés par digest et les commandes sont identiques
   en local et en CI. Les rapports finaux sont archivés dans [`docs/evidence/`](evidence/).

---

## 6. Analyse statique du code (SAST) : Semgrep

**Configuration :**
- **Règlesets publics :** `p/java`, `p/javascript`, `p/react`, `p/dockerfile`,
  `p/owasp-top-ten`, `p/github-actions`.
- **Règles du projet :** [`.semgrep/task-api-rules.yml`](../.semgrep/task-api-rules.yml),
  6 règles de sévérité ERROR.

| Règle | Défaut ciblé | CWE |
|-------|--------------|-----|
| `spring-csrf-protection-disabled` | `csrf(...disable...)` | CWE-352 |
| `sql-built-by-string-concatenation` | SQL/JPQL construit par concaténation, `String.format` ou `formatted` | CWE-89 |
| `api-routes-permit-all` | `requestMatchers("/api/**").permitAll()` | CWE-306 |
| `weak-password-encoder` | `NoOpPasswordEncoder`, MD5, SHA-1… | CWE-916 |
| `secret-default-value-in-config` | `@Value("${..._PASSWORD:valeur}")` | CWE-798 |
| `hardcoded-password-literal` | Constante de mot de passe codée en dur | CWE-798 |

Les règles sont **testées unitairement** :
[`.semgrep/task-api-rules.java`](../.semgrep/task-api-rules.java) contient des cas
`ruleid:` / `ok:`, et `semgrep --test` donne **6/6 tests réussis**.

**Première campagne, sur le code initial :**

| Campagne | Règles | Fichiers | Résultats | Analyse |
|----------|--------|----------|-----------|---------|
| Règlesets ciblés (Java, JS, React, Dockerfile, OWASP) | 172 | 46 | **0** | Le code applicatif était déjà sain : requêtes Spring Data dérivées, CSRF actif, PBKDF2 |
| Règlesets étendus (`p/default`, `p/security-audit`, `p/secrets`, `p/github-actions`, `p/docker`) | — | — | **6** | Tous dans `docs/ci/ci-initial.yml` (2 ERROR : `pull-request-target-code-checkout`, `run-shell-injection` ; 4 WARNING : tags mutables) |
| Règles du projet | 6 | 54 | **1** | `hardcoded-password-literal` sur la constante `PASSWORD` du test |

**Tri des résultats :**
- **6 vrais positifs non exploitables.** `docs/ci/ci-initial.yml` est la version volontairement
  vulnérable du workflow, gardée comme référence pour la Partie 3. Il n'est jamais exécuté
  (il est hors de `.github/workflows/`). Il est exclu dans [`.semgrepignore`](../.semgrepignore),
  avec la justification écrite dans le fichier.
- **1 faux positif.** `PASSWORD = "Secure-test-password-2026"` est le mot de passe fictif d'un
  utilisateur de test, créé dans une base H2 en mémoire. L'exception tient sur **une seule
  ligne** (`// nosemgrep: semgrep.hardcoded-password-literal`) avec un commentaire de
  justification. La règle reste active partout ailleurs, tests compris : le `.semgrepignore`
  du projet n'exclut pas les tests, contrairement à la configuration par défaut de Semgrep.

**Intégration CI :** job G3. Les résultats JSON et SARIF sont archivés, et tout résultat de
sévérité ERROR bloque le pipeline.

**Défaut volontaire (S1) :** une recherche de tickets construite par concaténation SQL est
détectée par **deux règles indépendantes** (la règle publique `formatted-sql-string` et la
règle du projet), ce qui bloque G3. Corrigée par une requête JPQL paramétrée, l'analyse est
de nouveau verte. Détails dans [scénario S1](scenarios.md#s1--injection-sql-sast).

**Limites :** Semgrep Community analyse principalement à l'intérieur d'une fonction. Un flux
de données qui traverse plusieurs classes peut lui échapper. La revue de code reste donc
nécessaire.

---

## 7. Analyse des secrets : Gitleaks

**Configuration :** [`.gitleaks.toml`](../.gitleaks.toml) reprend les règles par défaut de
Gitleaks et ajoute la règle `task-api-admin-password` : `APP_ADMIN_PASSWORD` affecté d'une
valeur littérale de 12 caractères ou plus. Gitleaks est lancé avec `--redact`, et le script
de gate ne reprend jamais la valeur. Les rapports donnent seulement la règle, le fichier, la
ligne, le commit et l'empreinte (livrable « sans divulgation des valeurs »).

**Résultats :**

| Étape | Résultat |
|-------|----------|
| Analyse initiale de l'historique (10 commits) | 0 secret. L'administrateur était déjà configuré par variable d'environnement, sans valeur par défaut |
| Premier run CI des gates | **1 détection, faux positif** : la valeur fictive `admin123456` dans le fichier de tests des règles Semgrep. Exception par **empreinte exacte** (`commit:fichier:règle:ligne`) dans [`.gitleaksignore`](../.gitleaksignore) : une nouvelle occurrence, même identique, serait détectée |
| S2 : `compose.yaml` avec mot de passe administrateur et clé d'API fictifs | Mot de passe **détecté**, G2 bloque. Clé d'API générique **non détectée** : un faux négatif |
| S2 : correctif naïf (nouveau commit qui remplace la valeur) | **Toujours bloqué** : le secret reste dans l'historique |
| S2 : réécriture de l'historique de la branche et push forcé | ✅ |
| Observation pendant les scénarios | Avec `fetch-depth: 0`, Gitleaks lisait `git log --all` : le secret de `lab/s2-secret` faisait échouer **toutes les branches**. Le gate analyse désormais l'historique de la branche (`--log-opts=HEAD`) ; la surveillance de tout le dépôt revient au secret scanning de GitHub |

**Solution de gestion des secrets proposée :**

| Besoin | Solution |
|--------|----------|
| Secret d'exécution (`APP_ADMIN_PASSWORD`) | Variable d'environnement injectée au lancement (`docker run -e`, `compose` avec `${VAR:?}`, fichier `.env` ignoré par Git). En production : un gestionnaire de secrets (HashiCorp Vault, AWS Secrets Manager) avec rotation |
| Secret CI/CD | GitHub **Environments** + secrets à portée d'environnement, avec relecteurs requis. Jamais exposés aux PR de forks |
| Authentification du pipeline auprès de services tiers | **OIDC** (`id-token: write`) : des jetons de quelques minutes plutôt que des secrets permanents. C'est déjà le cas pour Sigstore en G6 |
| Prévention | Push protection et secret scanning de GitHub, plus Gitleaks en hook pre-commit sur les postes (`gitleaks git --staged`), plus G2 en CI |
| Réaction à une fuite | 1) **révoquer ou faire tourner** le secret immédiatement ; 2) purger l'historique (`git filter-repo`) ; 3) contacter le support GitHub pour les commits mis en cache ; 4) lire les journaux d'accès du service concerné |

---

## 8. Analyse des dépendances (SCA) : Trivy

Évaluation détaillée de l'exposition : [`sca-dependances.md`](sca-dependances.md).

**Inventaire :**
- `pom.xml` : **7 dépendances directes** (4 starters Spring Boot, H2, 2 starters de test) et
  **110 transitives**, d'après [`dependency-tree.txt`](evidence/part7/dependency-tree.txt).
- Le JAR livré contient **76 bibliothèques**, les dépendances de test étant exclues.
- Frontend : 4 dépendances directes et 66 paquets verrouillés dans `package-lock.json`.

**Méthode retenue :** analyser le **SBOM du JAR réellement livré**, plutôt que le `pom.xml`.
La première tentative sur `pom.xml` a fait télécharger à Trivy les POM parents depuis Maven
Central, ce qui a déclenché un **blocage temporaire de notre adresse IP** (HTTP 429,
`Retry-After: 1800`). Le SBOM du JAR a deux avantages : il correspond exactement à ce qui est
livré, et il ne dépend pas du réseau.

**Résultat initial (Spring Boot 4.1.3) :**

| CVE | Composant | Sévérité / CVSS | EPSS | KEV | Correctif |
|-----|-----------|-----------------|------|-----|-----------|
| CVE-2026-118028 | `tomcat-embed-core` 11.0.27 (transitive, via `spring-boot-starter-webmvc`) | CRITICAL, 9.1 `AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:N` | 0,52 % (46e centile) | Non | 11.0.29 |

**Priorisation** (barème de [`scripts/prioritize_vulns.py`](../scripts/prioritize_vulns.py)) :
score 9,6, soit **P2**.
- La présence est certaine : Tomcat est le serveur web embarqué.
- L'exposition est faible : la faille touche le `RewriteValve` (règles `[F]`/`[G]`/`[R]`), que
  l'application **ne configure pas**.
- Aucune exploitation n'est connue (absente du KEV).
- La correction est disponible dans une version corrective.

**Décision :** corriger plutôt que créer une exception. Le coût est faible : Spring Boot passe
de **4.1.3 à 4.1.4** (même branche), qui embarque Tomcat 11.0.30. Les 8 tests passent et
toutes les analyses sont vertes.

**Comparaison (S3) :** `log4j-core` 2.14.1, ajouté volontairement, porte Log4Shell
(CVE-2021-44228, CVSS 10, **dans le catalogue KEV**), ce qui le place en **P1**. Pourtant,
l'application ne l'utilise pas (Spring Boot journalise avec Logback). Le composant est donc
présent mais non exploitable, et il est quand même bloqué : la politique refuse tout composant
critique corrigeable, puisqu'un usage futur ou un chargement par réflexion suffirait à
l'exposer.

**Important :** une CVE détectée ne signifie pas que l'application est exploitable. Le
rapport distingue trois niveaux :
1. la **présence** du composant (SBOM) ;
2. son **exposition** (fonctionnalité atteignable, configuration) ;
3. les **conditions d'exploitation** (vecteur CVSS, EPSS, KEV).

---

## 9. Analyse des images Docker

**Risques du `Dockerfile.initial`** :
- image complète Maven + JDK + Ubuntu à l'exécution ;
- utilisateur **root** ;
- `COPY . .`, qui embarque tout le contexte de build ;
- tag mutable `maven:3.9-eclipse-temurin-21` ;
- sources et cache Maven présents dans l'image ;
- pas de `HEALTHCHECK`.

**Mesures appliquées** ([`Dockerfile`](../Dockerfile)) :

| Bonne pratique (§10.2) | Mise en œuvre |
|------------------------|---------------|
| Images maintenues et fiables | Images officielles `node`, `maven`, `eclipse-temurin` |
| Versions précises | `node:22.24.0-alpine3.25@sha256:…`, `maven:3.9.16-eclipse-temurin-21-noble@sha256:…`, `eclipse-temurin:21.0.13.1_2-jre-alpine-3.24@sha256:…`, mises à jour par Dependabot |
| Réduction des composants | Multi-étapes : seul le JRE et le JAR restent dans l'image finale. `.dockerignore` étendu |
| Utilisateur non privilégié | `USER app:app`, shell `/sbin/nologin` |
| Limitation des permissions | JAR propriété de `root`, mode `0444` : l'utilisateur applicatif ne peut pas le modifier (vérifié : `Permission denied`) |
| Absence de secrets | Aucun `ARG`/`ENV` secret. Les secrets sont injectés à l'exécution |
| Correctifs système | `apk upgrade --no-cache` : la dernière image `21-jre-alpine` (20/11/2026) contenait 19 CVE HIGH corrigées depuis dans Alpine 3.24 |
| Supervision | `HEALTHCHECK` (`wget --spider /index.html`) : conteneur `healthy` |

**Résultats Trivy** (même base de vulnérabilités pour les trois images) :

| Image | Base | Taille | Utilisateur | CRITICAL | HIGH | MEDIUM | LOW | Config |
|-------|------|--------|-------------|----------|------|--------|-----|--------|
| `Dockerfile.initial` | Ubuntu 24.04 + Maven + JDK | 1,11 Go | root | 2 | 15 | 519 | 66 | DS-0002 (HIGH, root), DS-0026 (LOW) |
| Durcie v1 (multi-étapes, non-root) | Alpine 3.24.4 + JRE | 406 Mo | app | 1 | 19 | 22 | 13 | DS-0026 |
| **Durcie finale** | Alpine 3.24.4 + JRE, `apk upgrade`, Spring Boot 4.1.4 | 423 Mo | app | **0** | **0** | **0** | **0** | **aucune** |

Preuves : [`docs/evidence/part8/`](evidence/part8/).

**Observations :**
- La v1 a **plus** de HIGH que l'image initiale, alors qu'elle est plus petite. Une image de
  base minimale mais **périmée** reste vulnérable. Le durcissement structurel (multi-étapes,
  non-root) et la fraîcheur des correctifs sont deux leviers distincts.
- L'image initiale embarque `guava`, `commons-io` et `plexus-utils` vulnérables, qui viennent
  de **Maven lui-même** et non de l'application. C'est l'illustration directe de la « réduction
  des composants inutiles ».
- **Compromis :** `apk upgrade` rend la construction moins reproductible (les paquets dépendent
  de la date du build). Ce choix est assumé : le digest de base reste figé, l'image est
  reconstruite à chaque run, et le SBOM de l'image (G5) trace les versions effectivement
  installées.

**Scénario S4 :** supprimer `USER` « pour déboguer » déclenche `DS-0002` (HIGH), ce qui bloque
G5. Rétablir la ligne le débloque.

---

## 10. Génération et analyse du SBOM

| SBOM | Outil / format | Contenu | Usage |
|------|----------------|---------|-------|
| [`sbom-jar.cdx.json`](evidence/part7/sbom-jar.cdx.json) | Syft 1.58.0, **CycloneDX 1.7** | 77 composants : 76 bibliothèques Maven avec `purl` et 75 avec licence, plus le JAR | Analyse des vulnérabilités (G4), **attesté** et lié au JAR en G6 |
| [`sbom-image.cdx.json`](evidence/part7/sbom-image.cdx.json) | Syft, CycloneDX 1.7 | 1 374 composants : 73 paquets `apk`, 78 Maven, 1 221 fichiers, plus l'OS | Inventaire de l'image (G5) |

**Directes ou transitives :** le SBOM de Syft, généré à partir d'un JAR, est **plat** : il
n'a pas de graphe de dépendances. La distinction vient donc de l'arbre Maven (7 directes,
110 transitives). Exemple : `tomcat-embed-core` est transitive, via
`spring-boot-starter-webmvc` puis `spring-boot-starter-tomcat`. On la corrige donc en
montant le starter parent, pas en ajoutant une dépendance directe.

**Analyse de vulnérabilités du SBOM :**
- `trivy sbom` sur le SBOM du JAR retrouve exactement la CVE Tomcat, comme le scan direct.
- **Limite mesurée :** sur l'image, l'analyse via SBOM ne trouve que **5 HIGH système contre
  19** pour le scan direct. Trivy n'associe pas les sous-paquets Alpine (`busybox-binsh`,
  `ssl_client`…) à leur paquet d'origine à partir du SBOM de Syft. Le pipeline scanne donc
  l'image directement (`trivy image --pkg-types os`) et réserve le SBOM aux bibliothèques.

**Intégration :** le SBOM est généré dans G4 et archivé (`sca-sbom-reports`). Il est ensuite
**attesté** en G6 (`actions/attest`, prédicat `https://cyclonedx.org/bom`) et publié dans
`task-api-release`.

**Différences entre les trois documents :**

| | Rapport de vulnérabilités | SBOM | Attestation de provenance |
|-|---------------------------|------|---------------------------|
| Question | « Quelles failles connues **aujourd'hui** ? » | « **De quoi** est fait l'artefact ? » | « **Qui** l'a construit, **à partir de quoi** et **comment** ? » |
| Durée de validité | Change chaque jour (nouvelles CVE) | Stable pour une version | Stable, liée au digest |
| Contenu | CVE, sévérités, versions corrigées | Composants, versions, `purl`, licences, empreintes | Dépôt, commit, workflow, runner, émetteur OIDC, digest de l'artefact |
| Authenticité | Aucune (simple fichier) | Aucune par défaut, **signé ici** via attestation | Signé (Sigstore), vérifiable |
| Exemple ici | `trivy-sca-jar.json` | `sbom-jar.cdx.json` | Attestation SLSA v1 du JAR |

Un SBOM permet de **rejouer** l'analyse de vulnérabilités le jour où une nouvelle CVE
apparaît, sans reconstruire l'artefact.

---

## 11. Vérification de provenance

**Notions :**
- **Intégrité :** l'empreinte SHA-256 de l'artefact.
- **Signature numérique :** une signature *keyless* Sigstore.
- **Provenance :** le prédicat SLSA v1, qui décrit le dépôt, le commit, le workflow et le
  runner.
- **SLSA :** le niveau d'exigence atteint par la chaîne de build.

**Mise en œuvre (job G6, sur `main`) :**

1. Le JAR est récupéré depuis G1, puis son empreinte est contrôlée (`sha256sum -c`).
2. `actions/attest-build-provenance` produit l'attestation, en quatre temps :
   - le job obtient un jeton **OIDC** de GitHub (`id-token: write`) ;
   - **Fulcio** émet un certificat éphémère, qui contient l'identité du workflow ;
   - la signature est inscrite dans le journal de transparence **Rekor** ;
   - l'attestation (prédicat `https://slsa.dev/provenance/v1`) est stockée par GitHub.
3. `actions/attest` atteste le **SBOM** (prédicat CycloneDX) pour le même artefact.
4. **Gate G6.** `gh attestation verify` exige les conditions suivantes :
   - le dépôt est bien `ZAKARIA-ELOMARI/task-api` ;
   - le workflow signataire est `.github/workflows/ci.yml` ;
   - la référence est `refs/heads/main` ;
   - le runner n'est pas auto-hébergé (`--deny-self-hosted-runners`).
5. **Test négatif.** On ajoute des octets à une copie du JAR : son empreinte change, et
   `gh attestation verify` **la rejette**. Le gate échouerait si la copie était acceptée.
6. **Publication.** L'artefact `task-api-release` (JAR, SBOM, bundles d'attestation, résultat
   de la vérification) n'est produit **qu'après** la vérification.

Résultats, identités vérifiées et numéros de run : [scénario S6](scenarios.md#s6--artefact-modifié-provenance).

**Rôles respectifs :**

| Composant | Rôle |
|-----------|------|
| **Sigstore** | Infrastructure publique de signature *keyless* : Fulcio (autorité de certification liée à une identité OIDC), Rekor (journal de transparence infalsifiable), racines de confiance. Plus de clé privée à protéger ni à faire tourner |
| **Cosign** | Outil en ligne de commande de Sigstore pour signer et vérifier des images ou des blobs (`cosign sign`, `verify-blob-attestation`). Solution de repli prévue par le sujet si les Artifact Attestations ne sont pas disponibles, par exemple sur un dépôt privé sans GitHub Enterprise Cloud |
| **SLSA** | Référentiel de niveaux. Ici : provenance générée par la plateforme de build et signée, build sur runners hébergés éphémères, vérification de l'identité du *builder*. Cela correspond à **SLSA Build L2**. Pour viser L3, il faudrait isoler la génération de la provenance dans un *reusable workflow* que le job de build ne peut pas influencer |

**Limite :** une attestation valide **ne garantit pas** l'absence de vulnérabilité. Elle
prouve l'origine, pas la qualité. C'est pourquoi G6 ne s'exécute qu'après G1 à G5.

---

## 12. Politique de sécurité du pipeline (Security Gates)

**Principe :** un artefact n'est attesté et publié que si **tous** les contrôles passent sur
la branche protégée. Les critères sont explicites et versionnés.

| Gate | Contrôle | Critère de blocage | Justification |
|------|----------|--------------------|---------------|
| **G1** | Tests JUnit + build | Un test en échec, ou une compilation impossible | Fonctionnalités de sécurité testées (CSRF, autorisations, hachage) |
| **G2** | Gitleaks, historique de la branche | **Tout** secret détecté | Dépôt public : une fuite est mondiale et irréversible |
| **G3** | Semgrep | Tout résultat de sévérité **ERROR** (les WARNING sont signalés sans bloquer) | Les ERROR correspondent aux défauts exploitables (injection, CSRF, authentification) |
| **G4** | Trivy sur le SBOM du JAR + npm | CVE **CRITICAL** avec **correctif disponible** | Bloquer ce qui est corrigeable. Les CVE sans correctif sont tracées (rapport, priorisation) sans bloquer indéfiniment |
| **G5** | Trivy config + image | Mauvaise configuration **HIGH/CRITICAL** (ex. root) ; CVE système CRITICAL corrigeable | Un conteneur root ou un OS vulnérable annule l'isolation |
| **G6** | Attestation + vérification | Vérification impossible, mauvaise identité, ou copie modifiée acceptée | Aucun artefact sans provenance vérifiable |

**Mécanismes d'exception :**

| Outil | Mécanisme | Portée | Exemple réel |
|-------|-----------|--------|--------------|
| Semgrep | `// nosemgrep: <règle>` + commentaire | Une ligne, une règle | Constante de test `PASSWORD` |
| Semgrep | `.semgrepignore` + justification | Un dossier non exécuté | `docs/ci/` (workflow de référence) |
| Gitleaks | `.gitleaksignore` | **Une empreinte** (commit + fichier + règle + ligne) | Fixture `admin123456` |
| Trivy | `.trivyignore.yaml` : `id`, `purls`, `statement`, **`expired_at`** | Une CVE, un paquet, une durée | Aucune exception active |

**Gouvernance :**
- Tous ces fichiers sont dans [`CODEOWNERS`](../.github/CODEOWNERS) : ajouter une exception
  exige une revue.
- Les gates doivent être déclarés **status checks requis** sur `main`. C'est une action
  manuelle du propriétaire du dépôt ([§16](#16-limites-et-risques-résiduels)).
- Une exception Trivy expirée cesse de s'appliquer, et le gate redevient bloquant.

---

## 13. Scénarios expérimentaux

Détail au format imposé (risque, outil, procédure, résultat, impact, correction, nouveau
test) : [`scenarios.md`](scenarios.md).

| # | Domaine | Défaut introduit | Gate | Résultat | Correction | Après |
|---|---------|------------------|------|----------|------------|-------|
| S1 | SAST | Recherche SQL par concaténation | G3 | ❌ bloqué (2 règles) | JPQL paramétré | ✅ |
| S2 | Secrets | `compose.yaml` avec mot de passe fictif | G2 | ❌ bloqué ; correctif naïf toujours ❌ | Réécriture de l'historique, secret par variable | ✅ |
| S3 | Dépendances | `log4j-core` 2.14.1 (Log4Shell, KEV) | G4 | ❌ bloqué | Dépendance inutilisée supprimée | ✅ |
| S4 | Conteneur | Suppression de `USER` (root) | G5, G3 | ❌ bloqué (DS-0002 + `missing-user-entrypoint`) | `USER app:app` rétabli | ✅ |
| S5 | Pipeline CI/CD | Workflow `pull_request_target` + checkout du code de la PR | G3 | ❌ bloqué | `pull_request`, jeton en lecture seule | ✅ |
| S6 | Provenance | JAR modifié après le build | G6 | ❌ copie rejetée par `gh attestation verify` | — (contrôle préventif) | ✅ original vérifié |

**Cas réels rencontrés pendant le projet**, documentés comme des scénarios supplémentaires :
- **R1 :** CVE-2026-118028 bloque `main` ;
- **R2 :** faux positif Gitleaks ;
- **R3 :** contamination entre branches du gate G2 ;
- **R4 :** le gate G2 bloque, avant le push, une documentation qui recopiait la valeur fictive.

---

## 14. Corrections appliquées

| Problème | Correction | Commit |
|----------|------------|--------|
| CRUD incomplet (pas de `DELETE`) | Endpoint `DELETE` + 2 tests d'autorisation | `425f400` |
| Branche `main` non protégée, pas de revue | CODEOWNERS ; règle de branche documentée (manuelle) | `88ae671` |
| Maven Wrapper sans vérification d'intégrité | `distributionSha256Sum`, croisé entre Maven Central et le CDN Apache | `88ae671` |
| Workflow naïf : 11 constats zizmor | `permissions: {}`, SHA figés, `pull_request`, `persist-credentials: false` | `88ae671` |
| Scripts d'installation npm exécutés | `npm ci --ignore-scripts` (CI et Dockerfile) | `88ae671`, `634b1e0` |
| Images de base mutables, 19 CVE HIGH système | Version exacte + digest, `apk upgrade` | `634b1e0` |
| JAR modifiable par l'utilisateur applicatif | `--chown=root --chmod=0444` | `634b1e0` |
| CVE-2026-118028 (Tomcat, CRITICAL) | Spring Boot 4.1.3 → 4.1.4 | `7447349` |
| Faux positif Gitleaks | Exception par empreinte (`.gitleaksignore`) | `7447349` |
| Action dépréciée `attest-sbom` | `actions/attest` | `8c941bd` |
| Gate G2 contaminé par d'autres branches | `--log-opts=HEAD` | `7028fd5` |
| Dependabot : montées majeures cassantes | Regroupement React, majeures ignorées | `26d2154` |

---

## 15. Résultats avant et après

| Indicateur | Avant | Après |
|------------|-------|-------|
| Security Gates automatisés | 0 (aucune CI) | 6 (G1 à G6) |
| Audit zizmor du workflow | 11 constats (6 high) sur la version naïve | **0** |
| Actions référencées par tag mutable | 4 | **0** (4 + 3 figées par SHA) |
| Permissions du jeton CI | Par défaut | `{}` + lecture seule par job (écriture limitée à G6 : OIDC, attestations) |
| CVE CRITICAL dans les dépendances | 1 (Tomcat) | **0** |
| Vulnérabilités de l'image (C/H/M/L) | 2 / 15 / 519 / 66 (initiale) | **0 / 0 / 0 / 0** |
| Taille de l'image | 1,11 Go | 423 Mo (−62 %) |
| Exécution du conteneur | root | `app` (non-root), JAR en lecture seule |
| Mauvaises configurations Dockerfile | 2 (DS-0002 HIGH, DS-0026 LOW) | **0** |
| Secrets dans l'historique de `main` | 0 | 0 (+ gate + règle projet) |
| Résultats SAST ERROR sur le code applicatif | 0 | 0 (+ 6 règles projet testées) |
| SBOM | Aucun | CycloneDX 1.7 du JAR (attesté) et de l'image |
| Provenance | Aucune | SLSA v1 signée (Sigstore), vérifiée à chaque build de `main`, test négatif |
| Intégrité de l'outil de build | Non vérifiée | SHA-256 du Maven Wrapper vérifiée |

---

## 16. Limites et risques résiduels

| Risque résiduel | Cause | Atténuation / action |
|-----------------|-------|----------------------|
| **Push direct sur `main`, gates contournables** | La protection de branche, les status checks requis et la revue CODEOWNERS demandent les droits d'administration du dépôt | **À activer par le propriétaire** ([`ci-cd-pipeline.md` §6](ci-cd-pipeline.md#6-protections-de-branche-et-paramètres-du-dépôt-à-appliquer-par-le-propriétaire)) |
| Usurpation de commit | Commits non signés, 2FA non vérifiée | Signature SSH et 2FA pour chaque membre, puis « Require signed commits » |
| Faux négatifs des outils | Motifs connus uniquement (S2 : clé générique non détectée) | Règles propres au projet, push protection GitHub, revue humaine |
| Dépendances Maven non verrouillées par checksum | Maven n'a pas de lockfile natif | SBOM attesté, SCA à chaque build, Dependabot avec délai de 7 jours |
| Reproductibilité de l'image | `apk upgrade` au build | Digest de base figé, SBOM de l'image à chaque run |
| CVE non corrigeables | Pas de version corrigée | Non bloquantes mais visibles dans les rapports ; exceptions datées si nécessaire |
| Plateforme de confiance | GitHub, runners hébergés, Sigstore public | Hypothèse assumée ; SLSA L3 possible via *reusable workflow* |
| Dépôt public temporaire | Les attestations sont gratuites sur un dépôt public | Après un passage en privé : Cosign avec clé gérée par KMS |
| Secrets fictifs de S2 | Le commit réécrit reste accessible par son SHA sur GitHub | Valeurs fictives ; pour un vrai secret : rotation obligatoire |
| Application elle-même | H2 en mémoire, pas de limitation de débit sur `/login` | Hors périmètre (sécurité de la chaîne) ; à traiter avant une vraie production |

---

## 17. Conclusion

Le projet montre qu'une application dont le code est sain peut encore être compromise par sa
chaîne de production : une CVE critique arrivée par une dépendance transitive, une image de
base périmée qui apporte 19 failles HIGH, un workflow naïf qui cumule 11 constats d'audit.
Aucun de ces problèmes n'était visible dans le code Java.

La chaîne mise en place transforme ces risques en décisions automatiques, explicables et
vérifiables :
- **6 Security Gates** à critères écrits ;
- des **exceptions** limitées à une ligne ou une empreinte, et relues ;
- un **SBOM** et une **provenance SLSA signée** pour chaque artefact de `main` ;
- un **test négatif** qui prouve que le contrôle d'intégrité rejette bien une copie modifiée.

Les scénarios ont aussi révélé les limites des outils, qui sont des enseignements à part
entière : faux positifs, faux négatif sur une clé générique, contamination entre branches,
perte de précision de l'analyse via SBOM sur Alpine, blocage d'IP par Maven Central. Ils
confirment qu'**aucun outil n'est suffisant seul**, et que le nombre d'outils compte moins
que la compréhension de ce qu'ils garantissent et de ce qu'ils ne garantissent pas.

---

## Annexe A : correspondance avec les exigences et les livrables

| Exigence (§13–14 du sujet) | Livrable |
|----------------------------|----------|
| Application, API REST, tests, Maven, Dockerfile | `src/`, `pom.xml`, `Dockerfile`, `README.md` |
| Modélisation des menaces | [`threat-model.md`](threat-model.md) |
| Pipeline GitHub Actions | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`ci-cd-pipeline.md`](ci-cd-pipeline.md) |
| SAST Semgrep | [`.semgrep/`](../.semgrep/), [`.semgrepignore`](../.semgrepignore), rapport : artefact `sast-report`, [`evidence/part4/`](evidence/part4/) |
| Secrets Gitleaks (sans valeurs) | [`.gitleaks.toml`](../.gitleaks.toml), [`.gitleaksignore`](../.gitleaksignore), artefact `secrets-report`, [`evidence/part5/`](evidence/part5/) |
| SCA Trivy + priorisation | [`sca-dependances.md`](sca-dependances.md), artefact `sca-sbom-reports`, [`evidence/part6/`](evidence/part6/) |
| Rapport de sécurité Docker | [§9](#9-analyse-des-images-docker), artefact `container-reports`, [`evidence/part8/`](evidence/part8/) |
| SBOM CycloneDX | [`evidence/part7/sbom-jar.cdx.json`](evidence/part7/sbom-jar.cdx.json), artefacts `sca-sbom-reports` et `task-api-release` |
| Provenance (génération + vérification) | Job G6, artefact `task-api-release`, [scénario S6](scenarios.md#s6--artefact-modifié-provenance) |
| Au moins 2 Security Gates + résultats | 6 gates ([§12](#12-politique-de-sécurité-du-pipeline-security-gates)), runs listés dans [`scenarios.md`](scenarios.md) |
| Au moins 5 scénarios | 6 scénarios + 4 cas réels ([`scenarios.md`](scenarios.md)) |
| Comparaison avant/après | [§15](#15-résultats-avant-et-après) |
| Scripts de reproduction | [`scripts/`](../scripts/) |
| Soutenance | [`soutenance.md`](soutenance.md) |

## Annexe B : reproduire les résultats

```bash
./mvnw verify                          # G1 : build + 8 tests, produit target/task-api.jar
scripts/security-scans.sh all          # G2 à G5 : mêmes images et options qu'en CI, puis gates
python3 scripts/prioritize_vulns.py reports/trivy-sca-*.json   # matrice CVSS/EPSS/KEV
semgrep --test --config .semgrep/task-api-rules.yml .semgrep/task-api-rules.java  # tests des règles

# Provenance (GitHub CLI authentifié) : télécharger l'artefact task-api-release d'un run de main
gh run download <run-id> -n task-api-release
gh attestation verify task-api.jar --repo ZAKARIA-ELOMARI/task-api \
  --signer-workflow ZAKARIA-ELOMARI/task-api/.github/workflows/ci.yml
cp task-api.jar modifie.jar && echo x >> modifie.jar
gh attestation verify modifie.jar --repo ZAKARIA-ELOMARI/task-api   # doit échouer
```
