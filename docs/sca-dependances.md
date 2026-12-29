# Partie 6 : Sécurité des dépendances (SCA) et priorisation des risques

**Outils :** Syft 1.58.0 (SBOM CycloneDX), Trivy 0.77.0, [`scripts/prioritize_vulns.py`](../scripts/prioritize_vulns.py)
(EPSS de FIRST et catalogue CISA KEV) · **Gate :** G4 · **Preuves :** [`evidence/part6/`](evidence/part6/),
[`evidence/part7/dependency-tree.txt`](evidence/part7/dependency-tree.txt)

## 1. Dépendances de l'application

| Écosystème | Directes | Transitives | Livrées | Source |
|------------|----------|-------------|---------|--------|
| Maven (backend) | 7 (4 starters Spring Boot, H2, 2 starters de test) | 110 | 76 bibliothèques dans le JAR (portées `compile` + `runtime`) | `./mvnw dependency:tree`, SBOM du JAR |
| npm (frontend) | 4 (`react`, `react-dom`, `vite`, `@vitejs/plugin-react`) | 62 | Code compilé par Vite dans `static/` | `package-lock.json` (empreintes `integrity`) |

Les versions Maven sont **imposées par le BOM Spring Boot** (`spring-boot-starter-parent`).
Corriger une dépendance transitive passe donc en priorité par une montée de version du parent,
et non par un `<version>` ajouté au cas par cas.

## 2. Méthode d'analyse

1. G1 construit le JAR et G4 récupère **ce JAR précis**.
2. Syft génère son SBOM CycloneDX, puis `trivy sbom` l'analyse.
3. `trivy fs` analyse le lockfile npm.
4. Le script de priorisation enrichit chaque CVE (CVSS, EPSS, KEV), puis le gate applique la
   politique.

Pourquoi analyser le SBOM du JAR plutôt que le `pom.xml` :
- **exactitude** : c'est l'inventaire de ce qui est réellement livré, sans dépendances de
  test ni résolution approximative ;
- **robustesse** : l'analyse du `pom.xml` fait télécharger les POM parents depuis Maven
  Central. Pendant le projet, cela a provoqué un **blocage de notre adresse IP par Maven
  Central** (HTTP 429, `Retry-After: 1800`).

## 3. Matrice de priorisation

Le barème automatique (CVSS, EPSS, KEV, correctif) est complété par une évaluation
**manuelle** de l'exposition et de l'usage réel.

| Critère (§8.2) | Source | CVE-2026-118028 (Tomcat) | CVE-2021-44228 (Log4Shell, S3) |
|----------------|--------|---------------------------|--------------------------------|
| Score CVSS | Trivy (GHSA, NVD, Red Hat) | 9.1, `AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:N` | 10.0, `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` |
| Exposition du composant | Analyse manuelle | Tomcat expose HTTP, mais la faille touche le **`RewriteValve`**, **non configuré** dans l'application | `log4j-core` présent dans le JAR mais **jamais appelé** : Spring Boot journalise avec Logback, et `log4j-api` n'est pas routé vers lui |
| Utilisation effective | Analyse manuelle | Composant utilisé, fonctionnalité vulnérable non utilisée | Composant non utilisé |
| Exploitation connue | CISA KEV, EPSS | Absente du KEV · EPSS **0,52 %** (46e centile) | **Présente dans le KEV** · EPSS très élevé (exploitée massivement depuis 2021) |
| Version corrigée | Trivy | 11.0.29 (Spring Boot 4.1.4 → Tomcat 11.0.30) | 2.15.0, puis 2.17.1 pour la série de CVE |
| Impact potentiel | CVSS, contexte | Contournement de règles de réécriture : accès à des ressources protégées par la valve | Exécution de code à distance (JNDI) |
| **Score automatique / priorité** | Script | 9,6 → **P2** | ≥ 10 et KEV → **P1** |
| **Décision** | Équipe | **Corriger** : version corrective du parent, coût faible | **Supprimer** : dépendance inutile |

Barème : score = CVSS + 3 (KEV) + 2 (EPSS ≥ 10 %) ou 1 (EPSS ≥ 1 %) + 0,5 (correctif) ;
P1 = KEV ou score ≥ 10 ; P2 ≥ 8 ; P3 ≥ 5 ; P4 sinon.

Délais de traitement retenus :

| Priorité | Délai |
|----------|-------|
| P1 | Immédiat (bloquant) |
| P2 | Sous 7 jours |
| P3 | Sous 30 jours |
| P4 | Prochaine mise à jour planifiée |

## 4. Présence, exposition, exploitabilité

| Niveau | Question | Tomcat (R1) | Log4j (S3) |
|--------|----------|-------------|------------|
| Présence | Le composant vulnérable est-il livré ? | Oui | Oui |
| Exposition | La fonctionnalité vulnérable est-elle atteignable ? | Non (`RewriteValve` absent) | Non (bibliothèque jamais chargée) |
| Exploitabilité | Un attaquant peut-il réunir les conditions ? | Non dans la configuration actuelle | Non dans le code actuel |

**Pourquoi bloquer malgré tout ?** Le gate G4 bloque toute CVE CRITICAL *corrigeable*, quelle
que soit l'exposition :
- l'exposition peut changer sans que la dépendance change (un développeur active le
  `RewriteValve`, ou du code appelle Log4j) ;
- la correction coûte peu ici ;
- l'analyse d'exposition est manuelle et faillible.

Quand la correction est impossible ou risquée, la politique autorise une **exception
justifiée et datée** dans `.trivyignore.yaml`, mais pas un ignore permanent.

## 5. Correction et vérification

| Étape | Résultat |
|-------|----------|
| Spring Boot 4.1.3 → 4.1.4 (`pom.xml`) | Tomcat 11.0.27 → 11.0.30 |
| Tests fonctionnels (`./mvnw verify`) | 8/8 réussis |
| Nouvelle analyse SCA (SBOM + npm) | 0 vulnérabilité, toutes sévérités confondues ([preuve](evidence/part6/trivy-sca-jar-final.json)) |
| Pipeline | G4 vert sur `main` (commit `7447349`) |
