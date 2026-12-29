# Preuves brutes

Ces sorties d'outils ont été produites en local avec
[`scripts/security-scans.sh`](../../scripts/security-scans.sh), avec les mêmes images figées
par digest que la CI. Les rapports CI équivalents sont téléchargeables en artefacts de
chaque run, avec une rétention de 7 jours, et de 30 jours pour `task-api-release`.

Les fichiers `*-initial*` correspondent à l'état **avant** durcissement, les fichiers
`*-final*` à l'état **après**.

| Dossier | Fichier | Contenu |
|---------|---------|---------|
| `part3/` | `zizmor-ci-initial.txt` / `zizmor-ci-hardened.txt` | Audit du workflow : 11 constats → 0 |
| | `actionlint-ci-hardened.txt` | Lint du workflow durci (aucune erreur) |
| | `actions-sha-verification.txt` | Correspondance entre chaque SHA figé et son tag officiel |
| | `mvnw-checksum-test.txt` | Le Maven Wrapper refuse une distribution dont l'empreinte est fausse |
| `part4/` | `semgrep-final.json` | Semgrep (registres + règles maison) : 0 résultat ERROR |
| `part5/` | `gitleaks-final.json` | Gitleaks sur l'historique de `main` : aucun secret |
| `part6/` | `trivy-sca-jar-final.json`, `trivy-sca-npm-final.json` | Trivy sur le SBOM du JAR et sur le lockfile npm : 0 vulnérabilité |
| `part7/` | `dependency-tree.txt` | Arbre Maven : 7 directes, 110 transitives |
| | `sbom-jar.cdx.json`, `sbom-jar.txt` | SBOM CycloneDX 1.7 du JAR : 77 composants |
| | `sbom-image.cdx.json` | SBOM de l'image finale : 1374 composants |
| `part8/` | `trivy-config-initial.json` / `trivy-config-final.json` | Dockerfile : DS-0002 (root) et DS-0026 → 0 |
| | `trivy-image-initial.txt` / `trivy-image-1.0.0.txt` / `trivy-image-final.json` | Image : 602 CVE → 55 → 0 |
