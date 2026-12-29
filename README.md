# Ticket Desk

[![CI](https://github.com/ZAKARIA-ELOMARI/task-api/actions/workflows/ci.yml/badge.svg)](https://github.com/ZAKARIA-ELOMARI/task-api/actions/workflows/ci.yml)

Application de gestion de tickets pour le projet de module n°2 :
**DevSecOps et sécurisation de la chaîne d'approvisionnement logicielle**
(ENSET Mohammedia, Sécurité des applications).

## Technologies

Java 21, Spring Boot 4.1.3, Maven, Spring Security, H2 (en mémoire), React, Vite, Docker.

## Prérequis

- JDK 21
- Maven 3.9 ou plus (ou le Maven Wrapper s'il est présent dans le dépôt)
- Docker
- Git

## Installation

```bash
git clone https://github.com/ZAKARIA-ELOMARI/task-api.git
cd task-api
```

## Construire et tester

```bash
mvn verify
```

La commande compile le backend, exécute les 8 tests d'intégration
(`src/test/java/.../TicketApiTests.java`) et produit `target/task-api.jar`.
Pour construire l'interface, exécutez `npm install` puis `npm run build` depuis
le dossier `frontend`. Pendant le développement, démarrez l'API sur le port 8080
et lancez `npm run dev` dans `frontend` (interface : `http://localhost:5173`).
Vite redirige les appels `/api` vers l'API locale.

## Lancer en local

```bash
java -jar target/task-api.jar
```

L'API répond sur `http://localhost:8080/api`. L'interface de développement
React est servie séparément par Vite.

## Utilisateurs et sécurité

- L'inscription publique crée uniquement des comptes `TECHNICIAN`; le rôle
  envoyé par un client est ignoré.
- Pour créer un administrateur au démarrage, définissez `APP_ADMIN_EMAIL` et
  `APP_ADMIN_PASSWORD` (12 caractères minimum). Aucun compte ni mot de passe
  administrateur par défaut n'est fourni.
- Les mots de passe sont stockés sous forme hachée. Les sessions utilisent des
  cookies HttpOnly/SameSite et les modifications sont protégées par CSRF.
- Pour un déploiement HTTPS, définissez `SESSION_COOKIE_SECURE=true`.
- L'administrateur voit, assigne et supprime tous les tickets. Un technicien ne
  voit que les tickets qu'il a créés ou qui lui sont assignés, et ne peut
  supprimer que ceux qu'il a créés.
- Le compte administrateur est créé juste après le démarrage du serveur :
  attendre quelques secondes avant la première connexion.

Exemple PowerShell (remplacez ces valeurs localement; ne les ajoutez pas au dépôt) :

```powershell
$env:APP_ADMIN_EMAIL = "admin@example.test"
$env:APP_ADMIN_PASSWORD = "remplacer-par-un-secret-prive-de-12-caracteres-minimum"
.\mvnw.cmd spring-boot:run
```

## Lancer avec Docker

```bash
docker build -t task-api:1.0.0 .
docker run --rm --name task-api -p 127.0.0.1:8080:8080 -e APP_ADMIN_EMAIL -e APP_ADMIN_PASSWORD task-api:1.0.0
```

L'image construit l'interface React et l'API; ouvrez `http://localhost:8080`.
Définissez `APP_ADMIN_EMAIL` et `APP_ADMIN_PASSWORD` dans PowerShell avant la
commande Docker pour créer l'administrateur au démarrage. Le conteneur s'exécute
avec un utilisateur non-root.

Arrêt : `Ctrl+C`, ou `docker stop task-api` depuis un autre terminal.

### Dockerfile initial (référence avant durcissement)

`Dockerfile.initial` conserve la première version, volontairement non durcie
(image Maven complète à l'exécution, utilisateur root, `COPY . .`, pas de build
multi-étapes). Elle sert de point de comparaison pour la Partie 8 :

```bash
docker build -f Dockerfile.initial -t task-api:initial .
docker build -t task-api:1.0.0 .
```

| Image              | Taille  | Utilisateur | Étapes |
|--------------------|---------|-------------|--------|
| `task-api:initial` | ~1,1 Go | root        | 1      |
| `task-api:1.0.0`   | ~400 Mo | `app` (non-root) | 3 (frontend, backend, runtime) |

## Endpoints

| Méthode | URL                   | Description                                   |
|---------|-----------------------|-----------------------------------------------|
| POST    | `/api/auth/signup`    | Créer un compte technicien                   |
| POST    | `/api/auth/login`     | Ouvrir une session                            |
| POST    | `/api/auth/logout`    | Fermer la session                             |
| GET     | `/api/auth/me`        | Obtenir le compte connecté                   |
| GET     | `/api/auth/csrf`      | Obtenir le jeton CSRF                         |
| GET     | `/api/tickets`        | Lister les tickets visibles par l'utilisateur |
| GET     | `/api/tickets/{id}`   | Consulter un ticket                           |
| POST    | `/api/tickets`        | Créer un ticket                               |
| PUT     | `/api/tickets/{id}`   | Modifier statut, sujet, description/assigner  |
| DELETE  | `/api/tickets/{id}`   | Supprimer un ticket (créateur ou admin)       |
| GET     | `/api/technicians`    | Lister les techniciens (admin uniquement)     |

Exemple de ticket :

```json
{
  "title": "Impossible de se connecter",
  "description": "Le formulaire de connexion renvoie une erreur.",
  "status": "OPEN"
}
```

- `title` : obligatoire, 100 caractères maximum
- `description` : facultative, 1000 caractères maximum
- `status` : `OPEN`, `IN_PROGRESS`, `RESOLVED` ou `CLOSED`
- `assignedTechnicianId` : identifiant d'un technicien (admin uniquement)

## Structure

```
src/main/java/ma/enset/taskapi
├── config       # Sécurité et initialisation contrôlée de l'admin
├── controller   # API REST d'authentification et tickets
├── service      # Logique métier et autorisations
├── repository   # Accès aux données (Spring Data JPA)
├── model        # Utilisateurs, rôles, tickets et statuts
├── dto          # Objets d'entrée et de sortie
└── exception    # Gestion des erreurs
frontend          # Interface React/Vite
```

## Documentation sécurité

- [**Rapport technique**](docs/rapport-technique.md) : document principal (Parties 1 à 10,
  résultats avant/après, limites).
  Version LaTeX avec captures d'écran : [`docs/rapport/rapport.pdf`](docs/rapport/rapport.pdf)
  (source [`rapport.tex`](docs/rapport/rapport.tex), compilation : `pdflatex rapport.tex` deux fois).
- [Modélisation des menaces (Partie 2)](docs/threat-model.md) : flux de livraison,
  actifs, frontières de confiance, surfaces d'attaque, matrice STRIDE et contrôles
  prioritaires.
- [Pipeline CI/CD et durcissement (Partie 3)](docs/ci-cd-pipeline.md) : workflow
  GitHub Actions, analyse des événements PR, audit zizmor avant/après, architecture
  finale des gates G1 à G6.
- [Dépendances et priorisation (Partie 6)](docs/sca-dependances.md) : inventaire,
  exposition, matrice CVSS/EPSS/KEV.
- [Scénarios expérimentaux (Partie 9)](docs/scenarios.md) : S1 à S6 et cas réels, avec
  les runs CI.
- [Préparation de la soutenance](docs/soutenance.md).
- Preuves brutes (rapports JSON, SBOM) : [`docs/evidence/`](docs/evidence/).

### Analyses de sécurité en local

```bash
./scripts/security-scans.sh all      # ou : secrets | sast | sca | container | gates
```

Docker est nécessaire : les outils (Gitleaks, Semgrep, Trivy, Syft) s'exécutent dans des
conteneurs figés par digest. Les rapports sont écrits dans `reports/`.

## Limites

- Les données H2 sont en mémoire et disparaissent à l'arrêt de l'application.
- Pas de HTTPS en local (à confier à un reverse proxy en production).
- La protection de la branche `main` (status checks G1 à G6 requis, revue obligatoire) se
  configure dans les paramètres du dépôt GitHub. Voir le
  [rapport §16](docs/rapport-technique.md#16-limites-et-risques-résiduels).
