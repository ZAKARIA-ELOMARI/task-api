# task-api

API REST de gestion de tâches. Application support du projet de module n°2 :
**DevSecOps et sécurisation de la chaîne d'approvisionnement logicielle**
(ENSET Mohammedia, Sécurité des applications).

## Technologies

Java 21, Spring Boot 4.1.3, Maven, H2 (en mémoire), JUnit, Docker.

## Prérequis

- JDK 21
- Maven 3.9 ou plus (ou le Maven Wrapper s'il est présent dans le dépôt)
- Docker
- Git

## Installation

```bash
git clone https://github.com/<utilisateur>/task-api.git
cd task-api
```

## Construire et tester

```bash
mvn verify
```

La commande compile le code, exécute les tests et produit `target/task-api.jar`.

## Lancer en local

```bash
java -jar target/task-api.jar
```

L'API répond sur `http://localhost:8080/api/tasks`.

## Lancer avec Docker

```bash
docker build -t task-api:1.0.0 .
docker run --rm --name task-api -p 127.0.0.1:8080:8080 task-api:1.0.0
```

Arrêt : `Ctrl+C`, ou `docker stop task-api` depuis un autre terminal.

## Endpoints

| Méthode | URL               | Description          | Réponses      |
|---------|-------------------|----------------------|---------------|
| GET     | `/api/tasks`      | Lister les tâches    | 200           |
| GET     | `/api/tasks/{id}` | Consulter une tâche  | 200, 404      |
| POST    | `/api/tasks`      | Créer une tâche      | 201, 400      |
| PUT     | `/api/tasks/{id}` | Modifier une tâche   | 200, 400, 404 |
| DELETE  | `/api/tasks/{id}` | Supprimer une tâche  | 204, 404      |

Exemple de corps de requête :

```json
{
  "title": "Ecrire le rapport",
  "description": "Partie 1",
  "status": "TODO"
}
```

- `title` : obligatoire, 100 caractères maximum
- `description` : facultative, 500 caractères maximum
- `status` : `TODO`, `IN_PROGRESS` ou `DONE`. S'il est absent : `TODO` à la
  création, statut inchangé à la modification.

Le fichier `requests.http` contient des requêtes prêtes à l'emploi
(extension VS Code *REST Client*).

## Tests

Six tests d'intégration (`TaskApiTests`) : création, liste, tâche inconnue (404),
titre vide (400), modification et suppression.

## Structure

```
src/main/java/ma/enset/taskapi
├── controller   # Endpoints REST
├── service      # Logique métier
├── repository   # Accès aux données (Spring Data JPA)
├── model        # Entité Task et statuts
├── dto          # Objets d'entrée et de sortie
└── exception    # Gestion des erreurs
```

## Limites connues (Phase 1)

- Aucune authentification : application de laboratoire, à ne pas exposer publiquement.
- Données non persistantes (H2 en mémoire).
- Dockerfile volontairement basique : exécution en root, image de construction
  conservée à l'exécution, tags non figés par empreinte, `COPY . .` sans
  `.dockerignore`. Ces points seront traités dans la Partie 8 (durcissement).
- Pas encore de pipeline CI/CD.
