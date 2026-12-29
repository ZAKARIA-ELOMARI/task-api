# syntax=docker/dockerfile:1
# Dockerfile durci (Partie 8). Version de référence non durcie : Dockerfile.initial
# - images de base officielles, figées par version exacte ET par empreinte (digest),
#   mises à jour par Dependabot (menace T13)
# - build multi-étapes : ni sources, ni Maven, ni Node dans l'image finale (T14)
# - exécution avec un utilisateur non privilégié, JAR en lecture seule (T14)

FROM node:22.24.0-alpine3.25@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS frontend-build

WORKDIR /workspace/frontend
COPY frontend/package.json frontend/package-lock.json ./
# Installation stricte depuis le lockfile, sans scripts d'installation (T06)
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM maven:3.9.16-eclipse-temurin-21-noble@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS backend-build

WORKDIR /workspace
COPY pom.xml ./
COPY src ./src
COPY --from=frontend-build /workspace/frontend/dist/ ./src/main/resources/static/
RUN mvn -B -ntp verify

FROM eclipse-temurin:21.0.13.1_2-jre-alpine-3.24@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70 AS runtime

# Correctifs de sécurité Alpine publiés après la construction de l'image de base
# (busybox, openssl, sqlite…), puis utilisateur système sans shell de connexion.
RUN apk upgrade --no-cache \
    && addgroup -S app \
    && adduser -S -G app -s /sbin/nologin app

WORKDIR /app
# Le JAR appartient à root et n'est accessible qu'en lecture : l'utilisateur
# applicatif ne peut pas le modifier.
COPY --from=backend-build --chown=root:root --chmod=0444 /workspace/target/task-api.jar ./app.jar

# DÉFAUT VOLONTAIRE (scénario S4) : USER supprimé « pour déboguer », le conteneur tourne en root
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=40s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:8080/index.html || exit 1
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "app.jar"]
