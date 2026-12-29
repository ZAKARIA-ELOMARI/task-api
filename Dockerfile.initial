# Dockerfile initial (volontairement simple) - sera durci dans la Partie 8
FROM maven:3.9-eclipse-temurin-21

WORKDIR /app
COPY . .
RUN mvn -B clean package -DskipTests

EXPOSE 8080
ENTRYPOINT ["java", "-jar", "target/task-api.jar"]
