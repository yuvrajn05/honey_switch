# Build from the repo root: docker build -f admin-api/Dockerfile .
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY admin-api admin-api
COPY proxy/pom.xml proxy/pom.xml
RUN --mount=type=cache,target=/root/.m2 mvn -q -B -pl admin-api -am package -DskipTests

FROM eclipse-temurin:21-jre
RUN useradd --system --create-home app
WORKDIR /home/app
COPY --from=build /src/admin-api/target/honeyswitch-admin-api.jar admin-api.jar
USER app
EXPOSE 8081
CMD ["java", "-jar", "admin-api.jar"]
