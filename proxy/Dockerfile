# Build from the repo root: docker build -f proxy/Dockerfile .
# Stage 1: compile the proxy jar (needs the parent pom.xml, hence the root context)
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY proxy proxy
COPY admin-api/pom.xml admin-api/pom.xml
# tests run in CI; the cache mount keeps downloaded dependencies between builds
RUN --mount=type=cache,target=/root/.m2 mvn -q -B -pl proxy -am package -DskipTests

# Stage 2: only the JRE and the jar
FROM eclipse-temurin:21-jre
RUN useradd --system --create-home app
WORKDIR /home/app
COPY --from=build /src/proxy/target/honeyswitch-proxy.jar proxy.jar
COPY proxy/config.properties config.properties
USER app
EXPOSE 8080
CMD ["java", "-jar", "proxy.jar", "config.properties"]
