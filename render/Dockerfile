# Single-container image for the free Render demo (512 MB RAM, one public port).
# Runs the proxy, the real backend and the honeypot together; no MariaDB, so
# attack logging is off. Build from the repo root: docker build -f render/Dockerfile .
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY proxy proxy
COPY admin-api/pom.xml admin-api/pom.xml
RUN --mount=type=cache,target=/root/.m2 mvn -q -B -pl proxy -am package -DskipTests

# Node base plus the Temurin JRE copied in (both musl builds)
FROM node:22-alpine
COPY --from=eclipse-temurin:21-jre-alpine /opt/java/openjdk /opt/java/openjdk
ENV PATH=/opt/java/openjdk/bin:$PATH
RUN adduser -S -h /home/app app
WORKDIR /home/app
COPY demo/package.json demo/package-lock.json demo/
RUN cd demo && npm ci --omit=dev
COPY demo/app.js demo/honeypot.js demo/
COPY demo/public demo/public
COPY --from=build /src/proxy/target/honeyswitch-proxy.jar proxy.jar
COPY proxy/config.properties config.properties
RUN sed -i 's/^logging.enabled=true/logging.enabled=false/' config.properties
USER app
EXPOSE 8080
# shortcut: no process supervisor; if a Node service dies, the /api/users
# health check fails and Render restarts the container.
CMD ["sh", "-c", "node demo/app.js & node demo/honeypot.js & exec java -Xmx128m -XX:+UseSerialGC -jar proxy.jar config.properties"]
