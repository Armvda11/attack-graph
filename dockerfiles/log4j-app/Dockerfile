# Log4j 2.14.1 vulnerable app — Trivy detectera CVE-2021-44228
FROM eclipse-temurin:11-jre-focal

RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

# Telecharger Log4j 2.14.1 (version vulnerable)
RUN mkdir -p /opt/app/lib \
 && curl -fSL "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar" \
      -o /opt/app/lib/log4j-core-2.14.1.jar \
 && curl -fSL "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-api/2.14.1/log4j-api-2.14.1.jar" \
      -o /opt/app/lib/log4j-api-2.14.1.jar

EXPOSE 8080
CMD ["echo", "log4j-app placeholder — scan only, not meant to run"]
