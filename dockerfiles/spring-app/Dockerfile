# Spring Boot 2.5.6 avec Spring Framework 5.3.x vulnerable
# Trivy detectera CVE-2022-22965 (Spring4Shell)
FROM eclipse-temurin:11-jre-focal

RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

# Spring Boot 2.5.6 embarque spring-framework 5.3.13 (< 5.3.18, vulnerable)
RUN mkdir -p /opt/app \
 && curl -fSL "https://repo1.maven.org/maven2/org/springframework/boot/spring-boot/2.5.6/spring-boot-2.5.6.jar" \
      -o /opt/app/spring-boot-2.5.6.jar \
 && curl -fSL "https://repo1.maven.org/maven2/org/springframework/spring-webmvc/5.3.13/spring-webmvc-5.3.13.jar" \
      -o /opt/app/spring-webmvc-5.3.13.jar \
 && curl -fSL "https://repo1.maven.org/maven2/org/springframework/spring-beans/5.3.13/spring-beans-5.3.13.jar" \
      -o /opt/app/spring-beans-5.3.13.jar

EXPOSE 8080
CMD ["echo", "spring-app placeholder — scan only"]
