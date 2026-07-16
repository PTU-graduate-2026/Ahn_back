# ── 1단계: 빌드 ──────────────────────────────────────────
FROM eclipse-temurin:17-jdk-alpine AS builder
WORKDIR /app

COPY gradlew .
COPY gradle gradle
COPY build.gradle .
COPY settings.gradle .
COPY src src

RUN chmod +x gradlew && ./gradlew bootJar -x test

# ── 2단계: 실행 ──────────────────────────────────────────
FROM eclipse-temurin:17-jre-alpine

# Syft, Grype 설치에 필요한 도구
RUN apk add --no-cache curl bash

# Syft 설치
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \
    | sh -s -- -b /usr/local/bin

# Grype 설치
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
    | sh -s -- -b /usr/local/bin

WORKDIR /app

COPY --from=builder /app/build/libs/*.jar app.jar

EXPOSE 18080

ENTRYPOINT ["java", "-jar", "app.jar"]
