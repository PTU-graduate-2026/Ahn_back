# ZeroCheck SBOM · Backend

프로젝트의 소프트웨어 구성 요소(SBOM)를 만들고 취약점을 점검한 뒤, **배포 가능 여부 판정 → 수정안 생성 → 격리 환경 검증 → GitHub PR 반영**까지 이어 주는 서비스의 백엔드입니다.

- 프론트엔드: [Ahn_front](https://github.com/PTU-graduate-2026/Ahn_front)
- 구성: 프론트 / 백엔드 / 빌드 검증 워커 (EC2 3대)

## 주요 기능

| 기능 | 설명 |
|---|---|
| SBOM·프로젝트 업로드 | SBOM 파일 또는 ZIP을 업로드하면 백그라운드에서 분석을 시작합니다. |
| GitHub 저장소 분석 | 저장소·브랜치·커밋 출처를 남기고 바로 분석합니다. 이후 PR은 분석한 그 저장소로만 만들어집니다. |
| 구성 요소 추출 | Syft로 패키지명, 버전, 타입, 라이선스를 식별합니다. |
| 취약점 분석 | Grype로 취약점을 찾고 CVSS 점수를 함께 저장합니다. |
| 정책 판정 | 분석 결과에 정책 규칙을 적용해 배포 통과/차단을 판정합니다. |
| 자동 수정안 | 취약한 의존성의 안전한 버전을 계산해 수정 계획(fix-plan)을 만들고, 수정된 ZIP을 내려받거나 GitHub PR로 반영합니다. |
| 격리 빌드 검증 | 저장소가 없는 ZIP 프로젝트는 별도 워커에서 실제 `npm install` / `mvn compile`이 되는지 검증합니다. |
| 회원 기능 | 회원가입, 로그인, Google 로그인, 아이디 찾기, 비밀번호 재설정(메일), 회원 탈퇴 |

## 기술 스택

- **Language / Framework:** Java 17, Spring Boot 3.4, Spring Security, Spring Data JPA
- **DB / Cache:** MariaDB, Redis (Spring Session)
- **분석 도구:** Syft, Grype (컨테이너 이미지에 포함)
- **Infra / CI·CD:** Docker, Docker Compose, AWS EC2, GitHub Actions (main 브랜치 푸시 시 EC2 자동 배포)
- **문서화·테스트:** Swagger(OpenAPI), JUnit

## 아키텍처

```
Browser ──> Frontend (React) ──/api──> Backend (Spring Boot, :18080)
                                          ├─ MariaDB   (회원, 파일, 구성요소, 스캔 결과)
                                          ├─ Redis     (세션)
                                          ├─ Syft/Grype (구성요소·취약점 분석)
                                          ├─ GitHub API (저장소 분석, 수정 PR)
                                          └─ Build-Verify Worker (별도 EC2, 격리 빌드 검증)
```

### 분석 흐름

1. 파일 업로드 또는 GitHub 저장소 지정
2. 의존성 파일이면 임시 폴더에서 Syft로 SBOM 생성 (YAML SBOM은 JSON으로 변환)
3. Syft로 구성 요소 추출 → Grype로 취약점 분석 → 결과 저장
4. 정책 규칙으로 배포 통과/차단 판정
5. 수정 계획 생성 → ZIP 다운로드 또는 GitHub PR 생성
6. ZIP 프로젝트는 워커에서 빌드 검증 후 결과 반영

## 보안 설계

- **소유자 확인(IDOR 방어):** 파일·결과를 조회·삭제·수정할 때마다 요청한 회원이 소유자인지 확인합니다.
- **비밀번호:** BCrypt로 해시해 저장하고, 로그인 5회 실패 시 10분간 잠급니다.
- **세션 인증:** 로그인 시 세션을 발급하고 Redis에 저장합니다. 세션 쿠키는 HttpOnly, SameSite를 적용하고 HTTPS 환경에서는 Secure를 켭니다. 로그인 여부는 `AuthInterceptor`가 세션의 회원 번호로 확인합니다.
- **CSRF:** 쿠키 기반 CSRF 토큰(`XSRF-TOKEN`)을 쓰고, 필터로 매 요청에 토큰이 내려가게 했습니다.
- **업로드 보호:** 저장 파일명은 서버가 UUID로 정하고 원본 파일명은 검증해서, `../` 같은 경로 조작을 막습니다.
- **GitHub 토큰:** 사용자가 입력한 토큰은 요청이 처리되는 동안에만 쓰고 저장하지 않습니다.
- **격리 워커:** 빌드 검증은 별도 EC2에서 실행하고, IAM 역할을 연결하지 않으며 백엔드 IP에서 오는 요청만 허용합니다.
- **Google 로그인:** 토큰의 대상(aud)을 검증하고, 검증 기준이 없으면 거부합니다.

## 프로젝트 구조

```
src/main/java/com/safelink/backend
├─ config/      보안(Security, CSRF, CORS), 인증 인터셉터, Swagger 설정
├─ controller/  로그인·회원·SBOM 파일·GitHub PR·비밀번호 재설정 API
├─ service/     분석, 수정안 계산, GitHub 연동, 빌드 검증 클라이언트
├─ entity/ Repository/ dto/ exception/
build-verify-worker/  격리 빌드 검증 워커 (Node.js, Squid)
sql/                  스키마와 마이그레이션
```

## API 개요

| 구분 | 엔드포인트 |
|---|---|
| 인증 | `POST /api/signup`, `/api/login`, `/api/logout`, `/api/auth/google`, `GET /api/session`, `GET /api/csrf` |
| 파일 | `POST /api/upload`, `GET /api/files`, `DELETE /api/files/{id}` |
| 분석 결과 | `GET /api/files/{id}/components`, `/scan-results`, `/status`, `/policy-result`, `/fix-plan`, `/fixed-zip` |
| GitHub | `GET /api/github/repos`, `POST /api/github/analyze`, `POST /api/files/{id}/github-pr`, `/github-reanalyze` |
| 계정 | `POST /api/password-reset/request`, `/confirm`, `/api/find-id`, `/api/members/me/withdraw` |

전체 명세는 실행 후 `/swagger-ui/index.html`에서 볼 수 있습니다.

## 실행 방법

```bash
# 1. 환경 변수 준비
cp .env.example .env     # DB, 메일, Google 클라이언트 값을 채웁니다

# 2. 실행 (MariaDB, Redis, Backend)
docker compose up --build
```

- 서버 주소: `http://localhost:18080`
- 필요한 환경 변수: `DB_USERNAME`, `DB_PASSWORD`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `GOOGLE_CLIENT_ID`
- 선택: `COOKIE_SECURE`(HTTPS 운영 시 true), `JPA_DDL_AUTO`
- 빌드 검증 워커는 `build-verify-worker/README.md`를 따라 별도 서버에 설치합니다. 설정하지 않으면 검증 단계만 건너뜁니다.

## 테스트

```bash
./gradlew test
```

회원 가입·탈퇴, 비밀번호 재설정, SBOM 변환, 의존성 파일 판별 테스트가 포함돼 있습니다.

## 개발

팀 프로젝트(4인, PTU-graduate-2026) · 팀 리더, 백엔드 설계 및 개발
