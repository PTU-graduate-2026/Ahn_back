# Safelink 프로젝트 학습 노트

> 면접/포트폴리오용 — "왜 이 기술을 썼고, 어떤 문제를 어떻게 해결했나"를 중심으로 작성.

---

## 1. 프로젝트 개요

**Safelink (서비스명: ZCS, Zero Check SBOM)**: 오픈소스 라이브러리에 숨어있는 알려진 취약점(CVE) 때문에 생기는 소프트웨어 공급망 공격을, 배포 전에 자동으로 걸러주는 도구.

**왜 필요한가**: 요즘 소프트웨어는 직접 짠 코드보다 가져다 쓴 오픈소스 패키지 비중이 훨씬 큼. 그 패키지 중 하나에 알려진 취약점이 있으면 그게 그대로 서비스의 구멍이 됨 — Log4Shell(2021), XZ Utils 백도어(2024) 같은 실제 사고들이 전부 이 경로(직접 짠 코드가 아니라 "가져다 쓴 라이브러리"가 원인). Snyk, GitHub Advanced Security 같은 도구가 있지만 기업/유료 위주라, 개인 개발자·소규모 팀이 쓸 수 있는 무료 도구를 목표로 함.

**어떻게 동작하나**: 프로젝트 zip 업로드 → Syft로 SBOM(소프트웨어 자재명세서) 자동 추출 → Grype로 알려진 CVE와 대조 → 위험도별 분류(Critical/High/Medium/Low) + "배포 가능/차단" 정책 판정 → 자동 수정 zip 제안. 실무 SCA(Software Composition Analysis) 파이프라인을 개인 프로젝트 규모로 재현한 것.

**덧붙이는 이야기**: 정작 이 "보안 도구" 자체에 인증 우회(로그인 없이 전체 API 접근)와 IDOR(남의 SBOM 분석 결과 조회 가능) 취약점이 있었고, 직접 발견해서 고침(14번 항목 참고) — 보안 도구를 만들다가 그 도구 자체의 보안 결함을 찾아 고친 경험.

- 팀 프로젝트 (본인 담당: 백엔드 전반 + 인프라/배포)

**기술 스택**
- Backend: Java 17 + Spring Boot 3.4.2
- DB: MariaDB (AWS RDS)
- ORM: Spring Data JPA
- 보안: Spring Security (세션 기반 인증, CSRF, IDOR 방지)
- 문서화: Swagger (SpringDoc OpenAPI)
- 배포: AWS EC2 — jar를 systemd 서비스로 직접 실행(`docker-compose.yml`은 로컬 개발용이고 운영 배포엔 안 쓰임, 17-2번 항목 참고)
- CI/CD: GitHub Actions (`dev` 브랜치에 머지되면 EC2로 자동 배포)
- 이메일: Spring Mail (Gmail SMTP)

---

## 2. Spring Boot 프로젝트 구조

```
src/main/java/com/safelink/backend/
├── controller/     # HTTP 요청 받는 곳 (입구)
├── service/        # 비즈니스 로직 (핵심)
├── repository/     # DB 접근 (Spring Data JPA)
├── entity/         # DB 테이블과 매핑되는 Java 클래스
├── dto/            # 요청/응답 데이터 형태 정의
└── config/         # 설정 (Security, Swagger 등)
```

### 왜 이렇게 나누나 (레이어드 아키텍처)
각 계층이 역할이 명확히 분리됨 → 유지보수가 쉬움.
예: DB를 MariaDB에서 PostgreSQL로 바꿔도 Repository만 수정하면 됨.
Controller는 "무엇을 받았나"만, Service는 "어떻게 처리하나"만, Repository는 "어떻게 저장하나"만 알면 됨.

---

## 3. Spring Data JPA

### JPA가 뭔가
SQL을 직접 쓰지 않고 Java 객체(Entity)로 DB를 다루는 방식.
`@Entity` 어노테이션이 붙은 클래스가 DB 테이블과 1:1 매핑됨.

```java
@Entity
public class Member {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long membSeq;   // AUTO_INCREMENT PK

    private String membId;
    private String membPw;
    private String email;
}
```

### Spring Data JPA의 장점
Repository 인터페이스만 만들면 기본 CRUD가 자동으로 생성됨.
메서드 이름만으로 쿼리를 만들어줌:

```java
public interface MemberRepository extends JpaRepository<Member, Long> {
    Optional<Member> findByMembId(String membId);   // SELECT * FROM member WHERE memb_id = ?
    Optional<Member> findByEmail(String email);
}
```

---

## 4. Spring Security

### 왜 쓰는가
로그인/인증/권한 체크를 직접 구현하면 보안 취약점이 생기기 쉬움.
Spring Security가 검증된 보안 처리를 제공함.

### 핵심 개념
- **SecurityFilterChain**: 모든 HTTP 요청이 통과하는 필터 체인. 여기서 어떤 경로는 로그인 없이 허용, 어떤 경로는 인증 필요를 설정함.
- **BCryptPasswordEncoder**: 비밀번호를 해시해서 저장. 같은 비밀번호도 매번 다른 해시값이 나와서 안전함 (Rainbow Table 공격 방어).
- **CORS 설정**: 프론트엔드 도메인에서 API 호출을 허용하는 설정.

```java
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/login", "/api/signup").permitAll()  // 로그인/회원가입은 허용
            .anyRequest().authenticated()                               // 나머지는 인증 필요
        )
        .csrf(csrf -> csrf.disable());  // REST API라서 CSRF 비활성화
    return http.build();
}
```

> **실제로는 한동안 `.anyRequest().permitAll()`로 되어 있었음** (개발 편의성 때문에 임시로 열어둔 채 방치). 왜 문제였고 어떻게 고쳤는지는 [14번 섹션](#14-세션-기반-인증--idor-파일-소유권-검증-도입) 참고.

---

## 5. SBOM 분석 기능 (핵심 기능)

### SBOM이 뭔가
Software Bill of Materials — 소프트웨어에 포함된 컴포넌트/라이브러리 목록.
어떤 오픈소스를 쓰고 있는지 파악해서 취약점을 찾는 데 씀.

### 처리 흐름
```
사용자 ZIP 업로드
    → 임시 디렉토리에 압축 해제
    → Syft 실행 (SBOM 추출)
    → Grype 실행 (취약점 스캔)
    → 결과 DB 저장
    → 임시 파일 삭제
```

### 임시 파일 누수 문제
처음에 분석 후 임시 디렉토리를 삭제하는 코드가 없었음.
서버에 파일이 쌓이다가 디스크 풀나는 문제 발생 가능.
`finally` 블록에서 항상 삭제하도록 수정:

```java
Path tempDir = Files.createTempDirectory("safelink-");
try {
    // 분석 로직
} finally {
    FileUtils.deleteDirectory(tempDir.toFile());  // 성공/실패 상관없이 항상 삭제
}
```

**면접 포인트**: "리소스 관리를 신경 썼습니다. 예외가 발생해도 임시 파일이 쌓이지 않도록 try-finally로 정리 코드를 보장했습니다."

### nginx 파일 업로드 용량 제한
대용량 ZIP 업로드 시 nginx에서 `413 Request Entity Too Large` 에러 발생.
Spring Boot 설정뿐만 아니라 nginx에서도 허용 용량을 늘려야 함:

```nginx
# nginx.conf
client_max_body_size 100M;
```

```yaml
# application.yml
spring:
  servlet:
    multipart:
      max-file-size: 100MB
      max-request-size: 100MB
```

**배운 것**: 요청이 Spring Boot까지 가기 전에 nginx가 먼저 거름. 설정은 두 곳 다 해야 함.

---

## 6. 이메일 기능 (비밀번호 재설정 / 아이디 찾기)

### 왜 Gmail SMTP를 썼나
SendGrid 같은 유료 서비스 대신 Gmail을 쓰면 무료로 이메일 발송 가능.
단, Gmail 계정 비밀번호가 아닌 **앱 비밀번호**를 발급받아서 써야 함.
(Google 보안 정책상 2차 인증 계정은 직접 비밀번호로 SMTP 접속 불가)

```yaml
spring:
  mail:
    host: smtp.gmail.com
    port: 587
    username: ${GMAIL_USERNAME}
    password: ${GMAIL_APP_PASSWORD}  # 앱 비밀번호 (16자리)
    properties:
      mail.smtp.auth: true
      mail.smtp.starttls.enable: true
```

### 비밀번호 재설정 흐름
```
1. 사용자 이메일 입력
2. 랜덤 토큰 생성 → DB 저장 (만료시간 포함)
3. 토큰 포함한 링크를 이메일로 발송
4. 사용자가 링크 클릭 → 토큰 유효성 검증
5. 새 비밀번호 입력 → BCrypt 해시 후 저장
6. 사용한 토큰 삭제
```

**보안 포인트**: 토큰에 만료시간을 두는 이유 — 토큰이 유출됐을 때 무기한 유효하면 안 되기 때문.

---

## 7. Google OAuth 로그인

### OAuth가 뭔가
"구글 계정으로 로그인" 버튼을 구현하는 방법.
사용자가 우리 서비스에 구글 비밀번호를 주는 게 아니라, 구글에서 인증하고 "이 사용자가 맞습니다"를 확인해줌.

### 흐름
```
1. 프론트 → Google 로그인 페이지로 이동
2. 사용자 구글 계정으로 로그인
3. Google → 우리 서버로 id_token 전달
4. 우리 서버 → Google API로 id_token 검증
5. 구글 계정 정보(이메일 등) 추출 → 우리 DB에서 계정 찾기 or 생성
6. 세션/토큰 발급 후 로그인 처리
```

---

## 8. CI/CD (GitHub Actions + Jenkins)

### 왜 CI/CD를 구축했나
코드를 수정할 때마다 서버에 직접 접속해서 빌드/배포하는 건 시간 낭비고 실수하기 쉬움.
CI/CD로 자동화하면 `git push`만 하면 자동으로 테스트→빌드→배포까지 됨.

### GitHub Actions 역할
- `main` 브랜치에 push되면 자동 실행
- Gradle로 빌드 → JAR 파일 생성 → EC2에 SSH로 전송 → 서버 재시작

**프론트엔드도 같은 패턴**(`.github/workflows/deploy-frontend.yml`, `gwangyeon7`/`dev`/`main` push 시 실행):
1. 코드 체크아웃 → Node 20 설치 → `npm ci` → `npm run build`(이때 `VITE_GOOGLE_CLIENT_ID` 등 GitHub Secrets를 빌드에 주입)
2. GitHub Secrets에 저장된 SSH 키로 프론트 EC2 접속 권한 확보
3. `scripts/deploy-frontend.sh` 실행: `dist/`를 `~/releases/<빌드번호>/`에 올린 뒤 `~/Ahn_front/dist/`를 그걸로 원자적 교체, 최근 5개 릴리스만 남기고 이전 건 자동 삭제(롤백 대비)
4. SSH 키 삭제

**이게 없었다면** 정연이가 머지할 때마다 직접: 로컬에서 `dev` pull → 환경변수 맞춰서 `npm run build` → `dist/`를 scp/rsync로 EC2에 업로드 → SSH 들어가서 기존 폴더 교체, 이 과정을 손으로 반복해야 했음. `git push`(머지) 한 번으로 이 전체가 자동화된 게 GitHub Actions의 역할.

### SSH 타임아웃 문제
GitHub Actions에서 EC2로 SSH 연결 시 타임아웃 발생.
원인: **AWS 계정이 만료**되어 EC2가 중지됨.
→ AWS Free tier는 계정 생성 후 6개월 또는 크레딧 소진 시 만료됨.

**배운 것**: CI/CD 파이프라인 자체 문제가 아닌 인프라 문제일 수 있음. 에러 메시지만 보지 말고 인프라 상태도 함께 확인해야 함.

### Jenkins 역할
더 복잡한 파이프라인 (빌드 → 테스트 → 스테이징 배포 → 프로덕션 배포)을 Jenkinsfile로 관리.

```groovy
pipeline {
    agent any
    stages {
        stage('Build') { ... }
        stage('Test') { ... }
        stage('Deploy') { ... }
    }
}
```

---

## 9. Docker

### 왜 Docker를 쓰는가
"내 컴퓨터에서는 되는데 서버에서 안 된다"는 문제를 없애줌.
Docker 이미지에 앱 실행에 필요한 것(JDK, 설정 등)을 다 담아서, 어디서나 같은 환경으로 실행.

```dockerfile
FROM openjdk:17-jdk-slim
COPY build/libs/*.jar app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

### docker-compose
여러 컨테이너(백엔드 앱 + DB)를 한 번에 관리:

```yaml
services:
  app:
    build: .
    ports:
      - "8080:8080"
    depends_on:
      - db
  db:
    image: mariadb:10.11
    environment:
      MYSQL_ROOT_PASSWORD: ${DB_PASSWORD}
```

---

## 10. @Scheduled (모니터링 자동화)

Spring의 스케줄러로 특정 시간에 자동으로 코드 실행.

```java
// 매일 오전 9시에 모니터링 실행
@Scheduled(cron = "0 0 9 * * *")
public void runMonitoring() {
    // 모니터링 로직
}
```

### cron 표현식 읽는 법
`0 0 9 * * *` → 초(0) 분(0) 시(9) 일(*) 월(*) 요일(*)
= 매일 오전 9시 0분 0초

**실수했던 것**: 처음에 `initialDelay = 30000, fixedDelay = Long.MAX_VALUE`로 설정 — 서버 시작 30초 후 한 번만 실행하는 테스트 모드로 두고 프로덕션에 배포할 뻔함. cron으로 변경해서 해결.

---

## 11. 환경변수 관리

코드에 DB 비밀번호, API 키 등을 직접 쓰면 GitHub에 올라갈 때 노출됨.
`application.yml`에서 환경변수로 참조:

```yaml
spring:
  datasource:
    url: ${DB_URL}
    username: ${DB_USERNAME}
    password: ${DB_PASSWORD}
```

`.env.example` 파일로 어떤 환경변수가 필요한지만 공유하고, 실제 값이 든 `.env`는 `.gitignore`에 추가.

---

## 12. 트러블슈팅 기록

| 문제 | 원인 | 해결 |
|------|------|------|
| GitHub Actions SSH 타임아웃 | AWS 계정 만료 → EC2 중지 | AWS 계정 재활성화 |
| ZIP 업로드 실패 (413 에러) | nginx 용량 제한 기본값 1MB | nginx + Spring Boot 둘 다 용량 설정 |
| 분석 임시 파일 누수 | finally 블록 없음 | try-finally로 항상 삭제 보장 |
| 모니터링이 하루에 한 번만 | initialDelay 설정 그대로 배포 | cron 표현식으로 변경 |
| 로그인 응답에 membSeq 누락 | DTO에 필드 안 넣음 | DTO에 membSeq 추가 |
| /api/dashboard/summary 404 | URL 매핑 오류 | Controller RequestMapping 수정 |
| 프론트 API 주소 하드코딩 | 배포 환경에서 localhost 그대로 | 환경변수로 BASE_URL 분리 |
| Grype DB 다운로드 중 "No space left on device" | EC2 루트 볼륨(8GiB)이 Grype DB(~1.7GB)를 수용 불가 | 별도 2GiB EBS 볼륨 생성 후 심볼릭 링크로 캐시 경로 분리 |
| CI/CD 배포 후 롤백 반복 | t3.micro에서 Spring Boot 기동이 60초 초과 | 헬스체크 대기 시간을 총 2분으로 늘리고 curl로 체크 방식 변경 |
| 배포 후 DB 연결 실패 (Connection refused) | systemd에 환경변수 미설정으로 localhost:3306 시도 | systemd 서비스 파일에 `Environment=` 직접 주입 |
| Google 로그인 404 | `/api/auth/google` 엔드포인트가 git에 커밋 안 됨 | 엔드포인트 재구현 후 커밋 |
| Google 로그인 500 | 신규 회원 생성 시 `MEMB_EMAIL` 컬럼 미설정 | `setMembEmail(email)` 호출 추가 |
| `fileSeq`만 알면 남의 SBOM 분석 결과 조회 가능 (IDOR) | 소유권 검증 없이 `fileSeq`만으로 조회 | 세션 기반 인증 + `requireOwnedFile`로 소유권 검증 ([14번](#14-세션-기반-인증--idor-파일-소유권-검증-도입)) |
| `membSeq` 파라미터 생략 시 전체 회원 데이터 반환 | `findFilesForMember`가 null이면 전체 조회하도록 되어 있었음 | null 분기 제거, 세션값만 사용 |
| GitHub PAT가 채팅/세션 로그에 반복 노출 | 토큰을 텍스트로 직접 다루다 실수로 노출, 실제 EC2 배포에 쓰이던 토큰을 "테스트용 1주일짜리"로 착각 | `~/.git-credentials`에서 실제 사용 중인 값을 재확인 후 신규 토큰으로 교체, 노출된 값 전부 GitHub에서 폐기 |
| `systemctl cat`으로 DB/메일 비밀번호가 평문 노출 | systemd 서비스 파일에 `Environment=`로 실제 값을 직접 기입해둠 | 비밀번호 교체 + `EnvironmentFile`(`/etc/safelink/safelink.env`, `chmod 600`)로 분리 |
| 최신 병합 코드 배포 시 `Ambiguous mapping` 예외로 부팅 실패 | git으로 추적되지 않는 예전 프로토타입 파일(`GoogleAuthController`/`GoogleAuthService`)이 서버에만 남아있다가, 정식 병합된 `LoginController.googleLogin`과 같은 경로(`POST /api/auth/google`)에서 충돌 | `git status --porcelain`으로 미추적 파일 확인 후 삭제, 정식 구현만 남기고 재빌드 |
| Grype DB가 8주간 안 갱신돼 전체 스캔이 계속 FAILED | grype-cache 전용 EBS 볼륨이 2GiB뿐이라 DB 갱신(다운로드+hydrate)에 필요한 여유 공간을 확보 못해, 매일 새벽 돌던 자동 갱신 cron이 조용히 실패하고 있었음 | 볼륨을 8GiB로 확장 후 `resize2fs`로 파일시스템 확장, 수동 갱신 성공 확인 후 기존 cron이 정상 작동함을 확인 |
| SBOM zip 업로드가 일정 용량(약 1MB)부터 실패 | multipart 업로드 제한을 코드/설정에 명시하지 않아 Spring Boot 기본값(1MB)이 그대로 적용됨 | `SPRING_SERVLET_MULTIPART_MAX_FILE_SIZE`/`MAX_REQUEST_SIZE` 환경변수로 50MB로 상향 (재배포 없이 즉시 반영) |

---

## 13. 면접에서 쓸 수 있는 포인트

**"레이어드 아키텍처를 적용했습니다"**
> Controller/Service/Repository를 분리해서 각 계층의 역할을 명확히 했습니다. 덕분에 DB 관련 변경이 생겨도 Repository 계층만 수정하면 됩니다.

**"CI/CD 파이프라인을 직접 구축했습니다"**
> GitHub Actions로 push 시 자동 빌드/배포를 구성했습니다. 배포 자동화로 수동 배포 실수를 없앴습니다.

**"보안을 고려한 개발을 했습니다"**
> 비밀번호는 BCrypt로 해시 저장, API 키는 환경변수로 분리, Spring Security로 인증/인가를 처리했습니다.

**"장애 격리를 고려했습니다"**
> SBOM 분석 중 예외가 발생해도 임시 파일이 쌓이지 않도록 try-finally로 정리 코드를 보장했습니다.

**"인프라 트러블슈팅 경험이 있습니다"**
> CI/CD 파이프라인 SSH 타임아웃 발생 시, 코드 문제가 아닌 AWS 계정 만료로 EC2가 중지된 것을 파악하고 계정 재활성화로 해결했습니다.

**"디스크/스토리지 문제를 진단하고 해결한 경험이 있습니다"**
> Grype 취약점 DB(~1.7GB) 다운로드 시 EC2 루트 볼륨(8GiB)이 꽉 차는 문제가 발생했습니다. 볼륨 전체 확장(비용 부담) 대신, AWS 콘솔에서 2GiB EBS 볼륨을 별도로 생성해 연결하고 심볼릭 링크로 Grype 캐시 경로만 새 볼륨으로 우회시켰습니다. Grype 코드나 설정은 전혀 건드리지 않고 인프라 레벨에서만 해결한 사례입니다.

**"CI/CD 헬스체크 설계 경험이 있습니다"**
> t3.micro 환경에서 Spring Boot 기동 시간이 60초를 넘는 경우가 있어 헬스체크가 계속 실패했습니다. `/dev/tcp` 방식 대신 `curl`로 체크 방식을 바꾸고, 초기 30초 대기 + 최대 90초 추가 대기로 늘려서 해결했습니다. "서비스가 active 상태여도 포트가 아직 안 열려있을 수 있다"는 점을 직접 겪은 사례입니다.

**"CI/CD 도입 후 환경변수 누락 문제를 해결했습니다"**
> 기존 수동 배포에서는 셸 세션의 환경변수를 써서 DB 연결이 됐는데, GitHub Actions CI/CD 도입 후 systemd가 그 환경변수를 모르는 상태로 JAR을 실행해서 localhost:3306 연결 실패가 발생했습니다. 코드 재배포 없이 systemd 서비스 파일에 `Environment=` 항목으로 주입해서 해결했고, Spring Boot의 relaxed binding(`SPRING_DATASOURCE_URL` → `spring.datasource.url` 자동 매핑)을 활용했습니다.

---

## 14. 세션 기반 인증 + IDOR(파일 소유권 검증) 도입

### 뭘 발견했나
코드 리뷰 중 세 가지가 겹쳐서 "로그인 없이 남의 SBOM 분석 데이터를 볼 수 있는" 상태였다는 걸 확인함.

1. `SecurityConfig`가 `.anyRequest().permitAll()`로 되어 있어서 `/api/**` 전체가 로그인 없이 열려 있었음.
2. `SbomFileController`의 `getScanResults`/`getFileStatus`/`getComponents`/`getFixPlan`/`getPolicyResult`/`downloadFixedZip`이 `fileSeq` 하나만 받고 그 파일이 요청자 소유인지 전혀 확인하지 않았음 → 남의 `fileSeq`를 숫자만 바꿔가며 넣으면(IDOR) 전부 조회 가능.
3. `getFiles`/`getDashboardSummary`는 `membSeq`를 `@RequestParam(required = false)`로 받았는데, 서비스 쪽 `findFilesForMember`가 `membSeq == null`이면 **전체 회원의 파일을 반환**하도록 되어 있었음. 즉 파라미터를 아예 생략하면 전체 유저의 분석 데이터가 한 번에 다 나옴 — IDOR보다 더 심한, ID 추측조차 필요 없는 전체 덤프.

프론트도 같은 문제를 그대로 갖고 있었음: `currentUser.ts`가 로그인 후 받은 `membSeq`를 그냥 `localStorage`에 저장해두고, 그걸 그대로 요청 파라미터로 실어 보내는 구조였음. 즉 "인증"이 서버 세션이 아니라 브라우저에 저장된 숫자 하나였고, devtools로 그 값을 바꾸면 다른 사람 행세가 가능했음.

### 왜 문제인가
"내가 업로드한 SBOM 결과만 나만 볼 수 있어야 한다"는 이 서비스의 가장 기본적인 전제가 깨져 있었음. SBOM 분석 결과에는 회사/개인 프로젝트의 의존성 목록과 취약점 정보가 그대로 담기기 때문에, 이력서/포트폴리오에 올리기 전에 반드시 막아야 하는 수준이라고 판단.

### 어떻게 고쳤나

**1. 세션 기반 인증으로 전환**
JWT 대신 `HttpSession`을 선택함. 서버가 한 대뿐이고(로드밸런싱 없음) Spring이 세션을 기본 지원해서 구현이 짧고, 이 프로젝트 규모에서 JWT까지 갈 이유가 없었음.

```java
// LoginController - 로그인/구글로그인 성공 시 세션에 membSeq 저장
private void bindSessionIfSuccess(ApiResponse result, HttpServletRequest request) {
    if (result.isSuccess() && result.getData() instanceof Map) {
        Object membSeq = ((Map<?, ?>) result.getData()).get("membSeq");
        if (membSeq != null) {
            request.getSession(true).setAttribute("membSeq", ((Number) membSeq).longValue());
        }
    }
}
```

**2. AuthInterceptor로 `/api/**` 전체를 세션 없으면 401**
Spring Security의 인증 매니저를 새로 구성하는 대신, `HandlerInterceptor` 하나로 "세션에 membSeq 있는지"만 확인하는 가벼운 방식을 택함. 로그인/회원가입/구글로그인/아이디찾기/비번재설정만 예외로 열어둠.

```java
@Component
public class AuthInterceptor implements HandlerInterceptor {
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        HttpSession session = request.getSession(false);
        if (session == null || session.getAttribute("membSeq") == null) {
            response.setStatus(401);
            // ApiResponse 형태로 401 응답
            return false;
        }
        return true;
    }
}
```

**3. fileSeq 엔드포인트마다 소유권 검증**
`fileSeq`를 조회할 때마다 그 파일의 `membSeq`가 세션의 `membSeq`와 같은지 확인하는 공통 메서드를 하나 만들어서 모든 파일 조회 엔드포인트 앞단에 붙임.

```java
private SbomFile requireOwnedFile(Long fileSeq, Long requesterMembSeq) {
    SbomFile file = sbomFileRepository.findById(fileSeq)
            .orElseThrow(() -> new FileAccessDeniedException("파일 정보를 찾을 수 없습니다."));
    if (!file.getMembSeq().equals(requesterMembSeq)) {
        throw new FileAccessDeniedException("본인 소유의 파일만 조회할 수 있습니다.");
    }
    return file;
}
```
존재하지 않는 fileSeq와 남의 fileSeq를 **똑같은 예외/메시지**로 처리함 — 응답 차이로 "이 번호는 존재는 한다"는 정보가 새어나가지 않게 하기 위함. `FileAccessDeniedException`은 `@RestControllerAdvice`에서 잡아 403으로 변환.

**4. 전체 덤프 버그 제거**
`findFilesForMember`의 "membSeq가 null이면 전체 반환" 분기를 없애고, 컨트롤러도 `membSeq`를 더 이상 클라이언트 파라미터로 받지 않고 세션에서만 꺼내도록 바꿈.

**5. 프론트: localStorage 값을 인증 근거로 안 씀**
`axiosInstance`에 `withCredentials: true`를 켜서 세션 쿠키(JSESSIONID)가 요청마다 자동으로 실리게 하고, `SbomApi.ts`에서 `membSeq`를 쿼리 파라미터/폼 필드로 직접 보내던 부분을 전부 제거함. `localStorage`의 `membSeq`는 이제 화면 표시용으로만 남고, 실제 신원 확인은 서버 세션이 함.

**6. CORS도 같이 좁힘**
`allowedOrigins("*")`는 `allowCredentials(true)`(세션 쿠키 전송)와 함께 쓸 수 없어서(브라우저가 차단) 어차피 손대야 했음. 처음엔 배포 서버 IP도 origin 목록에 넣었는데, 실제 배포 구조를 다시 확인해보니 nginx가 `/api/`를 백엔드로 프록시하는 구조라 운영 환경에서는 브라우저가 항상 프론트 origin 하나로만 요청함(same-origin, CORS 프리플라이트 자체가 안 걸림). 그래서 배포 origin은 빼고 프론트 dev 서버(`localhost:5173`, nginx 안 거치고 백엔드에 직접 요청하는 경우)만 남김. 프론트/백엔드가 별도 도메인으로 브라우저에서 직접 통신하게 되면 그때 추가하면 됨.

### 알아둘 한계
- (해결됨, 아래 14-1 참고) 처음엔 세션이 서버 메모리에만 있어서 재시작하면 로그인이 다 풀리는 문제가 있었음 — 로컬 개발 중 IntelliJ로 백엔드를 자주 재시작하다 보니 바로 체감돼서, Redis로 세션을 옮겨서 해결함.
- `AuthInterceptor`는 "로그인했는지"만 확인하고 "이 사람이 이 리소스의 주인인지"는 각 서비스 메서드가 개별적으로 확인하는 구조라, 새 `fileSeq` 기반 엔드포인트를 추가할 때마다 `requireOwnedFile` 호출을 빼먹지 않도록 신경 써야 함(자동으로 강제되지 않음).
- (해결됨, 16번 참고) CSRF는 한동안 비활성화 상태였음 — 세션 쿠키 기반 인증에서는 원래 CSRF 방어가 중요한데, REST API + 프론트가 별도 오리진이라는 점만 믿고 있었음. 이후 SPA용 쿠키 방식으로 재활성화함.

### 14-1. (추가) 세션을 Redis로 이전 — 서버 재시작해도 로그인 유지

**뭘 했나**: `HttpSession`이 기본적으로 서버 메모리(WAS의 세션 저장 영역)에만 있다 보니, 로컬에서 IntelliJ로 백엔드를 재시작할 때마다 로그인이 풀리는 걸 직접 겪었음. `spring-session-data-redis`를 추가해서 세션을 Redis에 저장하도록 바꿈.

```gradle
implementation 'org.springframework.boot:spring-boot-starter-data-redis'
implementation 'org.springframework.session:spring-session-data-redis'
```

```properties
spring.session.store-type=redis
spring.data.redis.host=${REDIS_HOST:127.0.0.1}
spring.data.redis.port=${REDIS_PORT:6379}
server.servlet.session.timeout=1800s
```

**왜 이렇게 했나**: 로컬 개발 불편함이기도 하지만, 실제로는 운영 환경에서 더 중요한 문제임. 서버 메모리에만 세션이 있으면 배포(재시작)할 때마다 로그인해있던 모든 사용자가 강제 로그아웃됨. 서버를 여러 대로 늘렸을 때도 문제가 되는데(한 서버에 로그인했는데 다른 서버가 요청을 받으면 세션을 모름), Redis처럼 여러 서버가 공유하는 외부 저장소에 세션을 두면 두 문제 다 해결됨.

**어떻게 동작하나**: `spring-session-data-redis`가 클래스패스에 있고 `spring.session.store-type=redis`가 설정되면, 스프링이 `HttpSession` 구현체를 Redis 기반으로 자동 교체함. 코드에서 `request.getSession()`을 쓰는 부분(`LoginController`, `AuthInterceptor`, `SbomFileController`)은 전혀 안 건드렸는데도 동작 방식만 바뀜 — Redis에 세션 데이터가 직렬화되어 저장되고, 쿠키에 담긴 세션 ID로 Redis에서 조회하는 방식.

**알아둘 한계**: 배포 서버에도 Redis가 떠 있어야 함 — 로컬은 Homebrew로 이미 설치돼 있었지만, EC2에는 별도로 설치/설정이 필요할 수 있음(`REDIS_HOST` 환경변수로 위치 지정). Redis 자체가 다운되면 로그인 기능 전체가 죽는 새로운 단일 장애점(SPOF)이 생긴 것도 트레이드오프로 인지하고 있어야 함.

**면접에서 말할 포인트**: "로컬 개발 중 백엔드를 재시작할 때마다 세션이 날아가는 걸 겪고, 이게 로컬 불편함이 아니라 운영 배포 시 전체 사용자 로그아웃, 서버 여러 대 운영 시 세션 불일치로 이어지는 문제라는 걸 파악했습니다. Spring Session + Redis로 세션 저장소를 외부화해서 해결했고, 기존 `HttpSession` 기반 코드는 전혀 수정하지 않고 설정만으로 교체할 수 있다는 점도 확인했습니다."

### 면접에서 말할 포인트
> "코드 리뷰 중에 `/api/**` 엔드포인트가 로그인 없이 `permitAll()`로 열려 있고, `fileSeq` 소유권 검증이 없어서 번호만 바꾸면 다른 사용자의 SBOM 취약점 분석 결과를 볼 수 있는 IDOR을 발견했습니다. 더 살펴보니 `membSeq` 파라미터를 생략하면 아예 전체 회원의 데이터가 한 번에 반환되는, IDOR보다 심한 전체 덤프 버그도 있었습니다. 세션 기반 인증(HttpSession)과 인터셉터로 로그인을 강제하고, 파일 조회마다 소유권을 검증하는 공통 메서드를 추가해서 막았습니다. 존재하지 않는 fileSeq와 남의 fileSeq를 같은 응답으로 처리해서 정보 노출도 최소화했습니다."

---

## 15. Grype 캐시 경로 하드코딩 - 로컬/배포 환경 이식성 버그

### 뭘 발견했나
위 IDOR 수정을 로컬에서 라이브 검증하던 중, 파일 업로드 후 분석이 계속 FAILED로 끝나는 걸 발견함. 로그를 보니 `GRYPE_DB_CACHE_DIR`가 `/mnt/grype-cache`로 하드코딩되어 있었음 — 이건 배포 서버(EC2)에 예전에 EBS 볼륨을 `/mnt`에 마운트해서 만든 경로("Grype DB 다운로드 중 No space left on device" 문제를 해결했던 그 트러블슈팅, 12번 항목 참고)인데, 로컬 macOS는 `/`(루트) 자체가 read-only라 `/mnt`를 만들 수조차 없어서 매번 분석이 실패했음.

### 왜 문제인가
당장은 로컬 개발이 막히는 문제였지만, 더 근본적으로는 "배포 환경 전제를 코드에 하드코딩해두면 다른 환경(로컬, 다른 개발자 PC, CI 등)에서 재현이 안 된다"는 이식성 문제. 새로 합류하는 팀원이 로컬에서 이 기능을 테스트하려 할 때마다 똑같이 막혔을 것.

### 어떻게 고쳤나
경로를 하드코딩하는 대신, 배포 환경 기본값(`/mnt/grype-cache`)을 유지하되 그 경로를 못 쓰는 환경이면 자동으로 홈 디렉토리 밑으로 대체하도록 함 — 별도 환경변수 설정 없이도 로컬/배포 둘 다 동작.

```java
@Value("${app.grype.cache-dir}")  // 기본값: /mnt/grype-cache (GRYPE_CACHE_DIR 환경변수로 오버라이드 가능)
private String configuredGrypeCacheDir;

private String resolveGrypeCacheDir() {
    File configured = new File(configuredGrypeCacheDir);
    boolean usable = (configured.exists() || configured.mkdirs()) && configured.canWrite();
    if (usable) return configuredGrypeCacheDir;

    // /mnt 자체가 read-only인 환경(로컬 macOS 등) -> 홈 디렉토리로 자동 대체
    String fallback = System.getProperty("user.home") + "/.cache/grype";
    new File(fallback).mkdirs();
    return fallback;
}
```

**왜 "환경변수로 로컬 값을 알려주기" 대신 자동 판단을 택했나**: 처음엔 `GRYPE_CACHE_DIR` 환경변수로 로컬/배포를 구분하려 했는데, 이러면 "배포할 때 이 환경변수 설정하는 걸 잊어버리면?"이라는 문제가 남음. 사람이 매번 기억해야 하는 설정 대신, 코드가 실제로 그 경로를 쓸 수 있는지 시도해보고 판단하게 만들면 실수할 여지 자체가 없어짐.

### 알아둘 한계
- 이 자동 판단은 첫 호출 시 한 번만 계산해서 캐싱함(`resolvedGrypeCacheDir` 필드) — 서버 실행 중에 마운트 상태가 바뀌는 경우는 고려 안 함(그럴 일이 거의 없어서 의도적으로 단순하게 둠).
- `/usr/local/bin/syft`, `/usr/local/bin/grype` 실행 파일 경로는 여전히 하드코딩 상태. Apple Silicon 로컬 환경은 Homebrew가 `/opt/homebrew/bin`에 설치해서 심볼릭 링크를 수동으로 걸어줘야 했음 — 이것도 같은 종류의 "배포 환경(인텔/리눅스) 전제가 코드에 박혀있는" 문제라 다음에 손볼 후보.

### 면접에서 말할 포인트
> "로컬에서 라이브 테스트하다가 인프라 경로가 하드코딩돼 있어서 로컬 macOS에서는 원천적으로 실행이 안 되는 걸 발견했습니다. 환경변수로 값을 분기하는 대신, 코드가 그 경로를 실제로 쓸 수 있는지 확인해서 안 되면 자동으로 대체 경로를 쓰도록 만들어서, 사람이 배포 때마다 설정을 챙겨야 하는 부담 자체를 없앴습니다."

---

## 16. CSRF 보호 재활성화 (SPA 쿠키 방식)

### 뭘 발견했나
14번에서 세션 쿠키 기반 인증으로 전환하면서 `SecurityConfig`에 `.csrf(csrf -> csrf.disable())`가 그대로 남아 있었음. 세션 쿠키(JSESSIONID)로 로그인 상태를 유지하는 구조에서는 CSRF(다른 사이트가 로그인된 사용자의 브라우저를 통해 몰래 요청을 보내는 공격) 방어가 필수인데, 이게 꺼진 채로 방치되어 있었음.

### 왜 문제인가
쿠키 기반 인증의 특성상 브라우저는 요청이 어디서 왔든(우리 프론트든, 공격자가 만든 다른 사이트든) 자동으로 세션 쿠키를 같이 보낸다. CSRF 방어가 없으면, 로그인된 사용자가 공격자가 만든 페이지를 열기만 해도 그 페이지가 우리 서버에 상태 변경 요청(예: 비밀번호 변경, 파일 삭제)을 몰래 보낼 수 있고 서버는 이를 본인 요청으로 착각함.

### 어떻게 고쳤나
Spring Security 6의 기본 CSRF는 서버 렌더링 템플릿을 전제로 하고 있어서, 순수 REST API + SPA 조합에서는 그대로 켜면 두 가지 문제가 생김: (1) 아무도 `CsrfToken`을 읽지 않으면 쿠키 자체가 응답에 안 실림(지연 로딩), (2) 기본 요청 핸들러가 매 요청마다 토큰을 다르게 인코딩해서 프론트가 쿠키 값을 그대로 재사용하는 방식과 안 맞음.

**1. SPA에 맞는 CSRF 저장소/핸들러로 교체**
```java
CookieCsrfTokenRepository csrfTokenRepository = CookieCsrfTokenRepository.withHttpOnlyFalse();
// HttpOnly=false여야 프론트 JS(axios)가 쿠키 값을 읽어서 헤더에 실어 보낼 수 있음

CsrfTokenRequestAttributeHandler csrfRequestHandler = new CsrfTokenRequestAttributeHandler();
// 기본 핸들러(Xor 인코딩)는 SPA의 "쿠키 값을 그대로 헤더에 실어 보내는" 단순한 방식과 안 맞아서 교체

http.csrf(csrf -> csrf
        .csrfTokenRepository(csrfTokenRepository)
        .csrfTokenRequestHandler(csrfRequestHandler));
```

**2. 매 요청마다 토큰을 강제로 "읽어서" 쿠키가 실제로 내려가게 하는 필터**
```java
public class CsrfCookieFilter extends OncePerRequestFilter {
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) {
        CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (csrfToken != null) csrfToken.getToken(); // 이 호출 자체가 트리거
        chain.doFilter(request, response);
    }
}
// SecurityConfig에 등록: .addFilterAfter(new CsrfCookieFilter(), BasicAuthenticationFilter.class)
```

**3. 워밍업 엔드포인트 추가**
로그인 자체가 CSRF 검사 대상(POST)인데, 앱을 처음 켠 시점엔 아직 토큰 쿠키가 없어서 첫 로그인 요청이 항상 막힘. 그래서 프론트가 앱 시작 시 한 번 호출해서 쿠키부터 받아두는 `GET /api/csrf`를 추가하고, `AuthInterceptor` 예외 목록에도 넣음(로그인 전에 호출되므로 인증 필요 없음).

**4. 프론트: 쿠키를 읽어서 헤더로 보내도록 설정**
```ts
export const axiosInstance = axios.create({
  baseURL: BASE_URL,
  withCredentials: true,
  withXSRFToken: true, // 로컬 개발은 프론트(5173)/백엔드(18080) 포트가 달라서 이 옵션 없이는 axios가 자동으로 쿠키를 안 읽음
});
```
`App.tsx`에서 최초 마운트 시 `GET /api/csrf`를 한 번 호출해서 쿠키를 미리 받아둠.

### 라이브 검증
- `curl -X POST /api/login` (쿠키/토큰 없이) → `403 Forbidden` 확인. 동시에 `Set-Cookie: XSRF-TOKEN=...`이 응답에 실려 옴(다음 요청부터는 이 토큰을 쓰라는 뜻).
- 실제 브라우저(프론트)로 로그인 → 정상 성공, 대시보드 정상 로드. 즉 방어는 켜졌지만 실제 사용자 플로우는 안 깨짐.

### 알아둘 한계
- 로컬 개발 환경(프론트 5173, 백엔드 18080)은 서로 다른 포트라 엄밀히는 cross-origin이라서 `withXSRFToken: true`가 필요했음. 운영 환경은 nginx가 같은 origin으로 프록시하는 구조라 이 옵션이 없어도 동작은 하지만, 로컬/운영 동작을 통일하기 위해 켜둠.
- CSRF 쿠키 자체는 `HttpOnly=false`라 XSS에 취약한 페이지가 있다면 토큰을 탈취당할 수 있음(CSRF 방어와 XSS 방어는 별개 문제). XSS 자체를 막는 건 이 작업의 범위 밖.

### 면접에서 말할 포인트
> "세션 쿠키 기반 인증으로 바꾸면서 CSRF 방어가 꺼진 채로 남아있던 걸 발견해서 재활성화했습니다. Spring Security 6의 기본 CSRF 설정은 서버 렌더링을 전제로 해서 순수 REST API + SPA 구조에서는 토큰 쿠키 자체가 안 내려가는 문제가 있다는 걸 확인하고, SPA에 맞는 쿠키 저장소/요청 핸들러로 교체하고 워밍업 엔드포인트를 추가해서 해결했습니다. curl로 토큰 없는 요청이 403으로 막히는 것과 실제 프론트 로그인은 정상 동작하는 것 둘 다 라이브로 검증했습니다."

---

## 17. 운영 배포 후 발견한 두 가지 환경 차이 버그 (CORS origin 누락 / Redis 미설치)

CSRF까지 마치고 실제 EC2에 배포한 뒤 라이브로 확인하다가, 로컬에서는 안 보이던 문제 두 개를 발견함. 둘 다 "로컬은 되는데 운영은 안 되는" 전형적인 환경 차이 버그.

### 17-1. CORS 허용 origin에 운영 도메인이 빠져 있었음

**뭘 발견했나**: 배포 후 브라우저 콘솔에 `Invalid CORS request`와 함께 로그인 요청이 403으로 막힘. `SecurityConfig`의 `corsConfigurationSource()`에 `http://localhost:5173`만 등록돼 있고 실제 운영 도메인(`https://zerocheck-sbom.store`)이 빠져 있었음.

**왜 이게 문제였는지(생각보다 헷갈렸던 부분)**: "프론트/백엔드가 같은 origin이면 브라우저가 CORS 프리플라이트 자체를 안 한다"고 가정하고 있었는데, 최신 브라우저는 POST 같은 상태 변경 요청에는 same-origin이어도 `Origin` 헤더를 붙이는 경우가 있음. Spring의 `CorsFilter`는 요청에 `Origin` 헤더가 있으면(진짜 cross-origin인지 여부와 무관하게) 그 값을 허용 목록과 대조하는데, 목록에 없으면 `403 Invalid CORS request`로 막아버림. 로컬 개발(포트가 달라 확실히 cross-origin)에서는 애초에 origin을 등록해뒀으니 문제가 없었고, 운영에서만 처음 드러남.

**어떻게 고쳤나**: `allowedOrigins`에 운영 도메인을 추가.
```java
configuration.setAllowedOrigins(java.util.Arrays.asList(
        "http://localhost:5173",
        "https://zerocheck-sbom.store"
));
```

**알아둘 한계**: 앞으로 도메인이 바뀌거나(서브도메인 추가 등) origin이 늘어나면 이 목록을 또 手동으로 갱신해야 함 — 잊어버리기 쉬운 지점이라, 환경변수로 빼는 것도 다음 개선 후보.

### 17-2. 세션 저장소(Redis)가 EC2에 실제로 설치돼 있지 않았음

**뭘 발견했나**: `application.properties`에 `spring.data.redis.host=${REDIS_HOST:127.0.0.1}`로 기본값을 로컬호스트로 잡아뒀는데, 실제 EC2에는 Redis 자체가 설치가 안 되어 있었음(로컬 macOS는 Homebrew로 이미 떠 있어서 이 문제를 로컬에서는 발견할 수 없었음). 로그인 자체는 되지만, 세션을 읽어야 하는 엔드포인트(대시보드 등)가 조용히 실패함.

**어떻게 고쳤나**: EC2 배포가 도커가 아니라 `java -jar`를 직접 실행하는 방식(`systemd` 서비스 `safelink.service`)이라는 걸 확인하고, 같은 결로 Redis도 `apt install redis-server`로 호스트에 직접 설치함. `docker-compose.yml`에 넣어둔 Redis 서비스는 이 서버에서는 아예 안 쓰이고 있었다는 것도 이번에 알게 됨 — 배포 방식이 도커가 아니라는 걸 미리 확인 안 하고 docker-compose 설정만 믿고 있었던 게 원인.

**알아둘 한계**: `docker-compose.yml`은 로컬 개발용으로는 유효하지만 운영 배포 방식과 안 맞다는 게 드러남 — 나중에 실제 배포 스크립트(`deploy.sh`)를 docker-compose 기반으로 통일하거나, 문서에 "운영은 docker 안 씀"을 명시해두는 게 필요함.

### 면접에서 말할 포인트
> "로컬에서 다 검증하고 배포했는데도 운영에서만 나는 버그가 두 개 있었습니다. 하나는 CORS 허용 목록에 운영 도메인을 빠뜨린 것, 하나는 세션 저장소로 쓰는 Redis가 로컬엔 있고 운영 서버엔 없던 것이었습니다. 둘 다 '로컬 환경이 우연히 가지고 있던 조건'에 기대고 있었다는 공통점이 있어서, 이후로는 배포 전에 운영 환경의 실제 구성(도메인, 설치된 패키지, 배포 방식)을 먼저 확인하는 습관을 들이게 됐습니다."

---

## 18. 로그인 상태 표시와 실제 세션 불일치 문제

### 뭘 발견했나
`localStorage`에 저장한 로그인 표시(`zcs_memb_seq`)는 브라우저에 영구히 남아있는데, 서버 세션은 만료되거나(타임아웃, 서버 재시작 등) 사라질 수 있음. 그 결과 화면은 계속 "로그인된 것처럼" 보이지만(로그아웃 버튼이 뜸) 실제 데이터 요청은 전부 401로 실패하는 상태가 가능했음. 배포 직후 실제로 이 상태를 라이브로 목격함 — 대시보드가 전부 에러 문구만 띄움.

### 왜 문제인가
사용자 입장에서는 "로그인은 되어 있는데 화면은 깨져 보이는" 혼란스러운 상태. 실제로는 보안 문제가 아니라(서버가 진짜 인증은 제대로 거부하고 있었음) UX 문제였지만, 처음 보면 뭐가 고장 났는지 구분하기 어려움.

### 어떻게 고쳤나
앱을 켤 때 `localStorage`에 로그인 표시가 있으면, 라우터를 그리기 전에 가벼운 세션 확인 엔드포인트(`GET /api/session`)를 한 번 호출해서 실제로 유효한지 확인함. 실패하면 `localStorage`의 로그인 표시를 지움 — 그러면 `ProtectedRoute`가 정상적으로 로그인 화면으로 보냄.

```java
// SessionController - AuthInterceptor가 이미 세션을 검사하므로, 여기 도달했다는 것 자체가 "유효함"
@GetMapping
public ApiResponse check() { return new ApiResponse(true, "세션이 유효합니다."); }
```

```tsx
// App.tsx - 라우터를 그리기 전에 세션 확인
if (isLoggedIn()) {
  try { await axiosInstance.get("/session"); }
  catch { clearCurrentUser(); } // 서버 세션 없음 -> 로컬 표시도 지워서 상태를 맞춤
}
setReady(true); // 이후에야 <Router />를 그림
```

### 알아둘 한계
- 세션 확인 자체가 추가 API 호출이라 앱 첫 로딩이 살짝 느려짐(로그인된 사용자에 한해서만). 체감상 큰 지연은 아니라 지금은 감수함.
- `ready`가 `false`인 동안 아무것도 안 그리는데(`return null`), 로딩 스피너 같은 걸 넣으면 더 자연스러울 것 — 지금은 범위 밖으로 남겨둠.

### 면접에서 말할 포인트
> "클라이언트에 저장한 로그인 표시와 서버 세션이 어긋날 수 있다는 걸 배포 후 라이브로 겪었습니다. 앱 시작 시 가벼운 세션 확인 엔드포인트를 한 번 호출해서 실제 상태와 화면 표시를 일치시키도록 고쳤습니다. 보안 자체는 이미 서버가 지키고 있었지만, 사용자가 헷갈리지 않도록 화면 상태도 진실과 맞추는 게 중요하다는 걸 배웠습니다."

---

## 19. 운영 사고 대응 — 토큰/비밀번호 노출, 미커밋 파일 충돌, 인프라 자동화 복구

같은 날 밤 EC2를 직접 붙잡고 진행한 사고 대응 세션. 하나의 큰 사고가 아니라, 서로 다른 원인의 문제 다섯 개가 연달아 튀어나온 케이스라 각각 따로 기록.

### 19-1. GitHub PAT(배포용 토큰) 반복 노출

**뭘 발견했나**: 작업 중 GitHub Personal Access Token이 터미널 로그/채팅에 여러 번 그대로 찍힘. 처음엔 "1주일짜리 테스트용 토큰"이라고 생각하고 넘어갔는데, 실제로 EC2 배포에 쓰이는 진짜 운영 토큰이었다는 걸 뒤늦게 확인함. 심지어 서버에 직접 SSH로 들어가서 `git remote -v`, `~/.git-credentials`를 확인해보니, 처음에 알고 있던 토큰 값과 **실제로 `git fetch`에 쓰이고 있던 토큰 값이 서로 달랐음** — 어느 시점엔가 이미 한 번 교체된 적이 있었는데 그 사실 자체를 잊고 있었던 것.

**왜 문제인가**: 노출된 시점부터 그 토큰으로 저장소에 push/PR/브랜치 삭제 등 뭐든 할 수 있는 상태가 됨. "테스트용이라 괜찮다"는 판단이 틀렸을 경우(이번 경우처럼) 대응이 늦어짐.

**어떻게 고쳤나**:
1. 노출 의심 즉시, 실제 서버가 쓰는 값이 뭔지부터 확인 (`~/.git-credentials`, `git remote -v` — 두 곳 다 확인해야 함, `.git/config`에는 토큰이 안 박혀있고 credential store에만 있는 구조였음)
2. 새 토큰 발급 → `~/.git-credentials` 교체 → `git fetch`로 인증 정상 작동 확인
3. GitHub 설정 페이지에서 **노출된 적 있는 토큰 전부**(구버전 + 이번에 새로 찾은 것) Revoke — 이름만 보고 "이건 옛날 테스트용"이라고 넘겨짚지 않고, 화면에 뜨는 모든 활성 토큰을 다 검토함

**알아둘 한계**: 토큰 값을 사람이 기억/추적하는 구조라 이런 혼선이 생김. 다음엔 토큰을 다룰 때 어떤 값이 "지금 실제로 쓰이는 값"인지 서버에서 직접 확인하는 걸 첫 단계로 습관화할 것.

**면접에서 말할 포인트**: "노출된 크리덴셜을 다룰 때는 '이게 어떤 용도였는지'에 대한 기억보다 '지금 실제로 어디에 쓰이고 있는지'를 서버에서 직접 재확인하는 게 우선이라는 걸 배웠습니다. 실제로 이번에 그렇게 확인해서, 폐기 대상이라고 생각했던 토큰과 실제 운영 중인 토큰이 다르다는 걸 발견했습니다."

### 19-2. DB/메일 비밀번호 평문 노출 → EnvironmentFile 분리

**뭘 발견했나**: systemd 서비스 상태(`systemctl cat safelink.service`)를 확인하는 과정에서, 서비스 파일에 `Environment="DB_PASSWORD=..."`, `Environment="MAIL_PASSWORD=..."`가 실제 값 그대로 박혀있는 걸 발견. 이 명령어를 실행하는 순간 값이 그대로 화면(및 로그)에 노출됨.

**왜 문제인가**: `systemctl cat`은 서비스 디버깅할 때 누구나 무심코 치는 명령어인데, 이게 곧 비밀번호 유출 경로가 됨. 서버에 접근 권한이 있는 사람(팀원, 협업 도구 등) 누구나 이 값을 볼 수 있는 구조.

**어떻게 고쳤나**: DB 비밀번호(MariaDB `SET PASSWORD`)와 메일 앱 비밀번호(Google 계정 앱 비밀번호 재발급) 둘 다 교체한 뒤, systemd 서비스 파일의 `Environment=` 항목들을 전부 제거하고 별도 파일로 분리함.

```
# /etc/safelink/safelink.env (chmod 600, ubuntu 소유)
DB_USERNAME=Ahnjungyeon
DB_PASSWORD=새비밀번호
SPRING_DATASOURCE_URL=jdbc:mariadb://localhost:3306/safelinkdb?...
MAIL_USERNAME=h625062@gmail.com
MAIL_PASSWORD=새앱비밀번호
```

```
# /etc/systemd/system/safelink.service
[Service]
EnvironmentFile=/etc/safelink/safelink.env
```

`systemctl daemon-reload` + `systemctl restart` 후 `systemctl cat`으로 재확인하면, 이제 실제 값 대신 `EnvironmentFile=/etc/safelink/safelink.env` 경로만 보임 — 값 자체는 `chmod 600`으로 파일 권한이 있는 사용자만 열람 가능.

**알아둘 한계**: 이것도 근본적으로는 "파일에 평문으로 저장"이라는 점은 동일함(root/ubuntu 계정 탈취 시 여전히 노출). AWS Secrets Manager/Parameter Store 같은 진짜 시크릿 관리 서비스로 옮기는 게 다음 단계지만, 이번엔 "명령어 한 번으로 값이 화면에 찍히는" 가장 급한 구멍만 우선 막음.

**면접에서 말할 포인트**: "systemd 서비스 파일에 시크릿을 인라인으로 넣으면 디버깅 명령어 하나(`systemctl cat`)로 노출될 수 있다는 걸 확인하고, `EnvironmentFile`로 분리해서 최소한 일상적인 조회 명령어로는 값이 안 보이게 만들었습니다. 완전한 시크릿 관리(Vault, Secrets Manager)까지는 아니지만, 노출 표면을 줄이는 작업이었습니다."

### 19-3. 미커밋 파일이 배포 후 부팅 실패를 일으킴

**뭘 발견했나**: DB/메일 비밀번호 교체 김에 최신 병합 코드(구글 로그인 관련 보안 패치 포함)를 정식 배포하려고 재빌드했더니, `Ambiguous mapping. Cannot map 'loginController' method... to {POST [/api/auth/google]}: There is already 'googleAuthController' bean method ... mapped.`로 부팅이 실패함. 로컬 저장소(안전한 git 히스토리) 어디를 찾아봐도 `GoogleAuthController`라는 클래스 자체가 없어서 한참 헷갈렸는데, 서버에 직접 SSH로 들어가 `git status --porcelain`을 찍어보니 `??`(추적 안 됨) 상태로 `GoogleAuthController.java`/`GoogleAuthService.java`가 그대로 남아있었음.

**왜 문제인가**: 누군가 예전에 서버에서 직접(git 커밋 없이) 만들어본 프로토타입 파일이, 이후 정식으로 같은 기능이 `LoginController.googleLogin`으로 병합되면서 같은 URL 경로에서 충돌한 것. `git reset --hard origin/dev`는 **추적되는 파일만** 되돌리기 때문에, 이런 추적 안 되는 파일은 아무리 `fetch`/`reset`을 해도 절대 안 지워짐 — 이번에 직접 겪기 전까진 이 사실 자체를 몰랐음.

**어떻게 고쳤나**: `git status --porcelain`으로 미추적 파일을 확인 → 새 정식 구현(`LoginController` + `MemberService.googleLogin`)이 이 기능을 완전히 대체한다는 걸 코드로 재확인 → 미추적 파일 삭제 → 재빌드/재배포.

**알아둘 한계**: 이런 "서버에서만 직접 만든 파일"이 왜 생겼는지(누가, 언제, 왜 커밋을 안 했는지)는 이번엔 추적하지 않음. 앞으로는 배포 서버에서 직접 파일을 새로 만드는 작업 자체를 지양하고, 로컬에서 커밋 후 배포하는 흐름만 쓰는 게 근본 대책.

**면접에서 말할 포인트**: "배포 서버 소스가 git 히스토리와 100% 같을 거라고 가정했다가, `git status --porcelain`으로 실제로는 추적 안 되는 파일이 남아있어서 배포가 깨지는 걸 겪었습니다. `git reset --hard`가 추적 파일만 되돌린다는 걸 직접 겪고 나서야 명확히 이해했고, 이후로는 배포 전에 미추적 파일 유무를 먼저 확인하는 습관이 생겼습니다."

### 19-4. Grype DB가 8주간 방치되어 전체 스캔이 조용히 실패하고 있었음

**뭘 발견했나**: 실제 프로젝트 zip을 업로드해서 스캔 기능을 테스트해보니 전부 "분석 실패"로 끝남. 로그를 보니 `Grype 실행 실패: the vulnerability database was built 8 weeks ago (max allowed age is 5 days)`. `crontab -l`을 찍어보니 원래 매일 새벽 자동으로 `grype db update`가 돌게 되어 있었는데(12번 항목에서 만들어둔 것), grype-cache 전용 EBS 볼륨이 2GiB뿐이라 DB 갱신 과정(다운로드 + 압축 해제/hydrate에 최종 용량의 2배 가까운 공간 필요)에 필요한 여유 공간이 없어서 **매일 밤 조용히 실패**하고 있었음. 사람이 알림을 안 받는 cron 실패라 8주 동안 아무도 눈치 못 챔.

**왜 문제인가**: 취약점 DB가 낡으면 이 서비스의 핵심 기능(취약점 탐지) 자체가 통째로 안 됨. 게다가 "cron이 있으니 자동화됐다"고 안심하고 있었는데, 실패를 감지할 방법이 없어서 실제로는 8주째 죽어있었던 걸 몰랐음 — 자동화는 "성공 여부를 확인할 방법"까지 같이 있어야 진짜 자동화라는 걸 체감함.

**어떻게 고쳤나**: AWS 콘솔에서 grype-cache 볼륨을 2GiB → 8GiB로 확장 → 서버에서 `sudo resize2fs /dev/nvme1n1`로 파일시스템 확장 → `grype db delete && grype db update`로 수동 갱신 성공 확인 → 기존 cron이 이제 정상 작동할 조건이 갖춰졌음을 확인.

**알아둘 한계**: cron 실패를 사람이 감지할 방법이 여전히 없음 (실패해도 아무 알림도 안 옴). 다음 단계로는 cron 명령어 뒤에 실패 시 알림(Slack/이메일 webhook 등)을 붙이거나, `grype db status`를 주기적으로 헬스체크해서 DB 나이가 임계치를 넘으면 알려주는 별도 체크가 필요함 — 지금은 "일단 돌아가게" 고친 상태.

**면접에서 말할 포인트**: "cron으로 자동화해뒀다고 안심했다가, 실패가 조용히 8주간 누적된 걸 실사용 테스트를 하다가 발견했습니다. 이 경험으로 '자동화는 성공/실패를 확인할 수 있는 관측 수단이 같이 있어야 진짜 자동화'라는 걸 배웠고, 근본 원인(볼륨 용량 부족)을 인프라 레벨에서 해결한 뒤 재발 방지를 위한 모니터링을 다음 개선 과제로 남겼습니다."

### 19-5. SBOM 업로드 용량 제한 (Spring 기본값 1MB)

**뭘 발견했나**: 실제 프로젝트(node_modules 없이 프론트 소스만 담아도 4MB대) zip을 업로드하니 `MaxUploadSizeExceededException`으로 실패. `application.properties`에 `multipart` 관련 설정이 아예 없어서, Spring Boot 기본값(1MB)이 그대로 적용되고 있었음 — 작은 테스트 파일(1MB 미만)로만 검증했을 땐 드러나지 않았던 문제.

**왜 문제인가**: 정작 이 도구가 검증하려는 대상인 "실제 프로젝트"는 대부분 1MB를 훌쩍 넘기 때문에, 기본값을 안 바꾼 채로는 데모/실사용 자체가 불가능한 상태였음.

**어떻게 고쳤나**: 코드 재배포 없이 즉시 반영하기 위해, `EnvironmentFile`(19-2에서 만든 것)에 환경변수를 추가하고 서비스만 재시작.
```
SPRING_SERVLET_MULTIPART_MAX_FILE_SIZE=50MB
SPRING_SERVLET_MULTIPART_MAX_REQUEST_SIZE=50MB
```
Spring Boot의 relaxed binding(`SPRING_SERVLET_MULTIPART_MAX_FILE_SIZE` → `spring.servlet.multipart.max-file-size`)을 이용해서, 코드/설정 파일을 안 건드리고도 즉시 반영됨.

**알아둘 한계**: 지금은 환경변수로만 존재해서 `application.properties`를 보는 사람은 이 제한이 얼마인지 알 수 없음 — 다음엔 `application.properties`에도 기본값(예: 50MB)을 명시해서, 환경변수가 없어도 최소한의 합리적인 기본값을 갖도록 정리하는 게 필요.

**면접에서 말할 포인트**: "실제 사용 시나리오(진짜 프로젝트 zip)로 라이브 테스트를 해보고 나서야 기본 업로드 제한(1MB)이 실사용에 안 맞는다는 걸 발견했습니다. 작은 테스트 파일로만 검증하면 이런 문제가 안 드러난다는 걸 배웠고, 이후로는 '실제 크기의 데이터로 한 번은 꼭 테스트한다'는 원칙을 세웠습니다."

### 부록: 이미 문서화된 세션 불일치 버그(18번)의 재현

19번 작업을 진행하며 서버를 여러 번 재시작하는 과정에서, 18번 항목에서 이미 고쳤다고 기록해둔 "로그인 UI와 실제 세션 불일치" 증상이 다시 관찰됨(화면은 로그인 상태인데 업로드 시 "로그인이 필요합니다" 실패). 18번의 수정(`GET /api/session` 체크)이 실제 배포된 프론트 빌드에 반영돼 있는지, 아니면 세션 자체가 서버 재시작 직후의 정상적인 만료 상황이라 체크 타이밍(앱 최초 로드 시 1회)을 놓친 것뿐인지는 아직 확인 안 됨 — 다음 작업 때 실제 배포된 프론트 번들에 18번 수정이 포함돼 있는지부터 확인 필요.

**후속 확인(같은 주 다른 세션)**: 실제 원인은 두 가지가 겹쳐 있었음 — (1) `origin/dev`가 로컬 작업 브랜치보다 4커밋 뒤처져 있어서 `/api/session` 엔드포인트 자체가 운영 서버에 아예 없었음 (2) 프론트의 세션 체크가 "앱을 처음 켰을 때 한 번"만 실행되는 구조라, 탭을 오래 켜둔 채로 서버 세션이 중간에 끊기면 화면은 계속 로그인 상태로 보이는 구조적 한계가 있었음. (1)은 밀린 커밋을 `dev`에 병합·배포하며 해결했고, (2)는 `axiosInstance`에 전역 401 응답 인터셉터를 추가해서 — 로그인 이후 어떤 API 호출이든 401을 받으면 그 즉시 로그인 표시를 지우고 `/login`으로 돌려보내도록 — 근본적으로 고쳤음.

---

## 20. GitHub PR 자동수정의 맹점 발견 — "버전 숫자만 바꾸고 검증은 안 함"

### 뭘 발견했나
GitHub PR 자동수정 기능(16번)을 다시 들여다보다가, "자동 적용 가능" 안내 텍스트와 실제 PR 생성 로직 둘 다 취약점 DB(Grype)가 알려주는 "수정 버전"을 그대로 믿고 `package.json`/`pom.xml`의 버전 숫자만 바꾼다는 걸 확인함. 이 버전이 실제로 그 프로젝트에서 설치/컴파일되는지, 다른 의존성과 충돌은 없는지, **그 프로젝트가 쓰는 런타임 버전(예: Java 17)과 호환되는지**는 전혀 검증하지 않고 있었음.

### 왜 문제인가
사용자마다 프로젝트 환경(Java 버전, 다른 패키지 조합 등)이 다 다른데, 우리가 "이 버전이 모든 환경에서 안전하다"고 미리 판단하는 건 불가능함. 특히 major 버전을 건너뛰는 수정 제안은 API가 통째로 바뀌어 애플리케이션이 깨질 가능성이 높고, Java 프로젝트는 새 라이브러리 버전이 더 높은 JDK를 요구하면 컴파일 자체가 실패할 수 있음. 검증 없이 "올리세요"/"PR 생성 완료"라고만 보여주는 건 실제 위험도를 사용자에게 숨기는 셈.

### 어떻게 고쳤나
PR을 생성하기 전에 대상 저장소에 이미 `pull_request` 트리거를 가진 CI가 있는지 확인(`.github/workflows/` 디렉터리 조회 후 각 파일 내용에 `pull_request` 문자열 포함 여부로 판단):
- **이미 CI가 있으면**: 아무것도 추가하지 않음 — GitHub가 PR이 열리면 그 CI를 자동으로 돌려주므로 그 결과를 보라고 안내.
- **CI가 없으면**: 검증용 GitHub Actions 워크플로우를 PR 커밋에 같이 넣음.
  - npm 수정: `npm install` + (`package.json`에 `build` 스크립트가 있으면) `npm run build --if-present`
  - Java(pom.xml) 수정: pom.xml의 `maven.compiler.release`/`target`/`source`/`java.version`을 정규식으로 읽어와 **그 프로젝트가 실제로 쓰는 Java 버전**으로 `actions/setup-java`를 설정한 뒤 `mvn -B compile` — 못 찾으면 기본값 17 (이 프로젝트 자체 버전 기준)

이 검증은 우리 서버가 아니라 **그 저장소 소유자의 GitHub Actions 인프라**에서 실행됨 — 남의 임의 코드를 우리 서버에서 돌릴 필요가 없어서 안전함. PR 본문에도 "직접 확인하세요" 같은 막연한 문구 대신, 실제로 어떤 검증 워크플로우가 붙었는지/기존 CI를 보라는 건지 상황에 맞게 정확히 안내하도록 수정. 여기에 더해 major 버전 변경이 하나라도 있으면 PR 제목에 `[Major 버전 변경 포함]`을 붙이고 본문 표에도 개별 표시.

### 한계
- npm(Maven 포함 pom.xml)까지만 지원 — Gradle(`build.gradle`)은 이번에 손 안 댐. 애초에 이 프로젝트의 Java 자동수정 자체가 pom.xml만 패치하도록 되어 있어서, Gradle 전용 프로젝트는 자동수정 대상에서 원래도 빠져 있었음.
- `mvn compile`/`npm install`은 "설치되고 컴파일된다"까지만 확인함 — 실제 런타임 동작(테스트 통과, 기능 정상 작동)까지 보장하진 않음. 그래도 "버전 숫자만 바꾸고 끝"보다는 훨씬 나은 최소한의 안전망.
- pom.xml에 Java 버전 표기가 없는 저장소는 기본값 17로 가정 — 실제로 더 낮은/높은 버전을 쓰는 프로젝트라면 이 기본값 자체가 부정확할 수 있음.

### 면접에서 말할 포인트
> "자동 수정 기능을 만들 때 처음엔 '취약점 DB가 알려주는 버전으로 올려주면 끝'이라고 생각했는데, 실제로는 프로젝트마다 런타임 버전이 달라서 같은 수정이 어떤 프로젝트에선 되고 어떤 프로젝트에선 빌드가 깨질 수 있다는 걸 깨달았습니다. 이걸 우리 서버가 미리 다 판단하려 하기보다, 그 프로젝트의 실제 환경을 그대로 재현해서(GitHub Actions에서, 그 프로젝트가 쓰는 Java 버전으로) 진짜로 설치/컴파일해보고 결과를 보여주는 방식으로 설계했습니다. 검증을 우리 인프라가 아니라 대상 저장소의 CI 환경에 위임한 것도, 임의의 외부 코드를 우리 서버에서 실행하지 않기 위한 선택이었습니다."

---

## 21. 저장소 없는 프로젝트(ZIP 경로)의 실제 빌드 검증 — 백엔드 연동 + 실전 디버깅 (최종 성공 확인 완료)

> 워커(EC2 + Squid + Node API) 구현/단독 검증에 이어, `BuildVerifyClient`를 만들어 `SbomFileService`(ZIP 다운로드 경로)에 실제로 배선함(Task #36). nginx 타임아웃, 워커 메모리 부족, 검증 속도까지 실전에서 나온 문제를 모두 고쳤고, 취약점이 있는 더미 프로젝트로 "스캔 → 수정된 ZIP → 실제 적용 → npm install → 취약점 0건"까지 전체 사이클을 직접 돌려서 최종 확인 완료(2026-09-27).

### 뭘 풀려는 건가
20번에서 GitHub PR 경로는 대상 저장소의 GitHub Actions에서 실제 install/compile 검증을 하도록 고쳤지만, 애초에 GitHub 저장소가 없는 프로젝트(ZIP 업로드만 가능한 경우)는 이 검증을 돌릴 CI 자체가 없음. 지금은 `ZCS_주의사항.txt`로 "검증 안 했으니 직접 확인하라"는 경고문만 주는 상태 — 이건 근본 해결이 아니라 위험을 사용자에게 떠넘기는 것뿐임.

### 왜 "네트워크 완전 차단" 컨테이너로는 안 되는가
처음엔 "우리 서버에서 격리된 도커 컨테이너로 `npm install`/`mvn compile`을 대신 돌려주면 되지 않나" + "격리니까 네트워크는 완전히 막자(`--network=none`)"고 생각했음. 그런데 `npm install`/`mvn compile`은 그 자체가 npm 레지스트리/Maven Central에서 새 버전 패키지를 **다운로드**하는 작업이라, 네트워크를 완전히 막으면 검증이 항상 100% 실패함. 이건 구현을 얼마나 잘하냐의 문제가 아니라 이 작업의 본질적인 제약 — "임의 코드 실행을 격리하면서 동시에 그 코드가 인터넷에서 뭔가를 받아오게 해줘야 하는" 모순을 풀어야 하는 문제로 바뀜.

### 어떻게 풀기로 했나 — blast radius 축소 + 도메인 화이트리스트 아웃바운드 프록시
두 층으로 나눠서 방어함.

1. **인프라 격리(blast radius 축소)**: 이 검증 전용 워커를 프론트/백엔드와 완전히 분리된 세 번째 EC2에 둠. 이 서버는 DB, 다른 서버, IAM 권한 등 어떤 내부 자원에도 접근 못 하고, 민감정보(비밀번호, 토큰 등)도 전혀 두지 않음 — 최악의 경우 이 서버가 뚫려도 훔쳐갈 것도, 옮겨갈 통로도 없게 만드는 전략. 인바운드는 백엔드 EC2의 프라이빗 IP에서만 허용.
2. **아웃바운드 도메인 화이트리스트(Squid forward proxy)**: 컨테이너가 나갈 수 있는 곳을 "npm 레지스트리, Maven Central" 등 필요한 도메인으로만 제한. 핵심은 이걸 **TLS를 복호화하지 않고도** 할 수 있다는 점 — HTTPS는 연결을 맺기 전에 클라이언트가 프록시에 `CONNECT registry.npmjs.org:443` 같은 평문 요청을 먼저 보내는데(포워드 프록시 방식), Squid 같은 프록시는 이 CONNECT 요청의 목적지 호스트명만 보고 화이트리스트에 있으면 터널을 열어주고 없으면 거절함. 실제 암호화된 내용은 한 번도 들여다보지 않으니 인증서를 새로 발급하거나 MITM을 할 필요가 없음. (참고: SNI 필드를 패킷 레벨에서 직접 읽는 방식도 있지만, CONNECT 기반 포워드 프록시가 구현이 훨씬 간단해서 이쪽으로 결정.)
3. npm/Maven 쪽엔 `HTTPS_PROXY` 환경변수(npm) / `settings.xml`의 proxy 설정(Maven)으로 이 프록시를 쓰도록 강제함.

### 아키텍처 흐름
`백엔드(ZIP 업로드) → 워커 EC2의 API(zip 받아서 압축 해제) → 격리된 도커 컨테이너(--rm, CPU/메모리 제한, 타임아웃) 안에서 npm install / mvn compile 실행 → 이 컨테이너의 아웃바운드는 전부 Squid를 거침 → Squid가 npm/Maven Central만 통과시킴 → 성공/실패 로그와 exit code를 백엔드로 반환 → ZCS_주의사항.txt에 실제 결과 기록`

### 검토했지만 채택 안 한 대안
- **아예 네트워크 허용 안 함**: 위에서 설명한 이유로 애초에 이 작업(설치 검증)의 목적을 못 이룸.
- **정교한 TLS 내용 검사(MITM)**: 인증서를 직접 발급해서 컨테이너에 심고 트래픽 내용까지 들여다보는 방식. 화이트리스트 도메인만 허용하는 목적에는 과함 — 목적지만 알면 되지 내용까지 볼 필요는 없어서 기각.
- **저장소 없는 프로젝트를 위해 임시 GitHub 저장소를 자동 생성해서 20번과 같은 Actions 방식 재사용**: GitHub 계정 연결이 안 된 사용자에겐 무용지물이라 범용성이 떨어짐. 다만 나중에 이 워커 방식과 병행 옵션으로 살릴 여지는 있음.

### 실제로 돌려본 결과 (2026-09-21 실측)

세 번째 EC2(`safelink-build-worker`)에 Docker/Node/Squid를 설치하고, `build-verify-worker/`(Node/Express 단일 엔드포인트 `POST /verify`)를 systemd 서비스로 등록해서 재부팅/크래시에도 자동 재시작되게 만든 뒤 아래 네 가지를 직접 확인함.

1. **격리가 실제로 동작하는지**: 워커 안 컨테이너에서 화이트리스트 밖 도메인(`example.com`)으로 나가려는 요청은 Squid가 `403 ERR_ACCESS_DENIED`로 실제 차단. 반대로 `registry.npmjs.org`는 정상 통과했고, 이때 받은 TLS 인증서가 npmjs.org의 실제 인증서(`subject: CN=npmjs.org`, OpenSSL 검증 통과)였음 — Squid가 내용을 들여다보거나 가로채지 않았다는 증거.
2. **정상 버전 검증**: `lodash@4.17.21`(npm이 권장하는 버전) → `success: true`, 경고 없음.
3. **존재하지 않는 버전 검증**: `lodash@999.999.999` → `npm error code ETARGET`로 설치 자체가 실패, `success: false`.
4. **예상 못 했던 실전 사례 발견**: 취약점 DB가 원래 "수정 버전"으로 제안했던 `lodash@4.18.0`을 그대로 검증해봤더니, npm이 설치는 성공(exit code 0)시키면서 동시에 `npm warn deprecated lodash@4.18.0: Bad release. Please use lodash@4.17.21 instead.`라고 직접 경고함 — 취약점 DB의 "수정 버전" 제안이 npm 자신도 문제 있다고 인정한 릴리스였던 것. 처음 설계했던 "exit code만 보고 성공/실패 판단" 로직은 이걸 그냥 성공으로 처리해서 놓쳤음. 그래서 로그에서 `deprecated` 계열 문구를 뽑아 `bad release`/`do not use`/`malicious` 같은 심각한 패턴이 있으면 exit code가 0이어도 `success`를 강제로 `false`로 뒤집도록 `extractPackageWarnings()`를 추가함 — 이 케이스로 재검증해서 `success: false`, `warnings.critical`에 해당 문구가 잡히는 것까지 확인.

### 워커 코드 만들다가 우리 코드에서 또 취약점을 발견함 (재미있는 우연)

`build-verify-worker`의 `npm install` 도중 정확히 우리가 지금 막으려는 것과 같은 종류의 문제가 우리 새 코드 의존성에서 나옴:
- `multer@1.4.5`: high severity — 2.x로 즉시 업그레이드(우리 사용 범위인 `memoryStorage`/`single()` 기본 API는 2.x에서도 동일해서 위험 낮은 버전업).
- `adm-zip@<=0.6.0`: high severity — **"압축 해제 시 심볼릭 링크를 따라가서 목적지 밖 파일을 덮어쓸 수 있음"**, 즉 예전에 `SbomFileService.java`에서 이미 한 번 고쳤던 Path Traversal(zip slip)과 같은 취약점 계열. `adm-zip@0.6.1`로 업그레이드 후 `new AdmZip(buffer)` + `extractAllTo()` API가 그대로 동작하는지 실제 압축/해제 테스트로 확인.

### 백엔드 연동 후 실전 테스트에서 찾은 진짜 버그 두 개 (2026-09-21)

Task #36으로 `BuildVerifyClient.java`를 만들고 `SbomFileService`의 ZIP 다운로드 경로에 연결한 뒤, 실제 사이트(`zerocheck-sbom.store`)에서 "수정된 ZIP 다운로드"를 눌러 끝까지 테스트해봄.

1. **작은 테스트 프로젝트(패키지 4개, 직접 손으로 만든 package-lock.json)**: `[중요] ... 문제를 발견했습니다` + `sha512-... but got sha512-...` (integrity 해시 불일치)로 실패. 원인은 버그가 아니라 테스트 데이터 자체의 한계 — 이 lock 파일은 실제 `npm install`을 돌린 게 아니라 내가 손으로 지어낸 해시라 실제 레지스트리 값과 안 맞았던 것. 다만 이 테스트로 **"백엔드 → 워커 → 도커 컨테이너 → 결과가 ZIP 안내문에 반영"까지 파이프라인 전체가 실제로 연결되어 있다는 것 자체는 확인됨** — 그 전까지 원인 불명이던 "조용한 실패"(로그가 어디에도 안 남는 문제)는 재현되지 않았고, 재시작 시점에 걸린 오래된 요청이었을 가능성이 높다고 결론.

2. **실제 대형 프로젝트(`Ryu_Front.zip`, 컴포넌트 797개)**: 로그 마지막 줄이 `Killed` — OOM(메모리 부족)으로 `npm install`이 커널에 강제 종료당한 것. 원인: 워커 EC2가 `t3.micro`(RAM 1GB)인데, 워커 코드는 npm 컨테이너에 512MB 메모리 제한을 걸어뒀음. 작은 테스트 프로젝트는 괜찮았지만, 수백 개 패키지의 의존성 트리를 계산하는 실제 프로젝트는 512MB를 넘김. **해결**: 워커 EC2에 스왑 2GB 추가(`fallocate`+`mkswap`+`swapon`, `/etc/fstab`에 영구 등록) + 컨테이너 메모리 한도를 512m → 1536m로 상향(`server.js`).

3. **같은 대형 프로젝트를 다시 테스트했을 때 또 다른 실패**: 이번엔 워커/백엔드 로그엔 아무 문제가 없는데 프론트에서 "수정된 ZIP을 만들지 못했습니다" 경고창만 뜸. 원인은 백엔드가 아니라 **프론트엔드의 axios 타임아웃**이었음 — `downloadFixedZip` API 호출이 공용 axios 인스턴스의 기본 타임아웃(120초)을 그대로 상속받고 있었는데, 이 120초가 워커 자체의 빌드 타임아웃(120초, `BUILD_TIMEOUT_MS`)과 거의 같은 값이라, 대형 프로젝트처럼 검증이 오래 걸리는 경우 백엔드/워커는 아직 정상 처리 중인데 프론트가 먼저 응답을 포기하고 실패 알림을 띄운 것. **해결**: 이 API 호출에만 타임아웃을 5분(300000ms)으로 개별 상향(`SbomApi.ts`) — 다른 API의 기본 타임아웃은 안 건드림.

**배운 것**: "다운로드가 실패했다"는 에러 메시지 하나가 최소 세 가지 서로 다른 층(백엔드 검증 로직, 워커 서버 자원, 프론트 네트워크 타임아웃)에서 각각 다른 원인으로 발생할 수 있었음. 증상만 보고 추측하지 않고, 매번 "이 요청이 실제로 어디까지 도달했는가"(백엔드 로그 → 워커 로그 → `docker ps`)를 순서대로 확인한 게 매번 진짜 원인을 찾는 데 결정적이었음.

### 진짜 원인 발견 — nginx 리버스 프록시 기본 타임아웃(2026-09-22)

백엔드 로그도, 워커 로그도 다 정상(예외 없음, 정상 응답)인데 프론트에서는 계속 "만들지 못했습니다"가 뜨는 게 며칠째 원인 불명이었음. 서버 로그로는 더 볼 게 없어서, 브라우저 개발자 도구(사파리 웹 인스펙터) 네트워크 탭으로 직접 확인한 끝에 콘솔에서 `AxiosError: Request failed with status code 504`를 발견 — **백엔드도 워커도 문제가 없었고, 프론트 EC2에 떠 있는 nginx 리버스 프록시가 원인**이었음.

`/etc/nginx/sites-enabled/default`의 `location /api/` 블록에 `proxy_read_timeout` 등이 하나도 설정 안 돼 있어서 nginx 기본값(60초)이 그대로 적용되고 있었음. 검증 로직이 60초를 넘게 걸리니 nginx가 백엔드 응답을 기다리다 먼저 504로 끊어버린 것 — 앞서 프론트 axios 타임아웃을 5분으로 늘렸던 건 애초에 도달할 필요도 없었던 조치였고, 진짜 병목은 한 단계 더 앞(브라우저와 백엔드 사이의 프록시)에 있었음.

**배운 것**: 타임아웃 문제는 요청 경로에 있는 모든 구간(브라우저→프록시→백엔드→워커) 각각에 자기만의 타임아웃 값이 있을 수 있고, 그중 제일 짧은 값이 실제 한도가 됨. 애플리케이션 코드(axios/RestClient)만 보고 고쳤다가 인프라 레이어(nginx)에 설정된 값을 놓쳤던 사례 — 브라우저 네트워크 탭에서 실제 HTTP 상태 코드(504)를 직접 보고 나서야 "프록시가 끊었다"는 게 명확해졌음. **해결**: `location /api/` 블록에 `proxy_read_timeout`/`proxy_connect_timeout`/`proxy_send_timeout` 300초 추가.

### 검증 범위 축소 + 병렬화 — 응답 속도 개선(2026-09-22)

nginx 문제를 고치고 나니 이번엔 "검증 자체가 너무 오래 걸린다"(시연 때 문제)는 게 다음 과제가 됨. 원인은 npm 검증이 `npm install`뿐 아니라 `npm run build --if-present`(전체 프로덕션 빌드)까지 돌리고 있었던 것 — 이건 버전 변경과 무관한 이유(환경변수 누락, 타입 에러 등)로도 실패할 수 있어서 오탐 위험까지 있었음. `npm run build`를 빼고 `npm install`만 검증하도록 축소했고, npm/Java 검증이 각각 있는 프로젝트(순차 실행 시 대기시간이 거의 두 배)는 `CompletableFuture`로 동시에 돌리도록 백엔드를 수정함. 안내문(`ZCS_주의사항.txt`) 문구도 "install/compile"에서 "설치(npm)/컴파일(Java)"로 더 정확하게 고침 — npm은 프로덕션 빌드까지는 검증하지 않는다는 점을 명시.

### 한계 (실측 기반으로 갱신)
- npm/Maven Central 등 "공개 기본 레지스트리"만 화이트리스트에 넣음 — 사설/사내 패키지 레지스트리를 쓰는 프로젝트는 지원 범위 밖.
- 타임아웃(2분) 안에 설치가 안 끝나는 대형 프로젝트는 여전히 실패로 처리됨 — 이번엔 메모리 부족을 고쳤을 뿐, 시간 자체가 오래 걸리는 초대형 프로젝트는 별도 조율 필요.
- 스왑은 물리 RAM보다 훨씬 느려서, 스왑에 의존한 메모리 확장은 "그럭저럭 버티게" 해주는 임시방편에 가까움 — 학술제 데모 규모에선 충분하지만, 더 큰 프로젝트를 지원하려면 워커 EC2 인스턴스 자체를 키우는 게(t3.micro → t3.small 이상) 근본 해결.
- `mvn compile`/`npm install` + 배포자 경고문 탐지까지만 확인함 — 그 프로젝트의 실제 테스트 코드를 돌려서 런타임 동작까지 보장하는 건 이번 범위 밖(Task #19, 가이드형 흐름에서 다룰 영역).
- 프론트-백엔드-워커 세 지점의 타임아웃 값(300초/170초/120초)을 서로 다른 파일에서 각자 관리 중 — 워커의 `BUILD_TIMEOUT_MS`를 나중에 늘리면 프론트/백엔드 타임아웃도 같이 맞춰야 한다는 걸 놓치기 쉬움. 한곳에서 관리하도록 정리하는 게 다음 개선 후보.
- 학술제 일정(2026-11-20)에 맞추기 위해 "블라스트 반경 축소 + 도메인 화이트리스트"까지만 구현 — 더 정교한 SNI 패킷 레벨 필터링이나 사설 레지스트리 지원은 이후 과제로 남김.

### 발표에서 설명할 포인트 (초안)
> "저장소가 없는 프로젝트는 GitHub Actions를 쓸 수 없어서, 저희가 직접 격리된 환경에서 빌드 검증을 대신 해주는 워커를 만들었습니다. 여기서 어려웠던 건 '임의 코드를 격리하면서도 인터넷에서 패키지는 받아와야 하는' 모순이었는데요, 이를 인프라 레벨 격리(별도 서버, 내부 자원 접근 차단)와 아웃바운드 프록시의 도메인 화이트리스트(CONNECT 요청의 목적지 호스트만 보고 npm/Maven Central 외에는 다 차단)로 나눠서 해결했습니다. TLS 트래픽 내용을 들여다보는 MITM 방식 대신, 연결 요청 단계에서만 필터링해서 인증서 문제 없이 안전하게 격리할 수 있었습니다.
>
> 실제로 테스트하다가 이 기능이 왜 필요한지를 그대로 보여주는 사례를 발견했는데요, 저희 취약점 DB가 원래 추천하던 수정 버전(lodash 4.18.0)이 사실 npm 자신도 '문제 있는 릴리스니 쓰지 말라'고 경고하는 버전이었습니다. 이걸 저희 검증 워커가 실제로 잡아냈고, 그 과정에서 '설치는 성공해도(exit code 0) 배포자가 직접 경고하는 경우'까지 실패로 처리하도록 로직을 한 번 더 다듬었습니다."

### 최종 end-to-end 검증 (2026-09-27)

nginx 인덱스 캐시 문제(배포 후에도 예전 화면이 뜨던 문제 — `index.html`에 `Cache-Control: no-cache` 추가로 해결, 이번 항목과는 별개 이슈)까지 정리한 뒤, 실제로 취약점이 있는 더미 npm 프로젝트(`lodash@4.17.15`, `axios@0.21.1`, `minimist@1.2.5` — 각각 알려진 CVE 보유 버전)를 만들어서 전체 사이클을 처음부터 끝까지 직접 돌림:

1. ZCS에 업로드 → 3개 패키지 전부 취약점으로 탐지됨.
2. "수정된 ZIP 다운로드" → `package.json`/`package-lock.json`/`ZCS_주의사항.txt` 받음.
3. 받은 두 파일을 원본 프로젝트에 덮어쓰고 `npm install` 실행 → 정상 설치(`added 4 packages`), npm 자체 감사(audit) 결과 `found 0 vulnerabilities`.
4. 패치된 프로젝트를 다시 zip으로 묶어 ZCS에 재업로드 → "발견된 취약점이 없습니다", 정책 판정 "통과"로 확인.

npm의 자체 취약점 DB(우리 Grype 스캔과는 독립적인 외부 검증 소스)와 우리 재스캔 결과가 서로 일치한 것까지 확인했다는 점에서, "확인됨" 문구가 형식적인 안내가 아니라 실제로 검증된 결과라는 걸 교차검증한 사례. Task #36을 이 결과를 근거로 완료 처리함.

---

> Path Traversal 수정은 커밋 885bc98(GitHub PR 기능)에 포함됨 — 같은 파일(SbomFileService.java)을 손보다 함께 커밋됨.

---

## 22. ZIP 다운로드 vs GitHub PR 자동수정 — 두 경로를 왜 같이 두는가

ZCS는 자동수정을 적용하는 방법을 두 가지 제공함: (A) 수정된 ZIP 다운로드(20번/21번), (B) GitHub PR로 자동 수정 올리기(16번/20번). 둘은 대체 관계가 아니라 "저장소가 있는가"에 따라 나뉘는 상호보완 관계.

### 공통점
둘 다 취약점 DB(Grype)가 알려주는 수정 버전으로 `package.json`/`package-lock.json`/`pom.xml`의 버전 숫자를 바꾸는 같은 계산 로직(`SbomFileService.getBestFixVersions` 등)을 재사용함. 차이는 "그 결과를 어떻게 사용자에게 전달하고, 어디서 검증하는가"뿐.

### (A) ZIP 다운로드 경로
- **어떻게 동작**: 수정된 manifest 파일 몇 개 + 안내문(`ZCS_주의사항.txt`)을 zip으로 묶어서 다운로드시켜줌. 검증(`npm install`/`mvn compile`)은 **우리가 만든 격리 워커 EC2**(21번)에서 우리가 직접 돌려줌.
- **장점**: GitHub 저장소가 아예 없어도(순수 zip 업로드) 쓸 수 있음 — 범용성이 가장 넓음. 사용자가 별도 계정 연결(토큰 발급)을 안 해도 됨.
- **단점**: "임의의 낯선 코드를 우리 서버에서 실행"해야 하므로 격리 인프라(별도 EC2, 아웃바운드 화이트리스트 프록시)를 직접 구축/운영해야 함 — 이번 세션 대부분을 여기 씀. 우리 서버 자원(EC2 스펙, 타임아웃 체인)에 검증 속도가 그대로 종속돼서, 대형 프로젝트일수록 느려지고 nginx/axios/워커 타임아웃을 전부 맞춰야 하는 등 인프라 부담이 큼. 적용도 사용자가 직접 압축 풀고 덮어쓰고 `npm install`까지 수동으로 해야 함.

### (B) GitHub PR 자동수정 경로
- **어떻게 동작**: GitHub API로 대상 저장소에 브랜치+커밋을 만들고 PR을 자동으로 엶(`GithubPrService.createPr`). 그 저장소에 PR 트리거 CI가 없으면 검증용 워크플로우(`zcs-verify-npm.yml`/`zcs-verify-java.yml`)까지 같은 PR에 커밋해서 넣어줌. 실제 `npm install`/`mvn compile` 검증은 **우리 서버가 아니라 그 저장소 소유자의 GitHub Actions 러너**에서 돌아감.
- **장점**:
  - 임의 코드를 우리 서버에서 실행할 필요가 없음 — 격리 인프라 자체가 필요 없는 구조. (A)를 만들며 겪은 "격리하면서 인터넷 접근은 허용해야 하는 모순"이 여기선 애초에 발생하지 않음.
  - PR 생성 응답 자체는 파일 내용을 고쳐서 커밋/PR을 여는 것뿐이라 프로젝트 크기와 무관하게 빠름(수 초). 실제 설치/컴파일은 PR이 열린 뒤 GitHub Actions에서 비동기로 도는 거라 우리 쪽 응답 시간·타임아웃 체인과 완전히 분리됨 — (A)에서 겪은 "1분 안에 끝나야 한다"는 제약 자체가 사라짐. GitHub 호스팅 러너 스펙(기본 2vCPU/7GB RAM)이 우리 워커 EC2(t3.micro)보다 넉넉해서 실제 설치 속도도 더 빠를 수 있음.
  - PR 리뷰·머지라는 기존 개발 워크플로우에 자연스럽게 편입됨 — 팀원이 diff(패키지/버전/CVE/심각도 표)를 보고 체크 통과 확인 후 머지 가능.
  - 이미 CI가 없던 저장소엔 검증 체계 자체를 처음으로 만들어줌.
- **단점**: GitHub 저장소 + push 권한 있는 PAT가 반드시 있어야 함(저장소 없는 프로젝트는 쓸 수 없음 → (A)가 필요한 이유). 실제 브랜치/PR이 그 사용자의 진짜 저장소에 생기므로 (A)보다 "침습적" — 조직에 따라 자동봇 커밋을 꺼릴 수 있음. `overrides`로 강제 고정한 전이 의존성은 PR을 받은 뒤 사용자가 `npm install`을 한 번 돌려야 lockfile이 완전히 반영됨(100% 무인 자동화는 아님).

### 정리
| | ZIP 다운로드 | GitHub PR |
|---|---|---|
| 저장소 필요 여부 | 불필요 | 필요 |
| 검증 실행 위치 | 우리 워커 EC2(직접 구축) | 대상 저장소의 GitHub Actions(위임) |
| 대형 프로젝트 응답 속도 | 우리 인프라 스펙/타임아웃에 종속 | 무관(비동기, GitHub 러너가 더 빠름) |
| 적용 방식 | 사용자가 수동으로 덮어쓰기 + 설치 | 자동 커밋 + PR (리뷰 후 머지) |
| 보안 부담 | 낯선 코드를 우리 서버에서 실행 → 격리 인프라 필요 | 우리 서버는 코드를 실행하지 않음 |

### 알려진 한계 — PAT 방식의 사용성 문제

GitHub PR 경로는 사용자가 매번 GitHub Personal Access Token(PAT)을 직접 발급해서 붙여넣어야 함(`GithubPrModal.tsx`). 서버에 토큰을 저장하지 않기 때문(지역 state에만 존재, 모달 닫히면 사라짐)에 보안상 안전하지만, 그 대신 PR을 만들 때마다 GitHub 설정 페이지에 가서 토큰을 새로 만들거나 저장해둔 걸 다시 찾아 붙여넣어야 하는 불편함이 있음. 데모 준비 중 실제로 이 마찰을 겪고 나서 발견한 한계.

**개선 방향(향후 과제)**: Dependabot/Renovate 같은 실제 서비스들은 raw PAT 대신 **GitHub App**을 쓴다. 사용자가 최초 1회 "이 앱을 내 계정/조직에 설치"하는 OAuth 인증만 해주면, 그 뒤로는 서버가 GitHub로부터 수명이 짧은 설치 토큰(installation token)을 자동으로 발급받아 씀 — 사용자가 토큰을 반복해서 만들 필요가 없어짐. 대신 그 설치 토큰을 서버가 안전하게 보관/자동 갱신해야 하는 책임이 새로 생기므로, "토큰을 아예 안 맡는" 지금 방식보다 서버 쪽 보안 설계가 더 필요해짐 — 학술제 일정상 이번 범위에는 포함하지 않고 향후 과제로 남김.

### 실전 디버깅 — "저장소를 찾을 수 없습니다"가 사실은 PAT 스코프 문제였던 사례 (2026-09-27)

데모용 저장소(`zcs-demo-vuln-project`)로 실제 GitHub PR 자동수정을 처음 돌려봤을 때, PR 생성이 계속 "저장소 또는 파일을 찾을 수 없습니다"로 실패함. 저장소는 분명 존재하고(브라우저로 확인), push도 됐고, 토큰의 저장소 목록 조회도 잘 됐는데 유독 PR 생성만 안 됨 — 겉보기엔 21번 항목의 "여러 계층 중 어디서 끊겼는지 모르는" 문제와 똑같은 패턴.

**디버깅 과정**: `GithubClient.java`의 `translate()`가 모든 4xx/5xx를 뭉뚱그려 일반화된 한국어 메시지로만 바꾸고, 정작 어느 API 경로에서 실패했는지/GitHub이 실제로 뭐라고 답했는지는 로그에 전혀 안 남기고 있었음(21번의 "조용한 실패"와 같은 유형). 아래 순서로 좁혀감:
1. 각 GitHub API 호출 지점(`getJson`/`postJson`/`patchJson`/`getFileContentOrNull`/`listDirectoryNamesOrEmpty`)에 실패 시 경로+상태코드를 로그로 남기도록 추가 → 정확히 `POST .../git/trees`에서 404가 난다는 것까지는 확인.
2. 그런데 트리 생성에 쓰인 `base_tree`, blob sha 등을 그대로 `curl`로 재현했더니 **성공(201)** — 즉 API 자체나 권한 자체는 문제가 아니었음. 이 시점에서 "코드가 실제로 보내는 값과 내가 재현한 값이 정말 같은가"를 의심하고, 실패 직전 요청 바디(`base_tree`, `tree` 배열 전체)를 그대로 로그로 남기도록 한 번 더 추가.
3. 로그에 찍힌 실제 요청 바디를 그대로 `curl`로 재현하니 **그제서야 재현됨(같은 404)**. 재현된 요청과 이전에 성공했던 재현 요청의 유일한 차이는 `tree` 배열 안에 `.github/workflows/zcs-verify-npm.yml` 경로가 포함되어 있었다는 것.

**진짜 원인**: GitHub은 classic PAT로 `.github/workflows/` 아래 파일을 생성/수정하려면 `repo` 스코프만으로는 안 되고 별도의 **`workflow`** 스코프가 있어야 함. 이 스코프가 없으면 GitHub이 보안상 이유를 숨기려고 403(권한 부족)이 아니라 **404(Not Found)**를 돌려줌 — 그래서 "저장소를 못 찾는다"는 완전히 엉뚱한 방향으로 오해하게 만드는 게 이 버그의 핵심 함정이었음. 토큰 발급 시 `repo`만 체크하라고 안내했던 게 원인 — `workflow` 스코프까지 체크하도록 다시 발급하니 즉시 해결됨.

**배운 것**: (1) 21번에서 얻은 교훈("로그 없이는 원인을 못 찾는다")이 여기서도 그대로 적용됨 — 이번엔 상태코드만으로는 부족했고 응답 본문과 요청 바디까지 남겨야 진짜 원인이 보였음. (2) GitHub API가 보안을 이유로 403 대신 404를 돌려주는 경우가 실제로 있다는 것 — 상태 코드를 액면 그대로 믿지 말고, 공식 문서에 정의된 것과 다른 코드가 오면 "왜 이 코드를 골랐을까"까지 의심해봐야 함. (3) `.github/workflows/`를 API로 건드리는 기능은 반드시 사용 안내에 `workflow` 스코프를 명시해야 함 — `GithubPrModal.tsx`의 안내 문구를 "repo, workflow 권한이 있는 토큰이 필요합니다"로 수정 완료.

**최종 확인(2026-09-27)**: `workflow` 스코프를 추가한 토큰으로 재시도해서 PR이 정상 생성됨(`gwangyeon7/zcs-demo-vuln-project` #1, lodash/axios/minimist 3개 패키지 수정). 자동으로 추가된 `zcs-verify-npm.yml` 체크가 GitHub Actions에서 실제로 돌아서 **"All checks have passed"**로 통과하는 것까지 확인함 — ZIP 경로(21번, npm install 후 `found 0 vulnerabilities`)와 마찬가지로 PR 경로도 "발견 → 자동수정 → 실제 설치 검증"까지 완전히 end-to-end로 살아있는 것을 라이브로 검증 완료.

### 발표에서 설명할 포인트 (초안)
> "같은 자동수정 계산 로직을 두 가지 다른 방식으로 전달하도록 설계했습니다. 저장소가 있는 프로젝트는 GitHub Actions에 검증을 위임해서, 저희 서버가 낯선 코드를 실행할 필요도 없고 프로젝트 크기에 따른 속도 문제도 없습니다. 반면 저장소가 없는 zip 프로젝트는 이 방법을 쓸 수 없어서, 저희가 직접 격리된 검증 인프라를 만들어야 했습니다 — 그 과정에서 인프라 격리, 아웃바운드 화이트리스트, 타임아웃 체인 같은 실전 문제들을 겪고 해결했습니다. 두 경로를 비교해보면 '검증을 어디서, 누구의 자원으로 실행하는가'가 보안과 성능 모두에 얼마나 큰 영향을 주는지 잘 드러난다고 생각합니다."
