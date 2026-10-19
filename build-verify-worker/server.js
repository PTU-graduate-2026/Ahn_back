// zcs-build-verify-worker
//
// 저장소가 없는 ZIP 프로젝트도 "버전 숫자만 바꾸고 끝"이 아니라
// 실제로 npm install / mvn compile이 되는지 검증해주기 위한 워커.
//
// 이 서버는 반드시 프론트/백엔드와 분리된, 내부 자원에 접근 권한이 없는
// 전용 EC2에서만 돌아가야 함(LEARNING_NOTES.md 21번 참고).
// - 인바운드: AWS 보안그룹으로 백엔드 EC2의 프라이빗 IP만 허용
// - 추가 방어: WORKER_API_KEY 헤더 검증(x-zcs-worker-key)
// - 아웃바운드: 이 서버가 실행하는 도커 컨테이너는 Squid 프록시(3128)를 거쳐야만
//   npm/Maven 레지스트리에 나갈 수 있음(그 외 도메인은 Squid가 차단)

const express = require("express");
const multer = require("multer");
const AdmZip = require("adm-zip");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const app = express();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 200 * 1024 * 1024 } });

const PORT = process.env.PORT || 5000;
const API_KEY = process.env.WORKER_API_KEY || null;
// 컨테이너가 아웃바운드로 나갈 때 반드시 거치는 화이트리스트 프록시.
// host.docker.internal은 --add-host=host.docker.internal:host-gateway 로 컨테이너에 주입됨.
const PROXY_HOST = process.env.PROXY_HOST || "host.docker.internal";
const PROXY_PORT = process.env.PROXY_PORT || "3128";
const PROXY_URL = `http://${PROXY_HOST}:${PROXY_PORT}`;

const BUILD_TIMEOUT_MS = 120 * 1000; // 2분 — 넘으면 실패 처리 + 강제 종료

// pom.xml의 Java 버전 표기에 맞춰 사용할 공식 Maven 도커 이미지 태그.
// 태그 존재 여부는 Docker Hub 정책에 따라 바뀔 수 있으니, 실제 사용 전 한 번은 pull 테스트 필요.
const JAVA_IMAGE_MAP = {
  "8": "maven:3.8-eclipse-temurin-8",
  "11": "maven:3.9-eclipse-temurin-11",
  "17": "maven:3.9-eclipse-temurin-17",
  "21": "maven:3.9-eclipse-temurin-21",
};

function resolveJavaImage(javaVersion) {
  return JAVA_IMAGE_MAP[String(javaVersion)] || JAVA_IMAGE_MAP["17"];
}

// exit code만으로는 "설치는 되지만 이 버전 자체가 문제 있다"는 신호를 놓침
// (예: npm이 "Bad release, 이전 버전 쓰세요"라고 경고해도 npm install은 exit 0으로 끝남).
// 로그에서 그런 경고 줄을 뽑아서 심각도별로 나눔:
// - critical: "이 버전 자체를 쓰면 안 된다"는 뜻이라 최종 success를 뒤집는 근거로 씀
// - warning: 참고할 만하지만 그것만으로 이 버전을 거부할 근거는 아님
const CRITICAL_PATTERNS = [/bad release/i, /do not use/i, /malicious/i, /security holes?/i, /unpublished/i];

function extractPackageWarnings(logOutput) {
  const lines = logOutput.split("\n").map((l) => l.trim()).filter(Boolean);
  const deprecationLines = lines.filter((line) => /deprecated/i.test(line));
  const critical = [...new Set(deprecationLines.filter((line) => CRITICAL_PATTERNS.some((p) => p.test(line))))];
  const warning = [...new Set(deprecationLines.filter((line) => !critical.includes(line)))];
  return {
    critical: critical.slice(0, 20),
    warning: warning.slice(0, 20),
  };
}

// 인증 미들웨어 — 보안그룹이 뚫리는 최악의 경우를 대비한 2차 방어선
app.use((req, res, next) => {
  if (!API_KEY) return next(); // 키를 아직 설정 안 했다면(로컬 테스트용) 통과
  const provided = req.header("x-zcs-worker-key");
  if (provided !== API_KEY) {
    return res.status(401).json({ error: "인증 실패" });
  }
  next();
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.post("/verify", upload.single("file"), async (req, res) => {
  const type = req.body.type; // "npm" | "java"
  const javaVersion = req.body.javaVersion || "17";

  if (!req.file) {
    return res.status(400).json({ error: "file 필드로 zip을 첨부해야 함" });
  }
  if (type !== "npm" && type !== "java") {
    return res.status(400).json({ error: "type은 npm 또는 java여야 함" });
  }

  const jobId = crypto.randomUUID();
  const workDir = path.join(os.tmpdir(), "zcs-verify", jobId);
  const extractDir = path.join(workDir, "project");

  // 요청이 실제로 도착했는지 자체를 확인할 방법이 없어서(성공 시 로그가 하나도 안 남음)
  // 디버깅하다 막힌 적이 있음 - 요청 수신/완료 시점에 항상 로그를 남기도록 추가.
  console.log(`[verify][${jobId}] 요청 수신: type=${type}, file=${req.file.originalname}, size=${req.file.size}bytes`);

  try {
    fs.mkdirSync(extractDir, { recursive: true });

    const zip = new AdmZip(req.file.buffer);
    zip.extractAllTo(extractDir, true);

    const result = await runVerification(type, javaVersion, extractDir, jobId);
    console.log(`[verify][${jobId}] 완료: success=${result.success}, exitCode=${result.exitCode}, timedOut=${result.timedOut}`);
    res.json(result);
  } catch (err) {
    console.error(`[verify][${jobId}] 처리 실패:`, err);
    res.status(500).json({ success: false, error: "워커 처리 중 오류: " + err.message });
  } finally {
    fs.rm(workDir, { recursive: true, force: true }, () => {});
  }
});

function runVerification(type, javaVersion, extractDir, jobId) {
  return new Promise((resolve) => {
    const containerName = `zcs-verify-${jobId}`;
    const commonArgs = [
      "run",
      "--rm",
      "--name", containerName,
      // 512m는 실제 프로젝트(수백 개 컴포넌트) npm install 시 OOM으로 죽는 걸 확인해서 올림.
      // 워커 EC2가 t3.micro(RAM 1GB)라 스왑 2GB를 추가로 잡아준 뒤에만 의미 있음 - README 참고.
      "--memory", type === "java" ? "1g" : "1536m",
      "--cpus", "1",
      "--add-host", "host.docker.internal:host-gateway",
      "-e", `HTTPS_PROXY=${PROXY_URL}`,
      "-e", `HTTP_PROXY=${PROXY_URL}`,
      "-e", "NO_PROXY=localhost,127.0.0.1",
      "-v", `${extractDir}:/work`,
      "-w", "/work",
    ];

    let image, cmd;
    if (type === "npm") {
      image = "node:20-alpine";
      // npm run build는 일부러 뺐음 - 우리가 확인하려는 건 "이 버전 조합으로 설치가 되는가"이지
      // "전체 프로덕션 빌드가 완성되는가"가 아님. build는 환경변수/타입에러 등 버전 문제와
      // 무관한 이유로도 실패해서 검증 시간만 길어지고(대형 프로젝트는 수십 초~분 단위) 오탐 위험도 있었음.
      cmd = "npm install --no-audit --no-fund";
    } else {
      image = resolveJavaImage(javaVersion);
      const proxyProps =
        `-Dhttps.proxyHost=${PROXY_HOST} -Dhttps.proxyPort=${PROXY_PORT} ` +
        `-Dhttp.proxyHost=${PROXY_HOST} -Dhttp.proxyPort=${PROXY_PORT}`;
      cmd = `mvn -B compile ${proxyProps}`;
    }

    const args = [...commonArgs, image, "sh", "-c", cmd];
    const child = spawn("docker", args, { stdio: ["ignore", "pipe", "pipe"] });

    let logOutput = "";
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      spawn("docker", ["kill", containerName]); // --rm 이라 kill되면 컨테이너도 자동 정리됨
    }, BUILD_TIMEOUT_MS);

    child.stdout.on("data", (d) => (logOutput += d.toString()));
    child.stderr.on("data", (d) => (logOutput += d.toString()));

    child.on("close", (exitCode) => {
      clearTimeout(timer);
      // 로그가 너무 길면 응답/저장 파일이 비대해지므로 마지막 8000자만 유지
      const trimmedLog = logOutput.length > 8000 ? logOutput.slice(-8000) : logOutput;
      const warnings = extractPackageWarnings(logOutput);
      // exit code는 0(설치 성공)이어도, npm/maven이 "이 버전 자체를 쓰지 말라"고 직접 경고했으면
      // 이 수정 제안은 채택하면 안 되는 것으로 보고 success를 뒤집음.
      const success = !timedOut && exitCode === 0 && warnings.critical.length === 0;
      resolve({
        success,
        exitCode,
        timedOut,
        log: trimmedLog,
        warnings,
      });
    });

    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ success: false, exitCode: null, timedOut: false, log: "docker 실행 실패: " + err.message });
    });
  });
}

app.listen(PORT, () => {
  console.log(`[zcs-build-verify-worker] listening on :${PORT}, proxy=${PROXY_URL}`);
});
