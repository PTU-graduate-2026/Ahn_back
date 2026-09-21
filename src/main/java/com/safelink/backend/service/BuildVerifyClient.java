package com.safelink.backend.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

// 격리 빌드검증 워커(별도 EC2, LEARNING_NOTES.md 21번 참고)를 호출하는 얇은 클라이언트.
// 저장소가 없는 ZIP 프로젝트도 실제로 npm install / mvn compile이 되는지 검증받기 위해 씀.
// 워커 URL이 설정 안 돼 있으면(로컬 개발 환경 등) 호출 자체를 건너뛰고 "미시도"로 응답한다 -
// 이 검증이 없어도 기존 기능(경고문만 남기는 방식)이 그대로 동작해야 하기 때문.
@Component
public class BuildVerifyClient {

    @Value("${app.build-verify-worker.url:}")
    private String workerUrl;

    @Value("${app.build-verify-worker.api-key:}")
    private String apiKey;

    private final ObjectMapper mapper = new ObjectMapper();
    private RestClient restClient;

    // 워커의 빌드 타임아웃(2분)보다 넉넉하게 여유를 둔다 - 여기서 먼저 끊기면
    // 워커는 끝까지 돌고 있는데 우리만 "실패"로 오판하게 됨.
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(170);

    private RestClient client() {
        if (restClient == null) {
            HttpClient httpClient = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(10))
                    .build();
            JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
            requestFactory.setReadTimeout(READ_TIMEOUT);
            restClient = RestClient.builder().requestFactory(requestFactory).build();
        }
        return restClient;
    }

    public boolean isConfigured() {
        return workerUrl != null && !workerUrl.isBlank();
    }

    public static class VerifyResult {
        public boolean attempted;   // 워커 호출 자체가 됐는지 (URL 미설정/네트워크 오류면 false)
        public boolean success;     // 실제 install/compile 성공 + 심각한 경고 없음
        public boolean timedOut;
        public List<String> criticalWarnings = new ArrayList<>();
        public List<String> warnings = new ArrayList<>();
        public String log = "";
        public String failureReason = ""; // attempted=false일 때 사유(사용자에게 그대로 보여줄 문구)
    }

    // zipBytes: 검증 대상 디렉터리(프로젝트 루트 또는 pom.xml/package.json이 있는 폴더)를 압축한 것.
    // type: "npm" 또는 "java". javaVersion: java일 때만 사용, null이면 워커가 기본값(17) 사용.
    public VerifyResult verify(byte[] zipBytes, String type, String javaVersion) {
        VerifyResult result = new VerifyResult();

        if (!isConfigured()) {
            // 이 분기가 예전엔 아무 로그도 안 남겨서, 워커가 아예 호출되는지조차 알 수 없었던
            // "조용한 실패"의 유력 용의자였음 - 이제는 반드시 로그를 남김.
            System.out.println("[build-verify] 워커 미설정(workerUrl 비어있음) - 검증 단계 건너뜀");
            result.attempted = false;
            result.failureReason = "빌드검증 워커가 설정되지 않아 이 단계는 건너뜀(설치/컴파일 여부는 직접 확인 필요).";
            return result;
        }

        try {
            ByteArrayResource fileResource = new ByteArrayResource(zipBytes) {
                @Override
                public String getFilename() {
                    return "project.zip";
                }
            };

            MultiValueMap<String, Object> body = new LinkedMultiValueMap<>();
            body.add("file", fileResource);
            body.add("type", type);
            if (javaVersion != null && !javaVersion.isBlank()) {
                body.add("javaVersion", javaVersion);
            }

            // 성공 시에는 로그가 하나도 안 남아서 "워커까지 도달했는지" 자체를 알 수 없던 문제가 있었음.
            // 호출 시작/끝을 항상 로그로 남겨서 백엔드 쪽에서도 요청 흐름을 추적할 수 있게 함.
            System.out.println("[build-verify] 워커 호출 시작: type=" + type + ", size=" + zipBytes.length + "bytes, url=" + workerUrl);

            String response = client().post()
                    .uri(workerUrl.replaceAll("/+$", "") + "/verify")
                    .header("x-zcs-worker-key", apiKey)
                    .contentType(MediaType.MULTIPART_FORM_DATA)
                    .body(body)
                    .retrieve()
                    .body(String.class);

            JsonNode root = mapper.readTree(response);
            result.attempted = true;
            result.success = root.path("success").asBoolean(false);
            result.timedOut = root.path("timedOut").asBoolean(false);
            result.log = root.path("log").asText("");

            JsonNode warningsNode = root.path("warnings");
            for (JsonNode n : warningsNode.path("critical")) {
                result.criticalWarnings.add(n.asText());
            }
            for (JsonNode n : warningsNode.path("warning")) {
                result.warnings.add(n.asText());
            }
            System.out.println("[build-verify] 워커 호출 완료: success=" + result.success + ", timedOut=" + result.timedOut);
            return result;
        } catch (RestClientException e) {
            System.err.println("[build-verify] 워커 호출 실패: " + e.getMessage());
            result.attempted = false;
            result.failureReason = "빌드검증 워커에 연결하지 못해 이 단계는 건너뜀(설치/컴파일 여부는 직접 확인 필요).";
            return result;
        } catch (Exception e) {
            System.err.println("[build-verify] 워커 응답 처리 실패: " + e.getMessage());
            result.attempted = false;
            result.failureReason = "빌드검증 워커 응답을 처리하지 못해 이 단계는 건너뜀(설치/컴파일 여부는 직접 확인 필요).";
            return result;
        }
    }
}
