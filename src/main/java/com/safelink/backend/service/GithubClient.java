package com.safelink.backend.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.safelink.backend.dto.GithubRepoDto;
import com.safelink.backend.exception.GithubApiException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

// GitHub REST API v3의 얇은 래퍼. 여기서 다루는 토큰(PAT)은 항상 호출자가 넘겨준 값을
// 그 요청에만 쓰고 어디에도 저장하지 않는다 (필드로 들고 있지 않음 - 메서드 인자로만 전달).
@Component
public class GithubClient {

    private static final String API_BASE = "https://api.github.com";

    private final RestClient restClient;
    private final ObjectMapper mapper = new ObjectMapper();

    public GithubClient() {
        // SimpleClientHttpRequestFactory(HttpURLConnection 기반)는 PATCH 메서드를 못 보낸다
        // ("Invalid HTTP method: PATCH") - 브랜치 ref 갱신(PATCH /git/refs/heads/{branch})에
        // 필수라서 JDK HttpClient 기반 팩토리를 쓴다.
        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
        requestFactory.setReadTimeout(Duration.ofSeconds(20));

        this.restClient = RestClient.builder()
                .baseUrl(API_BASE)
                .requestFactory(requestFactory)
                .defaultHeader(HttpHeaders.ACCEPT, "application/vnd.github+json")
                .defaultHeader("X-GitHub-Api-Version", "2022-11-28")
                .build();
    }

    // ===== 저장소 목록 =====

    public List<GithubRepoDto> listRepos(String token) {
        List<GithubRepoDto> repos = new ArrayList<>();
        for (int page = 1; page <= 5; page++) {
            JsonNode array = getJson(token, "/user/repos?per_page=100&sort=updated&page=" + page);
            if (!array.isArray() || array.isEmpty()) {
                break;
            }
            for (JsonNode repo : array) {
                repos.add(toRepoDto(repo));
            }
            if (array.size() < 100) {
                break; // 마지막 페이지
            }
        }
        return repos;
    }

    public GithubRepoDto getRepo(String token, String fullName) {
        JsonNode repo = getJson(token, "/repos/" + fullName);
        return toRepoDto(repo);
    }

    private GithubRepoDto toRepoDto(JsonNode repo) {
        JsonNode permissions = repo.path("permissions");
        return new GithubRepoDto(
                repo.path("full_name").asText(""),
                repo.path("name").asText(""),
                repo.path("owner").path("login").asText(""),
                repo.path("private").asBoolean(false),
                repo.path("default_branch").asText("main"),
                permissions.path("push").asBoolean(false)
        );
    }

    // ===== 브랜치 =====

    public String getBranchHeadSha(String token, String fullName, String branch) {
        JsonNode ref = getJson(token, "/repos/" + fullName + "/git/ref/heads/" + branch);
        String sha = ref.path("object").path("sha").asText("");
        if (sha.isBlank()) {
            throw new GithubApiException("기본 브랜치(" + branch + ")의 최신 커밋을 찾을 수 없습니다.");
        }
        return sha;
    }

    public void createBranch(String token, String fullName, String newBranch, String fromSha) {
        Map<String, Object> body = Map.of(
                "ref", "refs/heads/" + newBranch,
                "sha", fromSha
        );
        postJson(token, "/repos/" + fullName + "/git/refs", body);
    }

    public void deleteBranchQuietly(String token, String fullName, String branch) {
        try {
            restClient.delete()
                    .uri("/repos/" + fullName + "/git/refs/heads/" + branch)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .retrieve()
                    .toBodilessEntity();
        } catch (Exception e) {
            // 정리 실패는 사용자에게 보여줄 에러가 아니다 - 로그만 남긴다.
            System.err.println("[github] 실패 후 브랜치 정리 실패: " + fullName + "/" + branch + " - " + e.getMessage());
        }
    }

    // ===== 파일 내용 =====

    public static class FileContent {
        private final String decodedContent;

        public FileContent(String decodedContent) {
            this.decodedContent = decodedContent;
        }

        public String getDecodedContent() {
            return decodedContent;
        }
    }

    // 해당 경로가 그 브랜치에 없으면(404) null을 돌려준다 - 호출자가 "이 저장소엔 없는 파일"로 스킵하도록.
    public FileContent getFileContentOrNull(String token, String fullName, String path, String ref) {
        JsonNode node;
        try {
            String body = restClient.get()
                    .uri("/repos/" + fullName + "/contents/" + encodePath(path) + "?ref=" + ref)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .retrieve()
                    .body(String.class);
            node = mapper.readTree(body);
        } catch (RestClientResponseException e) {
            if (e.getStatusCode().value() == HttpStatus.NOT_FOUND.value()) {
                return null;
            }
            // 404가 아닌 다른 에러(401/403/5xx 등)는 그동안 어느 호출에서 났는지 로그가 안 남아서
            // 원인 추적이 안 됐음 - 경로/상태코드만 남김(토큰은 안 남김).
            System.err.println("[github] getFileContentOrNull 실패: path=" + path + ", status=" + e.getStatusCode()
                    + ", body=" + e.getResponseBodyAsString());
            throw translate(e);
        } catch (RestClientException e) {
            // 원인은 서버 로그로만 남긴다 (토큰은 여기 안 지나감 - 메시지엔 URL/이유만 담김).
            System.err.println("[github] 연결 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 연결에 실패했습니다.");
        } catch (Exception e) {
            System.err.println("[github] 응답 처리 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 응답을 처리하지 못했습니다.");
        }

        if (node.path("truncated").asBoolean(false)) {
            throw new GithubApiException("파일이 너무 커서(" + path + ") 자동 수정을 적용할 수 없습니다.");
        }
        String base64 = node.path("content").asText("");
        String decoded = new String(
                Base64.getMimeDecoder().decode(base64.getBytes(StandardCharsets.UTF_8)),
                StandardCharsets.UTF_8
        );
        return new FileContent(decoded);
    }

    // 디렉터리 경로의 항목 이름 목록을 돌려준다. 그 경로가 없으면(404) 빈 리스트 -
    // 호출자가 "이 저장소엔 이 디렉터리가 없다"로 해석하도록.
    public List<String> listDirectoryNamesOrEmpty(String token, String fullName, String path, String ref) {
        try {
            String body = restClient.get()
                    .uri("/repos/" + fullName + "/contents/" + encodePath(path) + "?ref=" + ref)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .retrieve()
                    .body(String.class);
            JsonNode array = mapper.readTree(body);
            List<String> names = new ArrayList<>();
            if (array.isArray()) {
                for (JsonNode entry : array) {
                    names.add(entry.path("name").asText(""));
                }
            }
            return names;
        } catch (RestClientResponseException e) {
            if (e.getStatusCode().value() == HttpStatus.NOT_FOUND.value()) {
                return List.of();
            }
            System.err.println("[github] listDirectoryNamesOrEmpty 실패: path=" + path + ", status=" + e.getStatusCode()
                    + ", body=" + e.getResponseBodyAsString());
            throw translate(e);
        } catch (RestClientException e) {
            System.err.println("[github] 연결 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 연결에 실패했습니다.");
        } catch (Exception e) {
            System.err.println("[github] 응답 처리 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 응답을 처리하지 못했습니다.");
        }
    }

    // ===== 커밋 (Git Data API로 변경 파일들을 한 커밋에 묶는다) =====

    public static class PendingFileChange {
        private final String path;
        private final String newContent;

        public PendingFileChange(String path, String newContent) {
            this.path = path;
            this.newContent = newContent;
        }

        public String getPath() {
            return path;
        }

        public String getNewContent() {
            return newContent;
        }
    }

    public static class PullRequestResult {
        private final String htmlUrl;
        private final int number;

        public PullRequestResult(String htmlUrl, int number) {
            this.htmlUrl = htmlUrl;
            this.number = number;
        }

        public String getHtmlUrl() {
            return htmlUrl;
        }

        public int getNumber() {
            return number;
        }
    }

    // baseSha(브랜치가 가리키던 커밋)를 기준으로 변경분을 blob→tree→commit 순으로 만들고
    // 브랜치 ref를 새 커밋으로 옮긴다. 파일마다 따로 커밋하지 않고 하나의 커밋으로 묶는다.
    public void commitFiles(String token, String fullName, String branch, String baseSha,
                             String commitMessage, List<PendingFileChange> changes) {
        if (changes.isEmpty()) {
            return;
        }

        JsonNode baseCommit = getJson(token, "/repos/" + fullName + "/git/commits/" + baseSha);
        String baseTreeSha = baseCommit.path("tree").path("sha").asText("");

        List<Map<String, Object>> treeEntries = new ArrayList<>();
        for (PendingFileChange change : changes) {
            JsonNode blob = postJson(token, "/repos/" + fullName + "/git/blobs", Map.of(
                    "content", change.getNewContent(),
                    "encoding", "utf-8"
            ));
            String blobSha = blob.path("sha").asText("");
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("path", change.getPath());
            entry.put("mode", "100644");
            entry.put("type", "blob");
            entry.put("sha", blobSha);
            treeEntries.add(entry);
        }

        // 실패 시 정확히 어떤 base_tree/entry를 보냈는지 봐야 원인을 알 수 있어서 요청 내용 자체를 남김.
        System.err.println("[github] git/trees 요청: base_tree=" + baseTreeSha + ", entries=" + treeEntries);
        JsonNode tree = postJson(token, "/repos/" + fullName + "/git/trees", Map.of(
                "base_tree", baseTreeSha,
                "tree", treeEntries
        ));
        String newTreeSha = tree.path("sha").asText("");

        JsonNode commit = postJson(token, "/repos/" + fullName + "/git/commits", Map.of(
                "message", commitMessage,
                "tree", newTreeSha,
                "parents", List.of(baseSha)
        ));
        String newCommitSha = commit.path("sha").asText("");

        patchJson(token, "/repos/" + fullName + "/git/refs/heads/" + branch, Map.of(
                "sha", newCommitSha
        ));
    }

    // ===== Pull Request =====

    public PullRequestResult createPullRequest(String token, String fullName, String title, String body,
                                                String head, String base) {
        JsonNode pr = postJson(token, "/repos/" + fullName + "/pulls", Map.of(
                "title", title,
                "body", body,
                "head", head,
                "base", base
        ));
        return new PullRequestResult(pr.path("html_url").asText(""), pr.path("number").asInt(0));
    }

    // ===== 저장소 코드 내려받기 (GitHub 저장소 직접 분석용) =====

    // 저장소를 특정 커밋(ref) 기준 ZIP으로 내려받는다.
    // GitHub는 /zipball 요청에 302로 codeload.github.com의 임시 URL을 돌려주는데,
    // 그 URL 자체에 1회용 접근 토큰이 들어 있으므로 두 번째 요청에는 우리 PAT를 붙이지 않는다
    // (다른 호스트로 PAT가 흘러가지 않게 리다이렉트를 자동으로 따라가지 않고 직접 처리).
    // 압축 안에는 "owner-repo-sha7/" 최상위 폴더가 한 겹 있다 - PR 경로 맞추기는 GithubPrService가 처리.
    public byte[] downloadZipball(String token, String fullName, String ref, long maxBytes) {
        HttpClient noRedirectClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        try {
            HttpRequest apiRequest = HttpRequest.newBuilder()
                    .uri(URI.create(API_BASE + "/repos/" + fullName + "/zipball/" + ref))
                    .timeout(Duration.ofSeconds(30))
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .header(HttpHeaders.ACCEPT, "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .GET()
                    .build();
            HttpResponse<InputStream> apiResponse =
                    noRedirectClient.send(apiRequest, HttpResponse.BodyHandlers.ofInputStream());
            int status = apiResponse.statusCode();

            if (status == 200) {
                return readLimited(apiResponse.body(), maxBytes);
            }
            apiResponse.body().close();
            if (status == 301 || status == 302 || status == 307) {
                String location = apiResponse.headers().firstValue("location")
                        .orElseThrow(() -> new GithubApiException("저장소 압축 파일 주소를 받지 못했습니다."));
                HttpRequest downloadRequest = HttpRequest.newBuilder()
                        .uri(URI.create(location))
                        .timeout(Duration.ofSeconds(120))
                        .GET()
                        .build();
                HttpResponse<InputStream> downloadResponse =
                        noRedirectClient.send(downloadRequest, HttpResponse.BodyHandlers.ofInputStream());
                if (downloadResponse.statusCode() != 200) {
                    downloadResponse.body().close();
                    System.err.println("[github] zipball 다운로드 실패: status=" + downloadResponse.statusCode());
                    throw new GithubApiException("저장소 코드를 내려받지 못했습니다. 잠시 후 다시 시도해주세요.");
                }
                return readLimited(downloadResponse.body(), maxBytes);
            }

            System.err.println("[github] zipball 요청 실패: repo=" + fullName + ", status=" + status);
            if (status == 401) {
                throw new GithubApiException("GitHub 토큰이 유효하지 않습니다. 토큰을 다시 확인해주세요.");
            }
            if (status == 403 || status == 404) {
                throw new GithubApiException("저장소를 찾을 수 없거나 이 토큰으로 접근할 수 없습니다.");
            }
            throw new GithubApiException("저장소 코드를 내려받지 못했습니다. (status " + status + ")");
        } catch (GithubApiException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GithubApiException("저장소 코드 다운로드가 중단되었습니다.");
        } catch (Exception e) {
            System.err.println("[github] zipball 처리 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("저장소 코드를 내려받지 못했습니다.");
        }
    }

    private byte[] readLimited(InputStream in, long maxBytes) throws java.io.IOException {
        try (InputStream input = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            long total = 0;
            int read;
            while ((read = input.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new GithubApiException(
                            "저장소 크기가 너무 큽니다. (최대 " + (maxBytes / (1024 * 1024)) + "MB)");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    // ===== 내부 HTTP 헬퍼 =====

    private String encodePath(String path) {
        // GitHub Contents API는 "/"로 구분된 경로를 그대로 받되, 각 세그먼트는 URL 인코딩되어야 한다.
        StringBuilder sb = new StringBuilder();
        for (String segment : path.split("/")) {
            if (sb.length() > 0) sb.append("/");
            sb.append(java.net.URLEncoder.encode(segment, StandardCharsets.UTF_8).replace("+", "%20"));
        }
        return sb.toString();
    }

    private JsonNode getJson(String token, String path) {
        try {
            String body = restClient.get()
                    .uri(path)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .retrieve()
                    .body(String.class);
            return mapper.readTree(body);
        } catch (RestClientResponseException e) {
            System.err.println("[github] GET 실패: path=" + path + ", status=" + e.getStatusCode()
                    + ", body=" + e.getResponseBodyAsString());
            throw translate(e);
        } catch (RestClientException e) {
            // 원인은 서버 로그로만 남긴다 (토큰은 여기 안 지나감 - 메시지엔 URL/이유만 담김).
            System.err.println("[github] 연결 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 연결에 실패했습니다.");
        } catch (Exception e) {
            System.err.println("[github] 응답 처리 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 응답을 처리하지 못했습니다.");
        }
    }

    private JsonNode postJson(String token, String path, Object requestBody) {
        try {
            String body = restClient.post()
                    .uri(path)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(requestBody)
                    .retrieve()
                    .body(String.class);
            return mapper.readTree(body);
        } catch (RestClientResponseException e) {
            System.err.println("[github] POST 실패: path=" + path + ", status=" + e.getStatusCode()
                    + ", body=" + e.getResponseBodyAsString());
            throw translate(e);
        } catch (RestClientException e) {
            // 원인은 서버 로그로만 남긴다 (토큰은 여기 안 지나감 - 메시지엔 URL/이유만 담김).
            System.err.println("[github] 연결 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 연결에 실패했습니다.");
        } catch (Exception e) {
            System.err.println("[github] 응답 처리 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 응답을 처리하지 못했습니다.");
        }
    }

    private JsonNode patchJson(String token, String path, Object requestBody) {
        try {
            String body = restClient.patch()
                    .uri(path)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(requestBody)
                    .retrieve()
                    .body(String.class);
            return mapper.readTree(body);
        } catch (RestClientResponseException e) {
            System.err.println("[github] PATCH 실패: path=" + path + ", status=" + e.getStatusCode()
                    + ", body=" + e.getResponseBodyAsString());
            throw translate(e);
        } catch (RestClientException e) {
            // 원인은 서버 로그로만 남긴다 (토큰은 여기 안 지나감 - 메시지엔 URL/이유만 담김).
            System.err.println("[github] 연결 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 연결에 실패했습니다.");
        } catch (Exception e) {
            System.err.println("[github] 응답 처리 실패: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            throw new GithubApiException("GitHub 응답을 처리하지 못했습니다.");
        }
    }

    private GithubApiException translate(RestClientResponseException e) {
        HttpStatus status = HttpStatus.resolve(e.getStatusCode().value());
        if (status == HttpStatus.UNAUTHORIZED) {
            return new GithubApiException("GitHub 토큰이 유효하지 않습니다. 토큰을 다시 확인해주세요.");
        }
        if (status == HttpStatus.FORBIDDEN) {
            return new GithubApiException("이 저장소에 대한 권한이 부족합니다. push 권한이 있는 토큰인지 확인해주세요.");
        }
        if (status == HttpStatus.NOT_FOUND) {
            return new GithubApiException("저장소 또는 파일을 찾을 수 없습니다. 저장소 이름과 접근 권한을 확인해주세요.");
        }
        if (status == HttpStatus.UNPROCESSABLE_ENTITY) {
            return new GithubApiException("GitHub 요청이 거부되었습니다. 브랜치 충돌이 있는지 확인 후 다시 시도해주세요.");
        }
        return new GithubApiException("GitHub API 호출에 실패했습니다. (status " + e.getStatusCode().value() + ")");
    }
}
