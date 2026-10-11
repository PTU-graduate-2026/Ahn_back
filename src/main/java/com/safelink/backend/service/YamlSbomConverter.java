package com.safelink.backend.service;

import com.fasterxml.jackson.core.JsonEncoding;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

// YAML로 된 SBOM(SPDX YAML 등)을 같은 구조의 JSON으로 바꿔준다.
// Syft/Grype는 YAML SBOM을 읽지 못하지만, SPDX YAML은 SPDX JSON과 필드 구조가 똑같아서
// JSON으로만 바꿔주면 기존 분석 흐름(syft convert → grype)을 그대로 탈 수 있다.
public final class YamlSbomConverter {

    private YamlSbomConverter() {
    }

    public static boolean isYamlFile(Path path) {
        String name = path.getFileName().toString().toLowerCase();
        return name.endsWith(".yaml") || name.endsWith(".yml");
    }

    // 변환한 JSON 임시 파일 경로를 돌려준다. 호출한 쪽에서 다 쓰고 지워야 한다.
    //
    // YAML은 따옴표 없는 값을 숫자로 해석해서 versionInfo: 1.10 → 1.1처럼 버전이 망가지고,
    // SPDX JSON은 버전 등을 문자열로 요구해서 숫자가 들어가면 Syft가 읽지 못한다.
    // 그래서 숫자는 원래 적힌 글자 그대로 문자열로 옮긴다.
    // 예외: CycloneDX 최상위 "version"(BOM 개정 번호)은 스키마상 정수여야 해서 숫자로 둔다.
    public static Path convertToJson(Path yamlPath) throws IOException {
        Path output = Files.createTempFile("sbom-yaml-", ".json");
        try (JsonParser parser = new YAMLFactory().createParser(yamlPath.toFile());
             JsonGenerator generator = new JsonFactory().createGenerator(output.toFile(), JsonEncoding.UTF8)) {

            int depth = 0;
            JsonToken token;
            while ((token = parser.nextToken()) != null) {
                switch (token) {
                    case START_OBJECT -> {
                        generator.writeStartObject();
                        depth++;
                    }
                    case START_ARRAY -> {
                        generator.writeStartArray();
                        depth++;
                    }
                    case END_OBJECT -> {
                        generator.writeEndObject();
                        depth--;
                    }
                    case END_ARRAY -> {
                        generator.writeEndArray();
                        depth--;
                    }
                    case FIELD_NAME -> generator.writeFieldName(parser.currentName());
                    case VALUE_NUMBER_INT -> {
                        if (depth == 1 && "version".equals(parser.currentName())) {
                            generator.writeNumber(parser.getBigIntegerValue());
                        } else {
                            generator.writeString(parser.getText());
                        }
                    }
                    case VALUE_NUMBER_FLOAT, VALUE_STRING -> generator.writeString(parser.getText());
                    case VALUE_TRUE -> generator.writeBoolean(true);
                    case VALUE_FALSE -> generator.writeBoolean(false);
                    case VALUE_NULL -> generator.writeNull();
                    default -> generator.copyCurrentEvent(parser);
                }
                // 한 파일에 문서가 여러 개(---)면 첫 문서만 쓴다 (JSON은 최상위 값이 하나여야 함)
                if (depth == 0) {
                    break;
                }
            }
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(output);
            throw e instanceof IOException io ? io : new IOException(e);
        }
        return output;
    }
}
