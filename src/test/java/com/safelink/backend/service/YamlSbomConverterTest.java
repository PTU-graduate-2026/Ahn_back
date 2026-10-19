package com.safelink.backend.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class YamlSbomConverterTest {

    @TempDir
    Path tempDir;

    private JsonNode convert(String yaml) throws Exception {
        Path input = tempDir.resolve("sbom.yaml");
        Files.writeString(input, yaml);
        Path output = YamlSbomConverter.convertToJson(input);
        try {
            return new ObjectMapper().readTree(output.toFile());
        } finally {
            Files.deleteIfExists(output);
        }
    }

    @Test
    void SPDX_YAML을_같은_구조의_JSON으로_바꾼다() throws Exception {
        JsonNode json = convert("""
                spdxVersion: SPDX-2.3
                SPDXID: SPDXRef-DOCUMENT
                packages:
                  - name: lodash
                    versionInfo: 4.17.15
                    filesAnalyzed: false
                    externalRefs:
                      - referenceType: purl
                        referenceLocator: pkg:npm/lodash@4.17.15
                """);

        assertThat(json.path("spdxVersion").asText()).isEqualTo("SPDX-2.3");
        JsonNode pkg = json.path("packages").get(0);
        assertThat(pkg.path("name").asText()).isEqualTo("lodash");
        assertThat(pkg.path("versionInfo").asText()).isEqualTo("4.17.15");
        assertThat(pkg.path("filesAnalyzed").isBoolean()).isTrue();
        assertThat(pkg.path("externalRefs").get(0).path("referenceLocator").asText())
                .isEqualTo("pkg:npm/lodash@4.17.15");
    }

    @Test
    void 따옴표_없는_숫자_버전은_적힌_글자_그대로_문자열로_옮긴다() throws Exception {
        JsonNode json = convert("""
                packages:
                  - name: a
                    versionInfo: 1.10
                  - name: b
                    versionInfo: 3
                """);

        // YAML 숫자로 읽으면 1.10 → 1.1, 3 → 숫자 3 이 되어 SPDX JSON으로 못 읽힌다
        assertThat(json.path("packages").get(0).path("versionInfo").isTextual()).isTrue();
        assertThat(json.path("packages").get(0).path("versionInfo").asText()).isEqualTo("1.10");
        assertThat(json.path("packages").get(1).path("versionInfo").isTextual()).isTrue();
        assertThat(json.path("packages").get(1).path("versionInfo").asText()).isEqualTo("3");
    }

    @Test
    void CycloneDX_최상위_version만_정수로_남기고_specVersion은_문자열로_둔다() throws Exception {
        JsonNode json = convert("""
                bomFormat: CycloneDX
                specVersion: 1.4
                version: 1
                components:
                  - type: library
                    name: lodash
                    version: 4
                """);

        assertThat(json.path("bomFormat").asText()).isEqualTo("CycloneDX");
        assertThat(json.path("specVersion").isTextual()).isTrue();
        assertThat(json.path("specVersion").asText()).isEqualTo("1.4");
        assertThat(json.path("version").isInt()).isTrue();
        assertThat(json.path("components").get(0).path("version").isTextual()).isTrue();
    }

    @Test
    void 문서가_여러_개면_첫_문서만_쓴다() throws Exception {
        JsonNode json = convert("""
                name: first
                ---
                name: second
                """);

        assertThat(json.path("name").asText()).isEqualTo("first");
    }

    @Test
    void 확장자로_YAML_파일인지_판단한다() {
        assertThat(YamlSbomConverter.isYamlFile(Path.of("/tmp/a.yaml"))).isTrue();
        assertThat(YamlSbomConverter.isYamlFile(Path.of("/tmp/a.YML"))).isTrue();
        assertThat(YamlSbomConverter.isYamlFile(Path.of("/tmp/a.json"))).isFalse();
    }

    @Test
    void 잘못된_YAML이면_예외를_던진다() throws Exception {
        Path input = tempDir.resolve("broken.yaml");
        Files.writeString(input, "packages: [unclosed\n  - : :");

        assertThatThrownBy(() -> YamlSbomConverter.convertToJson(input)).isInstanceOf(Exception.class);
    }
}
