package com.safelink.backend.service.fix;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

// 자동 수정 로직의 "실제 내용 패치" 부분만 모아둔 곳.
// SbomFileService(ZIP 다운로드)와 GithubPrService(PR 생성) 양쪽이 이 클래스를 공유해서
// 같은 파일이 두 경로에서 다르게 고쳐지는 일이 없도록 한다.
@Component
public class DependencyFixPatcher {

    public static final List<String> NPM_DEP_BLOCKS = List.of(
            "dependencies", "devDependencies", "peerDependencies", "optionalDependencies");

    // package.json의 dependencies 계열 블록에 직접 선언된 패키지명 집합
    public Set<String> collectDeclaredDependencyNames(ObjectNode packageJson) {
        Set<String> names = new HashSet<>();
        for (String block : NPM_DEP_BLOCKS) {
            if (packageJson.path(block) instanceof ObjectNode depBlock) {
                depBlock.fieldNames().forEachRemaining(names::add);
            }
        }
        return names;
    }

    // 직접 의존성: dependencies 계열 블록에 이미 있는 항목의 버전만 올린다.
    public boolean updateDeclaredDependencyVersions(ObjectNode packageJson, Map<String, String> fixes) {
        if (fixes.isEmpty()) {
            return false;
        }
        boolean changed = false;
        for (String block : NPM_DEP_BLOCKS) {
            if (!(packageJson.path(block) instanceof ObjectNode depBlock)) {
                continue;
            }
            for (Map.Entry<String, String> entry : fixes.entrySet()) {
                if (depBlock.has(entry.getKey())) {
                    depBlock.put(entry.getKey(), entry.getValue());
                    changed = true;
                }
            }
        }
        return changed;
    }

    // 전이(숨은) 의존성: package.json "overrides" 필드에 강제 버전으로 추가한다.
    // (npm 8.3+ 표준. 직접 의존성과 충돌하지 않도록 여기엔 전이 의존성만 들어온다.)
    public boolean addOverrides(ObjectNode packageJson, Map<String, String> overrideFixes) {
        if (overrideFixes.isEmpty()) {
            return false;
        }
        ObjectNode overrides = (packageJson.get("overrides") instanceof ObjectNode existing)
                ? existing
                : packageJson.putObject("overrides");

        boolean changed = false;
        for (Map.Entry<String, String> entry : overrideFixes.entrySet()) {
            JsonNode current = overrides.get(entry.getKey());
            if (current == null || !entry.getValue().equals(current.asText())) {
                overrides.put(entry.getKey(), entry.getValue());
                changed = true;
            }
        }
        return changed;
    }

    // package-lock.json: 직접 의존성 항목의 version 문자열만 맞춰준다. (전이 의존성은 건드리지 않음)
    public boolean updatePackageLockDirect(ObjectNode lockRoot, Map<String, String> directFixes) {
        if (directFixes.isEmpty()) {
            return false;
        }
        boolean changed = false;

        if (lockRoot.path("packages").path("") instanceof ObjectNode rootPackageObject) {
            changed = updateDeclaredDependencyVersions(rootPackageObject, directFixes) || changed;
        }

        if (lockRoot.path("packages") instanceof ObjectNode packagesObject) {
            for (Map.Entry<String, String> entry : directFixes.entrySet()) {
                if (packagesObject.get("node_modules/" + entry.getKey()) instanceof ObjectNode packageObject) {
                    packageObject.put("version", entry.getValue());
                    changed = true;
                }
            }
        }

        if (lockRoot.path("dependencies") instanceof ObjectNode dependenciesObject) {
            for (Map.Entry<String, String> entry : directFixes.entrySet()) {
                if (dependenciesObject.get(entry.getKey()) instanceof ObjectNode dependencyObject) {
                    dependencyObject.put("version", entry.getValue());
                    changed = true;
                }
            }
        }

        return changed;
    }

    // pom.xml 문자열을 파싱해서 javaFixVersions에 있는 artifactId의 <version>을 올린다.
    // 바뀐 게 없으면 Optional.empty(), 바뀌었으면 새 XML 문자열을 반환한다.
    // (Path에 직접 쓰지 않고 문자열을 주고받아서, 로컬 파일이든 GitHub에서 받아온 내용이든 그대로 쓸 수 있다.)
    public Optional<String> patchPomXml(String xmlContent, Map<String, String> javaFixVersions) {
        if (javaFixVersions.isEmpty()) {
            return Optional.empty();
        }
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            factory.setNamespaceAware(false);

            Document document = factory.newDocumentBuilder()
                    .parse(new InputSource(new StringReader(xmlContent)));
            NodeList dependencies = document.getElementsByTagName("dependency");
            boolean changed = false;

            for (int i = 0; i < dependencies.getLength(); i++) {
                if (!(dependencies.item(i) instanceof Element dependency)) {
                    continue;
                }

                String artifactId = getChildText(dependency, "artifactId");
                String fixedVersion = javaFixVersions.get(artifactId);
                if (fixedVersion == null || fixedVersion.isBlank()) {
                    continue;
                }

                NodeList versions = dependency.getElementsByTagName("version");
                if (versions.getLength() == 0) {
                    Element versionElement = document.createElement("version");
                    versionElement.setTextContent(fixedVersion);
                    dependency.appendChild(versionElement);
                } else {
                    versions.item(0).setTextContent(fixedVersion);
                }
                changed = true;
            }

            if (!changed) {
                return Optional.empty();
            }

            TransformerFactory transformerFactory = TransformerFactory.newInstance();
            transformerFactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            transformerFactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            var transformer = transformerFactory.newTransformer();
            transformer.setOutputProperty(OutputKeys.INDENT, "yes");

            StringWriter writer = new StringWriter();
            transformer.transform(new DOMSource(document), new StreamResult(writer));
            return Optional.of(writer.toString());
        } catch (Exception e) {
            throw new RuntimeException("pom.xml 패치 실패: " + e.getMessage(), e);
        }
    }

    private String getChildText(Element parent, String tagName) {
        NodeList children = parent.getElementsByTagName(tagName);
        if (children.getLength() == 0) {
            return "";
        }
        return children.item(0).getTextContent();
    }
}
