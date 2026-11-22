package com.safelink.backend.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DependencyFileDetectorTest {

    @Test
    void 정해진_의존성_파일명은_Syft가_인식하는_이름으로_바꾼다() {
        assertEquals("package-lock.json", DependencyFileDetector.canonicalName("package-lock.json"));
        assertEquals("pom.xml", DependencyFileDetector.canonicalName("POM.XML"));
        assertEquals("Pipfile.lock", DependencyFileDetector.canonicalName("pipfile.lock"));
        assertEquals("Cargo.lock", DependencyFileDetector.canonicalName("Cargo.lock"));
        assertEquals("pnpm-lock.yaml", DependencyFileDetector.canonicalName("pnpm-lock.yaml"));
        assertEquals("go.mod", DependencyFileDetector.canonicalName("go.mod"));
    }

    @Test
    void requirements_계열_txt는_의존성_파일이다() {
        assertEquals("requirements.txt", DependencyFileDetector.canonicalName("requirements.txt"));
        assertEquals("requirements-dev.txt", DependencyFileDetector.canonicalName("Requirements-Dev.txt"));
        assertNull(DependencyFileDetector.canonicalName("notes.txt"));
    }

    @Test
    void jar_war_ear는_의존성_파일이고_이름의_특수문자는_정리한다() {
        assertEquals("log4j-core-2.14.1.jar", DependencyFileDetector.canonicalName("log4j-core-2.14.1.jar"));
        assertEquals("my_app.war", DependencyFileDetector.canonicalName("my app.war"));
        assertTrue(DependencyFileDetector.isDependencyFile("lib.EAR"));
    }

    @Test
    void SBOM이나_일반_파일은_의존성_파일이_아니다() {
        assertFalse(DependencyFileDetector.isDependencyFile("sbom.json"));
        assertFalse(DependencyFileDetector.isDependencyFile("bom.cdx.xml"));
        assertFalse(DependencyFileDetector.isDependencyFile("sbom.yaml"));
        assertFalse(DependencyFileDetector.isDependencyFile("project.zip"));
        assertFalse(DependencyFileDetector.isDependencyFile("main.py"));
        assertFalse(DependencyFileDetector.isDependencyFile(null));
        assertFalse(DependencyFileDetector.isDependencyFile(" "));
    }

    @Test
    void 버전_정보가_없는_파일은_대신_올릴_파일을_안내한다() {
        assertNotNull(DependencyFileDetector.unsupportedHint("package.json"));
        assertNotNull(DependencyFileDetector.unsupportedHint("build.gradle"));
        assertNotNull(DependencyFileDetector.unsupportedHint("go.sum"));
        assertNull(DependencyFileDetector.unsupportedHint("package-lock.json"));
        assertFalse(DependencyFileDetector.isDependencyFile("package.json"));
    }
}
