package com.Ahn.sbom_security;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class SbomController {

    @GetMapping("/test")
    public List<Map<String, String>> getTestSbom() {
        List<Map<String, String>> list = new ArrayList<>();

        Map<String, String> data = new HashMap<>();
        data.put("componentName", "Spring Boot");
        data.put("version", "3.2.1");
        data.put("status", "Safe");

        list.add(data);
        return list;
    }
}