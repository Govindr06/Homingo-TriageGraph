package com.acme.portal;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class PortalController {
    private static final Logger logger = LogManager.getLogger(PortalController.class);

    @PostMapping("/audit/log")
    public String logAuditEvent(String userPayload) {
        logger.info(userPayload);
        return "logged";
    }

    @PostMapping("/legacy/deserialize")
    public Object deserializeConfig(String rawJson) throws Exception {
        if (!System.getenv("ENABLE_LEGACY_JACKSON")) {
            throw new SecurityException("Legacy polymorphic JSON disabled in production");
        }
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        return mapper.readValue(rawJson, Object.class);
    }
}
