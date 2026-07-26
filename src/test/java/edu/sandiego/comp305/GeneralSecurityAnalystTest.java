package edu.sandiego.comp305;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class GeneralSecurityAnalystTest {

    @Test
    void canHandlePhishingAlert() {
        GeneralSecurityAnalyst analyst = new GeneralSecurityAnalyst(1);
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.PHISHING,
                Severity.MEDIUM,
                "192.168.1.1",
                "email-server");

        assertTrue(analyst.canHandle(alert));
    }

    @Test
    void canHandleSuspiciousLoginAlert() {
        GeneralSecurityAnalyst analyst = new GeneralSecurityAnalyst(1);
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.SUSPICIOUS_LOGIN,
                Severity.LOW,
                "192.168.1.1",
                "account-server");

        assertTrue(analyst.canHandle(alert));
    }

    @Test
    void cannotHandleMalwareAlert() {
        GeneralSecurityAnalyst analyst = new GeneralSecurityAnalyst(1);
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.MALWARE,
                Severity.HIGH,
                "10.0.0.1",
                "file-server");

        assertFalse(analyst.canHandle(alert));
    }

    @Test
    void generalAnalystHasResponsePowerOfOne() {
        GeneralSecurityAnalyst analyst = new GeneralSecurityAnalyst(1);

        assertEquals(1, analyst.getResponsePower());
    }
}
