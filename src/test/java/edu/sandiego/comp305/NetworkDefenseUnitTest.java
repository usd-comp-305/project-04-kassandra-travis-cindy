package edu.sandiego.comp305;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class NetworkDefenseUnitTest {

    @Test
    void canHandleBruteForceAlert() {
        NetworkDefenseUnit unit = new NetworkDefenseUnit(1);
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.BRUTE_FORCE,
                Severity.HIGH,
                "203.0.113.10",
                "authentication-server");

        assertTrue(unit.canHandle(alert));
    }

    @Test
    void canHandleDenialOfServiceAlert() {
        NetworkDefenseUnit unit = new NetworkDefenseUnit(1);
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.DENIAL_OF_SERVICE,
                Severity.CRITICAL,
                "203.0.113.11",
                "web-server");

        assertTrue(unit.canHandle(alert));
    }

    @Test
    void canHandlePortScanAlert() {
        NetworkDefenseUnit unit = new NetworkDefenseUnit(1);
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.PORT_SCAN,
                Severity.MEDIUM,
                "203.0.113.12",
                "network-gateway");

        assertTrue(unit.canHandle(alert));
    }

    @Test
    void cannotHandlePhishingAlert() {
        NetworkDefenseUnit unit = new NetworkDefenseUnit(1);
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.PHISHING,
                Severity.LOW,
                "192.168.1.7",
                "email-server");

        assertFalse(unit.canHandle(alert));
    }

    @Test
    void networkDefenseUnitHasResponsePowerOfTwo() {
        NetworkDefenseUnit unit = new NetworkDefenseUnit(1);

        assertEquals(2, unit.getResponsePower());
    }
}