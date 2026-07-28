package edu.sandiego.comp305;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class ResponseUnitTest {

    @Test
    void newUnitStartsAvailable() {
        ResponseUnit unit = new GeneralSecurityAnalyst(1);

        assertTrue(unit.isAvailable());
        assertNull(unit.getAssignedAlert());
        assertEquals(0, unit.getCompletedAlerts());
    }

    @Test
    void assignAlertStoresSupportedAlert() {
        ResponseUnit unit = new GeneralSecurityAnalyst(1);

        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.PHISHING,
                Severity.MEDIUM,
                "192.168.1.5",
                "email-server"
        );

        unit.assignAlert(alert);

        assertFalse(unit.isAvailable());
        assertEquals(alert, unit.getAssignedAlert());
        assertEquals(
                AlertStatus.INVESTIGATING,
                alert.getStatus()
        );
    }

    @Test
    void assignAlertRejectsUnsupportedThreat() {
        ResponseUnit unit = new GeneralSecurityAnalyst(1);

        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.MALWARE,
                Severity.HIGH,
                "10.0.0.5",
                "file-server"
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> unit.assignAlert(alert)
        );
    }

    @Test
    void assignAlertRejectsSecondActiveAlert() {
        ResponseUnit unit = new GeneralSecurityAnalyst(1);

        SecurityAlert firstAlert = new SecurityAlert(
                1,
                ThreatType.PHISHING,
                Severity.LOW,
                "192.168.1.5",
                "email-server"
        );

        SecurityAlert secondAlert = new SecurityAlert(
                2,
                ThreatType.SUSPICIOUS_LOGIN,
                Severity.LOW,
                "192.168.1.9",
                "account-server"
        );

        unit.assignAlert(firstAlert);

        assertThrows(
                IllegalStateException.class,
                () -> unit.assignAlert(secondAlert)
        );
    }

    @Test
    void respondDoesNothingWhenNoAlertIsAssigned() {
        ResponseUnit unit = new GeneralSecurityAnalyst(1);

        unit.respond();

        assertTrue(unit.isAvailable());
        assertNull(unit.getAssignedAlert());
        assertEquals(0, unit.getCompletedAlerts());
    }
}