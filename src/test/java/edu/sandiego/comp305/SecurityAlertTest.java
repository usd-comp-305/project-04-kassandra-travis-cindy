package edu.sandiego.comp305;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityAlertTest {

    private static final int ALERT_ID = 101;
    private static final String SOURCE_ADDRESS = "192.168.1.10";
    private static final String TARGET_SYSTEM = "Database Server";

    @Test
    void constructorStoresAlertDetails() {
        SecurityAlert alert = createAlert(
                ThreatType.MALWARE,
                Severity.HIGH
        );

        assertEquals(ALERT_ID, alert.getAlertId());
        assertEquals(ThreatType.MALWARE, alert.getThreatType());
        assertEquals(Severity.HIGH, alert.getSeverity());
        assertEquals(SOURCE_ADDRESS, alert.getSourceAddress());
        assertEquals(TARGET_SYSTEM, alert.getTargetSystem());
    }

    @Test
    void newAlertStartsWaiting() {
        SecurityAlert alert = createAlert(
                ThreatType.PHISHING,
                Severity.LOW
        );

        assertEquals(AlertStatus.WAITING, alert.getStatus());
        assertFalse(alert.isResolved());
    }

    @Test
    void workRequiredMatchesSeverity() {
        assertEquals(
                1,
                createAlert(
                        ThreatType.PHISHING,
                        Severity.LOW
                ).getWorkRemaining()
        );

        assertEquals(
                2,
                createAlert(
                        ThreatType.SUSPICIOUS_LOGIN,
                        Severity.MEDIUM
                ).getWorkRemaining()
        );

        assertEquals(
                3,
                createAlert(
                        ThreatType.MALWARE,
                        Severity.HIGH
                ).getWorkRemaining()
        );

        assertEquals(
                4,
                createAlert(
                        ThreatType.RANSOMWARE,
                        Severity.CRITICAL
                ).getWorkRemaining()
        );
    }

    @Test
    void beginInvestigationChangesStatus() {
        SecurityAlert alert = createAlert(
                ThreatType.PORT_SCAN,
                Severity.MEDIUM
        );

        alert.beginInvestigation();

        assertEquals(
                AlertStatus.INVESTIGATING,
                alert.getStatus()
        );
    }

    @Test
    void performWorkReducesRemainingWork() {
        SecurityAlert alert = createAlert(
                ThreatType.BRUTE_FORCE,
                Severity.HIGH
        );

        alert.performWork(1);

        assertEquals(2, alert.getWorkRemaining());
    }

    @Test
    void incompleteWorkDoesNotResolveAlert() {
        SecurityAlert alert = createAlert(
                ThreatType.BRUTE_FORCE,
                Severity.HIGH
        );

        alert.beginInvestigation();
        alert.performWork(1);

        assertEquals(
                AlertStatus.INVESTIGATING,
                alert.getStatus()
        );

        assertFalse(alert.isResolved());
    }

    @Test
    void completingRequiredWorkResolvesAlert() {
        SecurityAlert alert = createAlert(
                ThreatType.MALWARE,
                Severity.MEDIUM
        );

        alert.beginInvestigation();
        alert.performWork(2);

        assertEquals(0, alert.getWorkRemaining());
        assertEquals(AlertStatus.RESOLVED, alert.getStatus());
        assertTrue(alert.isResolved());
    }

    @Test
    void excessiveWorkDoesNotCreateNegativeRemainingWork() {
        SecurityAlert alert = createAlert(
                ThreatType.PHISHING,
                Severity.LOW
        );

        alert.performWork(5);

        assertEquals(0, alert.getWorkRemaining());
        assertTrue(alert.isResolved());
    }

    @Test
    void markBlockedChangesStatus() {
        SecurityAlert alert = createAlert(
                ThreatType.DENIAL_OF_SERVICE,
                Severity.CRITICAL
        );

        alert.markBlocked();

        assertEquals(AlertStatus.BLOCKED, alert.getStatus());
        assertFalse(alert.isResolved());
    }

    private SecurityAlert createAlert(
            ThreatType threatType,
            Severity severity
    ) {
        return new SecurityAlert(
                ALERT_ID,
                threatType,
                severity,
                SOURCE_ADDRESS,
                TARGET_SYSTEM
        );
    }
}