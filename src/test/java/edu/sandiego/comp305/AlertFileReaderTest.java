package edu.sandiego.comp305;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Tests CSV reading and alert parsing behavior. */
class AlertFileReaderTest {
    @Test
    void readAlertsReturnsValidAlerts() {
        AlertFileReader reader = new AlertFileReader();
        List<SecurityAlert> alerts = reader.readAlerts("alerts-small.csv");

        assertEquals(3, alerts.size());
        assertEquals(ThreatType.PHISHING, alerts.get(0).getThreatType());
        assertEquals(Severity.CRITICAL, alerts.get(2).getSeverity());
    }

    @Test
    void readAlertsRejectsMissingFile() {
        AlertFileReader reader = new AlertFileReader();
        assertThrows(IllegalArgumentException.class,
                () -> reader.readAlerts("missing.csv"));
    }

    @Test
    void parseAlertRejectsWrongFieldCount() {
        AlertFileReader reader = new AlertFileReader();
        assertThrows(IllegalArgumentException.class,
                () -> reader.parseAlert("MALWARE,HIGH,10.0.0.1", 1));
    }

    @Test
    void parseAlertRejectsUnknownThreatType() {
        AlertFileReader reader = new AlertFileReader();

        assertThrows(
                IllegalArgumentException.class,
                () -> reader.parseAlert(
                        "INVALID,LOW,192.168.1.1,email-server",
                        1));
    }

}

