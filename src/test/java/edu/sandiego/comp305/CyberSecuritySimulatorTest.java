package edu.sandiego.comp305;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Tests simulator state, round progression, and error handling. */
class CyberSecuritySimulatorTest {
    @Test
    void newSimulatorStartsAtRoundZero() {
        CyberSecuritySimulator simulator = new CyberSecuritySimulator(
                new ArrayList<>(),
                new ArrayList<>(),
                new FirstComeScheduler());

        assertEquals(0, simulator.getRoundNumber());
        assertTrue(simulator.simulationIsComplete());
    }

    @Test
    void simulatorIsNotCompleteWhenAlertIsWaiting() {
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.PHISHING,
                Severity.LOW,
                "192.168.1.1",
                "email-server");

        CyberSecuritySimulator simulator = new CyberSecuritySimulator(
                List.of(alert),
                List.of(new GeneralSecurityAnalyst(1)),
                new FirstComeScheduler());

        assertFalse(simulator.simulationIsComplete());
    }

    @Test
    void constructorRejectsNullScheduler() {
        assertThrows(IllegalArgumentException.class,
                () -> new CyberSecuritySimulator(
                        new ArrayList<>(),
                        new ArrayList<>(),
                        null));
    }

    @Test
    void runRoundIncrementsRoundNumber() {
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.PHISHING,
                Severity.LOW,
                "192.168.1.1",
                "email-server");

        CyberSecuritySimulator simulator = new CyberSecuritySimulator(
                List.of(alert),
                List.of(new GeneralSecurityAnalyst(1)),
                new FirstComeScheduler());

        simulator.runRound();

        assertEquals(1, simulator.getRoundNumber());
    }

    @Test
    void runRejectsAlertsWithoutResponseUnits() {
        SecurityAlert alert = new SecurityAlert(
                1,
                ThreatType.PHISHING,
                Severity.LOW,
                "192.168.1.1",
                "email-server");

        CyberSecuritySimulator simulator = new CyberSecuritySimulator(
                List.of(alert),
                List.of(),
                new FirstComeScheduler());

        assertThrows(
                IllegalStateException.class,
                simulator::run);
    }
}