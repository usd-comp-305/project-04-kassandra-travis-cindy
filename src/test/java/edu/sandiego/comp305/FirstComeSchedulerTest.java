package edu.sandiego.comp305;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayDeque;
import java.util.List;
import java.util.Queue;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.*;

class FirstComeSchedulerTest {

    private static final String SOURCE_ADDRESS = "192.168.1.10";
    private static final String TARGET_SYSTEM = "Database Server";

    private FirstComeScheduler scheduler;
    private Queue<SecurityAlert> waitingAlerts;

    @BeforeEach
    void setUp() {
        scheduler = new FirstComeScheduler();
        waitingAlerts = new ArrayDeque<>();
    }

    @Test
    void assignsFirstWaitingAlert() {
        SecurityAlert firstAlert = createAlert(1, Severity.LOW);
        waitingAlerts.add(firstAlert);

        ResponseUnit responseUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(responseUnit)
        );

        verify(responseUnit).assignAlert(firstAlert);
        assertEquals(0, waitingAlerts.size());
    }

    @Test
    void assignsAlertsInArrivalOrder() {
        SecurityAlert firstAlert = createAlert(1, Severity.LOW);
        SecurityAlert secondAlert = createAlert(2, Severity.CRITICAL);

        waitingAlerts.add(firstAlert);
        waitingAlerts.add(secondAlert);

        ResponseUnit firstUnit = createAvailableUnit();
        ResponseUnit secondUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(firstUnit, secondUnit)
        );

        verify(firstUnit).assignAlert(firstAlert);
        verify(secondUnit).assignAlert(secondAlert);
        assertEquals(0, waitingAlerts.size());
    }

    @Test
    void arrivalOrderTakesPriorityOverSeverity() {
        SecurityAlert lowAlert = createAlert(1, Severity.LOW);
        SecurityAlert criticalAlert = createAlert(
                2,
                Severity.CRITICAL
        );

        waitingAlerts.add(lowAlert);
        waitingAlerts.add(criticalAlert);

        ResponseUnit responseUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(responseUnit)
        );

        verify(responseUnit).assignAlert(lowAlert);

        assertEquals(1, waitingAlerts.size());
        assertSame(criticalAlert, waitingAlerts.peek());
    }

    @Test
    void unavailableUnitDoesNotReceiveAlert() {
        SecurityAlert alert = createAlert(1, Severity.HIGH);
        waitingAlerts.add(alert);

        ResponseUnit unavailableUnit = mock(ResponseUnit.class);
        when(unavailableUnit.isAvailable()).thenReturn(false);

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(unavailableUnit)
        );

        verify(unavailableUnit, never())
                .assignAlert(any(SecurityAlert.class));

        assertEquals(1, waitingAlerts.size());
        assertSame(alert, waitingAlerts.peek());
    }

    @Test
    void laterAvailableUnitCanReceiveFirstAlert() {
        SecurityAlert alert = createAlert(1, Severity.HIGH);
        waitingAlerts.add(alert);

        ResponseUnit unavailableUnit = mock(ResponseUnit.class);
        when(unavailableUnit.isAvailable()).thenReturn(false);

        ResponseUnit availableUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(unavailableUnit, availableUnit)
        );

        verify(unavailableUnit, never())
                .assignAlert(any(SecurityAlert.class));

        verify(availableUnit).assignAlert(alert);
        assertEquals(0, waitingAlerts.size());
    }

    @Test
    void incapableUnitDoesNotReceiveAlert() {
        SecurityAlert alert = createAlert(
                1,
                Severity.CRITICAL
        );

        waitingAlerts.add(alert);

        ResponseUnit incapableUnit = mock(ResponseUnit.class);
        when(incapableUnit.isAvailable()).thenReturn(true);
        when(incapableUnit.canHandle(alert)).thenReturn(false);

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(incapableUnit)
        );

        verify(incapableUnit, never())
                .assignAlert(any(SecurityAlert.class));

        assertEquals(1, waitingAlerts.size());
        assertSame(alert, waitingAlerts.peek());
    }

    @Test
    void laterCapableUnitCanReceiveFirstAlert() {
        SecurityAlert alert = createAlert(
                1,
                Severity.CRITICAL
        );

        waitingAlerts.add(alert);

        ResponseUnit incapableUnit = mock(ResponseUnit.class);
        when(incapableUnit.isAvailable()).thenReturn(true);
        when(incapableUnit.canHandle(alert)).thenReturn(false);

        ResponseUnit capableUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(incapableUnit, capableUnit)
        );

        verify(incapableUnit, never())
                .assignAlert(any(SecurityAlert.class));

        verify(capableUnit).assignAlert(alert);
        assertEquals(0, waitingAlerts.size());
    }

    @Test
    void doesNotSkipUnassignableFirstAlert() {
        SecurityAlert firstAlert = createAlert(
                1,
                Severity.CRITICAL
        );

        SecurityAlert secondAlert = createAlert(
                2,
                Severity.LOW
        );

        waitingAlerts.add(firstAlert);
        waitingAlerts.add(secondAlert);

        ResponseUnit responseUnit = mock(ResponseUnit.class);
        when(responseUnit.isAvailable()).thenReturn(true);
        when(responseUnit.canHandle(firstAlert)).thenReturn(false);
        when(responseUnit.canHandle(secondAlert)).thenReturn(true);

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(responseUnit)
        );

        verify(responseUnit).canHandle(firstAlert);
        verify(responseUnit, never()).canHandle(secondAlert);
        verify(responseUnit, never())
                .assignAlert(any(SecurityAlert.class));

        assertEquals(2, waitingAlerts.size());
        assertSame(firstAlert, waitingAlerts.peek());
    }

    @Test
    void emptyWaitingQueueAssignsNoAlerts() {
        ResponseUnit responseUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(responseUnit)
        );

        verify(responseUnit, never())
                .assignAlert(any(SecurityAlert.class));

        assertEquals(0, waitingAlerts.size());
    }

    @Test
    void emptyResponseUnitListPreservesAlerts() {
        SecurityAlert firstAlert = createAlert(1, Severity.LOW);
        SecurityAlert secondAlert = createAlert(2, Severity.HIGH);

        waitingAlerts.add(firstAlert);
        waitingAlerts.add(secondAlert);

        scheduler.assignAlerts(
                waitingAlerts,
                List.of()
        );

        assertEquals(2, waitingAlerts.size());
        assertSame(firstAlert, waitingAlerts.poll());
        assertSame(secondAlert, waitingAlerts.poll());
    }

    private ResponseUnit createAvailableUnit() {
        ResponseUnit responseUnit = mock(ResponseUnit.class);

        when(responseUnit.isAvailable()).thenReturn(true);
        when(responseUnit.canHandle(any(SecurityAlert.class)))
                .thenReturn(true);

        return responseUnit;
    }

    private SecurityAlert createAlert(
            int alertId,
            Severity severity
    ) {
        return new SecurityAlert(
                alertId,
                ThreatType.MALWARE,
                severity,
                SOURCE_ADDRESS,
                TARGET_SYSTEM
        );
    }
}