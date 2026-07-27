package edu.sandiego.comp305;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayDeque;
import java.util.List;
import java.util.Queue;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.*;

class PrioritySchedulerTest {

    private static final String SOURCE_ADDRESS = "192.168.1.10";
    private static final String TARGET_SYSTEM = "Database Server";

    private PriorityScheduler scheduler;
    private Queue<SecurityAlert> waitingAlerts;

    @BeforeEach
    void setUp() {
        scheduler = new PriorityScheduler();
        waitingAlerts = new ArrayDeque<>();
    }

    @Test
    void assignsHighestSeverityAlertFirst() {
        SecurityAlert lowAlert = createAlert(1, Severity.LOW);
        SecurityAlert criticalAlert = createAlert(2, Severity.CRITICAL);
        SecurityAlert mediumAlert = createAlert(3, Severity.MEDIUM);

        waitingAlerts.add(lowAlert);
        waitingAlerts.add(criticalAlert);
        waitingAlerts.add(mediumAlert);

        ResponseUnit responseUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(responseUnit)
        );

        verify(responseUnit).assignAlert(criticalAlert);
        assertEquals(2, waitingAlerts.size());
    }

    @Test
    void assignsAlertsInDescendingSeverityOrder() {
        SecurityAlert lowAlert = createAlert(1, Severity.LOW);
        SecurityAlert highAlert = createAlert(2, Severity.HIGH);
        SecurityAlert criticalAlert = createAlert(3, Severity.CRITICAL);

        waitingAlerts.add(lowAlert);
        waitingAlerts.add(highAlert);
        waitingAlerts.add(criticalAlert);

        ResponseUnit firstUnit = createAvailableUnit();
        ResponseUnit secondUnit = createAvailableUnit();
        ResponseUnit thirdUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(firstUnit, secondUnit, thirdUnit)
        );

        verify(firstUnit).assignAlert(criticalAlert);
        verify(secondUnit).assignAlert(highAlert);
        verify(thirdUnit).assignAlert(lowAlert);

        assertEquals(0, waitingAlerts.size());
    }

    @Test
    void leavesRemainingAlertsInWaitingQueue() {
        SecurityAlert lowAlert = createAlert(1, Severity.LOW);
        SecurityAlert highAlert = createAlert(2, Severity.HIGH);
        SecurityAlert criticalAlert = createAlert(3, Severity.CRITICAL);

        waitingAlerts.add(lowAlert);
        waitingAlerts.add(highAlert);
        waitingAlerts.add(criticalAlert);

        ResponseUnit responseUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(responseUnit)
        );

        assertEquals(2, waitingAlerts.size());
        assertSame(highAlert, waitingAlerts.poll());
        assertSame(lowAlert, waitingAlerts.poll());
    }

    @Test
    void unavailableUnitDoesNotReceiveAlert() {
        SecurityAlert criticalAlert = createAlert(
                1,
                Severity.CRITICAL
        );

        waitingAlerts.add(criticalAlert);

        ResponseUnit unavailableUnit = mock(ResponseUnit.class);
        when(unavailableUnit.isAvailable()).thenReturn(false);

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(unavailableUnit)
        );

        verify(unavailableUnit, never())
                .assignAlert(any(SecurityAlert.class));

        assertEquals(1, waitingAlerts.size());
        assertSame(criticalAlert, waitingAlerts.peek());
    }

    @Test
    void incapableUnitDoesNotReceiveAlert() {
        SecurityAlert criticalAlert = createAlert(
                1,
                Severity.CRITICAL
        );

        waitingAlerts.add(criticalAlert);

        ResponseUnit incapableUnit = mock(ResponseUnit.class);
        when(incapableUnit.isAvailable()).thenReturn(true);
        when(incapableUnit.canHandle(criticalAlert))
                .thenReturn(false);

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(incapableUnit)
        );

        verify(incapableUnit, never())
                .assignAlert(any(SecurityAlert.class));

        assertEquals(1, waitingAlerts.size());
        assertSame(criticalAlert, waitingAlerts.peek());
    }

    @Test
    void laterUnitCanReceiveAlertAfterUnavailableUnit() {
        SecurityAlert criticalAlert = createAlert(
                1,
                Severity.CRITICAL
        );

        waitingAlerts.add(criticalAlert);

        ResponseUnit unavailableUnit = mock(ResponseUnit.class);
        when(unavailableUnit.isAvailable()).thenReturn(false);

        ResponseUnit availableUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(unavailableUnit, availableUnit)
        );

        verify(unavailableUnit, never())
                .assignAlert(any(SecurityAlert.class));

        verify(availableUnit).assignAlert(criticalAlert);
        assertEquals(0, waitingAlerts.size());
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
    void emptyResponseUnitListPreservesAllAlerts() {
        SecurityAlert lowAlert = createAlert(1, Severity.LOW);
        SecurityAlert criticalAlert = createAlert(
                2,
                Severity.CRITICAL
        );

        waitingAlerts.add(lowAlert);
        waitingAlerts.add(criticalAlert);

        scheduler.assignAlerts(
                waitingAlerts,
                List.of()
        );

        assertEquals(2, waitingAlerts.size());
        assertSame(criticalAlert, waitingAlerts.poll());
        assertSame(lowAlert, waitingAlerts.poll());
    }

    @Test
    void assignedAlertIsRemovedFromWaitingQueue() {
        SecurityAlert criticalAlert = createAlert(
                1,
                Severity.CRITICAL
        );

        waitingAlerts.add(criticalAlert);

        ResponseUnit responseUnit = createAvailableUnit();

        scheduler.assignAlerts(
                waitingAlerts,
                List.of(responseUnit)
        );

        assertEquals(0, waitingAlerts.size());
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

