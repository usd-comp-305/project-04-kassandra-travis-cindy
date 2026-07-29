package edu.sandiego.comp305;

import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Queue;

/** Controls the round-by-round incident response simulation. */
public class CyberSecuritySimulator {
    private final Queue<SecurityAlert> waitingAlerts;
    private final List<SecurityAlert> resolvedAlerts;
    private final List<ResponseUnit> responseUnits;
    private final AlertScheduler scheduler;
    private int roundNumber;

    /**
     * Creates a simulator with the provided alerts, response units,
     * and alert-scheduling strategy.
     *
     * @param alerts alerts waiting to be processed
     * @param responseUnits units available to respond to alerts
     * @param scheduler strategy used to assign alerts to response units
     * @throws IllegalArgumentException if any argument is null
     */
    public CyberSecuritySimulator(
            List<SecurityAlert> alerts,
            List<ResponseUnit> responseUnits,
            AlertScheduler scheduler) {
        if (alerts == null || responseUnits == null || scheduler == null) {
            throw new IllegalArgumentException(
                    "Alerts, response units, and scheduler cannot be null.");
        }

        this.waitingAlerts = new LinkedList<>(alerts);
        this.resolvedAlerts = new ArrayList<>();
        this.responseUnits = new ArrayList<>(responseUnits);
        this.scheduler = scheduler;
        this.roundNumber = 0;
    }

    /**
     * Runs simulation rounds until all alerts have been resolved
     * and all response units are available.
     *
     * @throws IllegalStateException if alerts are waiting but no response
     *         units are available
     */
    public void run() {
        if (!waitingAlerts.isEmpty() && responseUnits.isEmpty()) {
            throw new IllegalStateException(
                    "The simulation cannot process alerts without response units.");
        }

        while (!simulationIsComplete()) {
            runRound();
        }
    }


    /**
     * Executes one simulation round by assigning waiting alerts,
     * allowing response units to respond, and recording resolved alerts.
     */
    public void runRound() {
        if (simulationIsComplete()) {
            return;
        }

        roundNumber++;
        // Assign waiting alerts according to the selected scheduling strategy.
        scheduler.assignAlerts(waitingAlerts, responseUnits);

        for (ResponseUnit unit : responseUnits) {
            unit.respond();
            SecurityAlert alert = unit.getAssignedAlert();

            // Record each resolved alert only once.
            if (alert != null && alert.isResolved()
                    && !resolvedAlerts.contains(alert)) {
                resolvedAlerts.add(alert);
            }
        }

        printRound();
    }


    /**
     * Determines whether all alerts have been processed and all response
     * units have finished their assignments.
     *
     * @return true if no alerts are waiting and every response unit is available
     */
    public boolean simulationIsComplete() {
        if (!waitingAlerts.isEmpty()) {
            return false;
        }

        for (ResponseUnit unit : responseUnits) {
            if (!unit.isAvailable()) {
                return false;
            }
        }

        return true;
    }

    /**
     * Prints the current round number, response-unit assignments,
     * and alert totals.
     */
    public void printRound() {
        System.out.println("==============================================================");
        System.out.println("Round " + roundNumber);
        System.out.printf("%-25s %-12s %-15s%n",
                "Response Unit", "Alert ID", "Status");

        for (ResponseUnit unit : responseUnits) {
            SecurityAlert alert = unit.getAssignedAlert();
            if (alert == null) {
                System.out.printf("%-25s %-12s %-15s%n",
                        unit.getUnitName(), "-", "AVAILABLE");
            } else {
                System.out.printf("%-25s %-12d %-15s%n",
                        unit.getUnitName(), alert.getAlertId(), alert.getStatus());
            }
        }

        System.out.println("Waiting Alerts: " + waitingAlerts.size());
        System.out.println("Resolved Alerts: " + resolvedAlerts.size());
        System.out.println("==============================================================");
    }


    public int getRoundNumber() {
        return roundNumber;
    }


    public Queue<SecurityAlert> getWaitingAlerts() {
        return new LinkedList<>(waitingAlerts);
    }

    public List<SecurityAlert> getResolvedAlerts() {
        return new ArrayList<>(resolvedAlerts);
    }

    public List<ResponseUnit> getResponseUnits() {
        return new ArrayList<>(responseUnits);
    }
}
