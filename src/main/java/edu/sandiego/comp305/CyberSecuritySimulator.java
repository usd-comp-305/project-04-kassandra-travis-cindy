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

    public void run() {
        if (!waitingAlerts.isEmpty() && responseUnits.isEmpty()) {
            throw new IllegalStateException(
                    "The simulation cannot process alerts without response units.");
        }

        while (!simulationIsComplete()) {
            runRound();
        }
    }

    public void runRound() {
        if (simulationIsComplete()) {
            return;
        }

        roundNumber++;
        scheduler.assignAlerts(waitingAlerts, responseUnits);

        for (ResponseUnit unit : responseUnits) {
            unit.respond();
            SecurityAlert alert = unit.getAssignedAlert();

            if (alert != null && alert.isResolved()
                    && !resolvedAlerts.contains(alert)) {
                resolvedAlerts.add(alert);
            }
        }

        printRound();
    }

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
