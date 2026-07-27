package edu.sandiego.comp305;

public class SecurityAlert {

    private int alertId;
    private ThreatType threatType;
    private Severity severity;
    private String sourceAddress;
    private String targetSystem;
    private AlertStatus status;
    private int workRemaining;

    public SecurityAlert(
            int alertId,
            ThreatType threatType,
            Severity severity,
            String sourceAddress,
            String targetSystem
    ) {
        this.alertId = alertId;
        this.threatType = threatType;
        this.severity = severity;
        this.sourceAddress = sourceAddress;
        this.targetSystem = targetSystem;
        this.status = AlertStatus.WAITING;
        this.workRemaining = severity.ordinal() + 1;
    }

    public int getAlertId() {
        return alertId;
    }

    public ThreatType getThreatType() {
        return threatType;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getSourceAddress() {
        return sourceAddress;
    }

    public String getTargetSystem() {
        return targetSystem;
    }

    public AlertStatus getStatus() {
        return status;
    }

    public int getWorkRemaining() {
        return workRemaining;
    }

    public void beginInvestigation() {
        status = AlertStatus.INVESTIGATING;
    }

    public void performWork(int amount) {
        workRemaining -= amount;

        if (workRemaining <= 0) {
            workRemaining = 0;
            status = AlertStatus.RESOLVED;
        }
    }

    public void markBlocked() {
        status = AlertStatus.BLOCKED;
    }

    public boolean isResolved() {
        return status == AlertStatus.RESOLVED;
    }
}