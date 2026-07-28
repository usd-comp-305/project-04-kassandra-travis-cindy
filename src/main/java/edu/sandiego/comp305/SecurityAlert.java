package edu.sandiego.comp305;

/**
 * Represents one cybersecurity alert in the simulation.
 */
public class SecurityAlert {

    private final int alertId;
    private final ThreatType threatType;
    private final Severity severity;
    private final String sourceAddress;
    private final String targetSystem;

    private AlertStatus status;
    private int workRemaining;

    /**
     * Creates a new security alert.
     *
     * @param alertId unique positive alert ID
     * @param threatType type of cybersecurity threat
     * @param severity severity level of the alert
     * @param sourceAddress address where the alert originated
     * @param targetSystem system affected by the alert
     */
    public SecurityAlert(
            int alertId,
            ThreatType threatType,
            Severity severity,
            String sourceAddress,
            String targetSystem) {

        if (alertId < 1) {
            throw new IllegalArgumentException(
                    "Alert ID must be positive.");
        }

        if (threatType == null) {
            throw new IllegalArgumentException(
                    "Threat type cannot be null.");
        }

        if (severity == null) {
            throw new IllegalArgumentException(
                    "Severity cannot be null.");
        }

        if (sourceAddress == null || sourceAddress.isBlank()) {
            throw new IllegalArgumentException(
                    "Source address cannot be blank.");
        }

        if (targetSystem == null || targetSystem.isBlank()) {
            throw new IllegalArgumentException(
                    "Target system cannot be blank.");
        }

        this.alertId = alertId;
        this.threatType = threatType;
        this.severity = severity;
        this.sourceAddress = sourceAddress;
        this.targetSystem = targetSystem;

        this.status = AlertStatus.WAITING;
        this.workRemaining = determineRequiredWork(severity);
    }

    /**
     * Determines how much work is required based on severity.
     *
     * @param severity alert severity
     * @return required units of work
     */
    private int determineRequiredWork(Severity severity) {
        switch (severity) {
            case LOW:
                return 1;
            case MEDIUM:
                return 2;
            case HIGH:
                return 3;
            case CRITICAL:
                return 4;
            default:
                throw new IllegalArgumentException(
                        "Unsupported severity.");
        }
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

    /**
     * Changes the alert from waiting to investigating.
     */
    public void beginInvestigation() {
        if (status == AlertStatus.WAITING) {
            status = AlertStatus.INVESTIGATING;
        }
    }

    /**
     * Performs work on the alert.
     *
     * @param workAmount amount of work completed
     */
    public void performWork(int workAmount) {
        if (workAmount <= 0) {
            throw new IllegalArgumentException(
                    "Work amount must be positive.");
        }

        if (status == AlertStatus.BLOCKED) {
            throw new IllegalStateException(
                    "A blocked alert cannot be investigated.");
        }

        if (status == AlertStatus.RESOLVED) {
            return;
        }

        if (status == AlertStatus.WAITING) {
            beginInvestigation();
        }

        workRemaining -= workAmount;

        if (workRemaining <= 0) {
            workRemaining = 0;
            status = AlertStatus.RESOLVED;
        }
    }

    /**
     * Marks the alert as blocked.
     */
    public void markBlocked() {
        if (status != AlertStatus.RESOLVED) {
            status = AlertStatus.BLOCKED;
        }
    }

    /**
     * Checks whether the alert is resolved.
     *
     * @return true when the alert is resolved
     */
    public boolean isResolved() {
        return status == AlertStatus.RESOLVED;
    }

    @Override
    public String toString() {
        return "Alert "
                + alertId
                + " ["
                + threatType
                + ", "
                + severity
                + ", "
                + status
                + "]";
    }
}