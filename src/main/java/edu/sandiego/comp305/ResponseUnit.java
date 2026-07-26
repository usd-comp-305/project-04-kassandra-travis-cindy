package edu.sandiego.comp305;

/**
 * Base class for all cybersecurity response units.
 */
public abstract class ResponseUnit {
    private final int unitId;
    private final String unitName;
    private SecurityAlert assignedAlert;
    private int completedAlerts;

    /**
     * Creates a response unit.
     *
     * @param unitId unique positive ID
     * @param unitName display name for the unit
     */
    protected ResponseUnit(int unitId, String unitName) {
        if (unitId < 1) {
            throw new IllegalArgumentException("Unit ID must be positive.");
        }

        if (unitName == null || unitName.isBlank()) {
            throw new IllegalArgumentException("Unit name cannot be blank.");
        }

        this.unitId = unitId;
        this.unitName = unitName;
        this.assignedAlert = null;
        this.completedAlerts = 0;
    }

    public int getUnitId() {
        return unitId;
    }

    public String getUnitName() {
        return unitName;
    }

    public SecurityAlert getAssignedAlert() {
        return assignedAlert;
    }

    public int getCompletedAlerts() {
        return completedAlerts;
    }

    /**
     * @return true when the unit has no active alert
     */
    public boolean isAvailable() {
        return assignedAlert == null;
    }

    /**
     * Assigns an alert to this unit.
     *
     * @param alert alert to investigate
     */
    public void assignAlert(SecurityAlert alert) {
        if (alert == null) {
            throw new IllegalArgumentException("Alert cannot be null.");
        }

        if (!isAvailable()) {
            throw new IllegalStateException(
                    "Response unit already has an assigned alert.");
        }

        if (!canHandle(alert)) {
            throw new IllegalArgumentException(
                    unitName + " cannot handle this alert.");
        }

        assignedAlert = alert;
        assignedAlert.beginInvestigation();
    }

    /**
     * Performs one round of work on the assigned alert.
     */
    public void respond() {
        if (assignedAlert == null) {
            return;
        }

        assignedAlert.performWork(getResponsePower());

        if (assignedAlert.isResolved()) {
            completedAlerts++;
            assignedAlert = null;
        }
    }

    /**
     * Determines whether this unit can handle an alert.
     *
     * @param alert alert being considered
     * @return true when the unit supports the alert type
     */
    public abstract boolean canHandle(SecurityAlert alert);

    /**
     * @return amount of work completed during one simulation round
     */
    public abstract int getResponsePower();
}
