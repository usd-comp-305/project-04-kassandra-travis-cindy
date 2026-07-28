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
     * @param unitId unique positive unit ID
     * @param unitName name of the response unit
     */
    protected ResponseUnit(int unitId, String unitName) {

        if (unitId < 0) {
            throw new IllegalArgumentException(
                    "Unit ID must be positive.");
        }

        if (unitName == null || unitName.isBlank()) {
            throw new IllegalArgumentException(
                    "Unit name cannot be blank.");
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
     * Checks whether the response unit can receive an alert.
     *
     * @return true when no alert is currently assigned
     */
    public boolean isAvailable() {
        return assignedAlert == null;
    }

    /**
     * Assigns a supported alert to this response unit.
     *
     * @param alert alert to investigate
     */
    public void assignAlert(SecurityAlert alert) {

        if (alert == null) {
            throw new IllegalArgumentException(
                    "Alert cannot be null.");
        }

        if (!isAvailable()) {
            throw new IllegalStateException(
                    "Response unit already has an assigned alert.");
        }

        if (!canHandle(alert)) {
            throw new IllegalArgumentException(
                    "Response unit cannot handle this alert.");
        }

        assignedAlert = alert;
        assignedAlert.beginInvestigation();
    }

    /**
     * Performs one round of work on the assigned alert.
     *
     * @return the completed alert when it is resolved, otherwise null
     */
    public SecurityAlert respond() {

        if (assignedAlert == null) {
            return null;
        }

        assignedAlert.performWork(getResponsePower());

        if (assignedAlert.isResolved()) {
            SecurityAlert completedAlert = assignedAlert;

            completedAlerts++;
            assignedAlert = null;

            return completedAlert;
        }

        return null;
    }

    /**
     * Determines whether this response unit can handle an alert.
     *
     * @param alert alert being considered
     * @return true when this unit supports the alert type
     */
    public abstract boolean canHandle(SecurityAlert alert);

    /**
     * Returns how much work this unit completes per round.
     *
     * @return response power
     */
    public abstract int getResponsePower();

    @Override
    public String toString() {
        return unitName
                + " [ID="
                + unitId
                + ", completed="
                + completedAlerts
                + "]";
    }
}