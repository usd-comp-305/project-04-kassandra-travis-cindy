package edu.sandiego.comp305;

import java.util.ArrayList;
import java.util.List;

/** Starts the Cybersecurity Incident Response Simulator. */
public final class CyberSecurityMain {
    private static final int REQUIRED_ARGUMENTS = 5;

    private CyberSecurityMain() {
    }

    /**
     * Starts the simulator using command-line arguments.
     *
     * @param args alert filename, scheduler option, and response-unit counts
     */
    public static void main(String[] args) {
        try {
            runProgram(args);
        } catch (IllegalArgumentException | IllegalStateException exception) {
            System.err.println("Error: " + exception.getMessage());
            printUsage();
        }
    }

    /**
     * Validates command-line arguments, creates the requested simulation
     * components, and runs the simulator.
     *
     * @param args alert filename, scheduler option, and response-unit counts
     * @throws IllegalArgumentException if the arguments are missing or invalid
     * @throws IllegalStateException if the simulation cannot process its alerts
     */
    static void runProgram(String[] args) {
        if (args == null || args.length != REQUIRED_ARGUMENTS) {
            throw new IllegalArgumentException(
                    "Exactly five command-line arguments are required.");
        }

        String alertFileName = args[0];
        AlertScheduler scheduler = createScheduler(args[1]);
        int generalCount = parseNonNegativeCount(args[2], "general analyst");
        int malwareCount = parseNonNegativeCount(args[3], "malware analyst");
        int networkCount = parseNonNegativeCount(args[4], "network defense unit");

        if (generalCount + malwareCount + networkCount == 0) {
            throw new IllegalArgumentException(
                    "At least one response unit is required.");
        }

        // Load the alerts and create the requested response units.
        List<SecurityAlert> alerts =
                new AlertFileReader().readAlerts(alertFileName);
        List<ResponseUnit> units = createResponseUnits(
                generalCount, malwareCount, networkCount);

        // Run the simulation using the selected scheduler.
        new CyberSecuritySimulator(alerts, units, scheduler).run();
    }

    /**
     * Creates the scheduling strategy selected by the user.
     *
     * @param option "-f" for first-come scheduling or "-p" for priority scheduling
     * @return the selected alert scheduler
     * @throws IllegalArgumentException if the scheduler option is invalid
     */
    static AlertScheduler createScheduler(String option) {
        if ("-f".equalsIgnoreCase(option)) {
            return new FirstComeScheduler();
        }
        if ("-p".equalsIgnoreCase(option)) {
            return new PriorityScheduler();
        }
        throw new IllegalArgumentException(
                "Scheduler must be -f for first-come or -p for priority.");
    }

    /**
     * Converts a command-line value into a nonnegative response-unit count.
     *
     * @param value text containing the requested count
     * @param unitName response-unit name used in error messages
     * @return parsed nonnegative count
     * @throws IllegalArgumentException if the value is not an integer or is negative
     */
    static int parseNonNegativeCount(String value, String unitName) {
        try {
            int count = Integer.parseInt(value);
            if (count < 0) {
                throw new IllegalArgumentException(
                        "The number of " + unitName + " units cannot be negative.");
            }
            return count;
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException(
                    "The number of " + unitName + " units must be an integer.",
                    exception);
        }
    }

    /**
     * Creates response units in general, malware, and network order.
     *
     * @param generalCount number of general security analysts
     * @param malwareCount number of malware analysts
     * @param networkCount number of network defense units
     * @return list containing the requested response units
     */
    static List<ResponseUnit> createResponseUnits(
            int generalCount,
            int malwareCount,
            int networkCount) {
        List<ResponseUnit> units = new ArrayList<>();
        int unitId = 1;

        // Assign consecutive IDs while creating each requested unit type.
        for (int count = 0; count < generalCount; count++) {
            units.add(new GeneralSecurityAnalyst(unitId++));
        }
        for (int count = 0; count < malwareCount; count++) {
            units.add(new MalwareAnalyst(unitId++));
        }
        for (int count = 0; count < networkCount; count++) {
            units.add(new NetworkDefenseUnit(unitId++));
        }

        return units;
    }

    /**
     * Prints the required command-line argument format.
     */
    private static void printUsage() {
        System.err.println(
                "Usage: java CyberSecurityMain <alert-file> <-f|-p> "
                        + "<general-analysts> <malware-analysts> "
                        + "<network-defense-units>");
    }
}
