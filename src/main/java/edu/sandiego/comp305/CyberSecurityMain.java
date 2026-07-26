package edu.sandiego.comp305;

import java.util.ArrayList;
import java.util.List;

/** Starts the Cybersecurity Incident Response Simulator. */
public final class CyberSecurityMain {
    private static final int REQUIRED_ARGUMENTS = 5;

    private CyberSecurityMain() {
    }

    public static void main(String[] args) {
        try {
            runProgram(args);
        } catch (IllegalArgumentException | IllegalStateException exception) {
            System.err.println("Error: " + exception.getMessage());
            printUsage();
        }
    }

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

        List<SecurityAlert> alerts =
                new AlertFileReader().readAlerts(alertFileName);
        List<ResponseUnit> units = createResponseUnits(
                generalCount, malwareCount, networkCount);

        new CyberSecuritySimulator(alerts, units, scheduler).run();
    }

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

    static List<ResponseUnit> createResponseUnits(
            int generalCount,
            int malwareCount,
            int networkCount) {
        List<ResponseUnit> units = new ArrayList<>();
        int unitId = 1;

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

    private static void printUsage() {
        System.err.println(
                "Usage: java CyberSecurityMain <alert-file> <-f|-p> "
                        + "<general-analysts> <malware-analysts> "
                        + "<network-defense-units>");
    }
}
