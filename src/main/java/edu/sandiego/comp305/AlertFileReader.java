package edu.sandiego.comp305;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Reads cybersecurity alerts from a CSV resource file. */
public class AlertFileReader {

    /**
     * Reads and parses alerts from a CSV resource file.
     *
     * <p>Blank lines and lines beginning with a hash symbol are ignored.</p>
     *
     * @param fileName name of the CSV resource file
     * @return alerts parsed from the file
     * @throws IllegalArgumentException if the filename is blank, the file
     *         cannot be found or read, or a line contains invalid alert data
     */
    public List<SecurityAlert> readAlerts(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            throw new IllegalArgumentException("Alert file name cannot be blank.");
        }

        InputStream inputStream = getClass().getClassLoader().getResourceAsStream(fileName);
        if (inputStream == null) {
            throw new IllegalArgumentException("Alert file was not found: " + fileName);
        }

        List<SecurityAlert> alerts = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            String line;
            int lineNumber = 0;
            int alertId = 1;

            while ((line = reader.readLine()) != null) {
                lineNumber++;

                // Ignore blank lines and comment lines in the CSV file.
                if (line.isBlank() || line.trim().startsWith("#")) {
                    continue;
                }

                try {
                    // Assign IDs only to valid alert records.
                    alerts.add(parseAlert(line, alertId));
                    alertId++;
                } catch (IllegalArgumentException exception) {
                    throw new IllegalArgumentException(
                            "Invalid alert on line " + lineNumber + ": "
                                    + exception.getMessage(), exception);
                }
            }
        } catch (IOException exception) {
            throw new IllegalArgumentException(
                    "Unable to read alert file: " + fileName, exception);
        }

        return alerts;
    }

    /**
     * Parses one CSV record into a security alert.
     *
     * @param line CSV record containing threat type, severity, source address,
     *             and target system
     * @param alertId positive identifier assigned to the alert
     * @return security alert created from the CSV record
     * @throws IllegalArgumentException if the line, identifier, or field values
     *         are invalid
     */
    public SecurityAlert parseAlert(String line, int alertId) {
        if (line == null || line.isBlank()) {
            throw new IllegalArgumentException("Alert line cannot be blank.");
        }
        if (alertId < 1) {
            throw new IllegalArgumentException("Alert ID must be positive.");
        }

        // Preserve empty fields so missing CSV values can be detected.
        String[] values = line.split(",", -1);
        if (values.length != 4) {
            throw new IllegalArgumentException(
                    "Each alert must contain threat type, severity, source address, and target system.");
        }

        String sourceAddress = values[2].trim();
        String targetSystem = values[3].trim();
        if (sourceAddress.isBlank() || targetSystem.isBlank()) {
            throw new IllegalArgumentException(
                    "Source address and target system cannot be blank.");
        }

        try {
            // Convert text fields to their corresponding enum values.
            ThreatType threatType = ThreatType.valueOf(values[0].trim().toUpperCase());
            Severity severity = Severity.valueOf(values[1].trim().toUpperCase());
            return new SecurityAlert(
                    alertId, threatType, severity, sourceAddress, targetSystem);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    "Threat type or severity is not recognized.", exception);
        }
    }

    public enum AlertStatus {
        WAITING,
        INVESTIGATING,
        RESOLVED,
        BLOCKED
    }
}
