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
                if (line.isBlank() || line.trim().startsWith("#")) {
                    continue;
                }

                try {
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

    public SecurityAlert parseAlert(String line, int alertId) {
        if (line == null || line.isBlank()) {
            throw new IllegalArgumentException("Alert line cannot be blank.");
        }
        if (alertId < 1) {
            throw new IllegalArgumentException("Alert ID must be positive.");
        }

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
