package edu.sandiego.comp305;

import java.util.EnumSet;
import java.util.Set;

/**
 * Handles common cybersecurity alerts.
 */
public class GeneralSecurityAnalyst extends ResponseUnit {
    private static final Set<ThreatType> HANDLED_THREATS =
            EnumSet.of(
                    ThreatType.PHISHING,
                    ThreatType.SUSPICIOUS_LOGIN);

    private static final int RESPONSE_POWER = 1;

    public GeneralSecurityAnalyst(int unitId) {
        super(unitId, "General Security Analyst " + unitId);
    }

    @Override
    public boolean canHandle(SecurityAlert alert) {
        return alert != null
                && HANDLED_THREATS.contains(alert.getThreatType());
    }

    @Override
    public int getResponsePower() {
        return RESPONSE_POWER;
    }
}
