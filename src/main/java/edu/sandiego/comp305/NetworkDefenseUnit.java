package edu.sandiego.comp305;

import java.util.EnumSet;
import java.util.Set;

/**
 * Handles network-based cybersecurity alerts.
 */
public class NetworkDefenseUnit extends ResponseUnit {
    private static final Set<ThreatType> HANDLED_THREATS =
            EnumSet.of(
                    ThreatType.BRUTE_FORCE,
                    ThreatType.DENIAL_OF_SERVICE,
                    ThreatType.PORT_SCAN);

    private static final int RESPONSE_POWER = 2;

    public NetworkDefenseUnit(int unitId) {
        super(unitId, "Network Defense Unit " + unitId);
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
