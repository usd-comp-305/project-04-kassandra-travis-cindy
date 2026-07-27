package edu.sandiego.comp305;

import java.util.*;

public interface AlertScheduler {

    void assignAlerts(
            Queue<SecurityAlert> waitingAlerts,
            List<ResponseUnit> responseUnits
    );
}