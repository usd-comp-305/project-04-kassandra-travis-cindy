package edu.sandiego.comp305;

import java.util.*;

public class FirstComeScheduler implements AlertScheduler {

    public void assignAlerts(Queue<SecurityAlert> w, List<ResponseUnit> r) {
        for (ResponseUnit u : r) {
            if (w.isEmpty())
                return;

            if (u.isAvailable() && u.canHandle(w.peek()))
                u.assignAlert(w.poll());
        }
    }
}