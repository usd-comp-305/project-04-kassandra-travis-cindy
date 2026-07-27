package edu.sandiego.comp305;

import java.util.*;

public class PriorityScheduler implements AlertScheduler {

    public void assignAlerts(Queue<SecurityAlert> w, List<ResponseUnit> r) {
        PriorityQueue<SecurityAlert> pq =
                new PriorityQueue<>(Comparator.comparing(SecurityAlert::getSeverity).reversed());

        pq.addAll(w);
        w.clear();

        for (ResponseUnit u : r) {
            if (pq.isEmpty())
                break;

            SecurityAlert a = pq.peek();

            if (u.isAvailable() && u.canHandle(a))
                u.assignAlert(pq.poll());
        }

        w.addAll(pq);
    }
}