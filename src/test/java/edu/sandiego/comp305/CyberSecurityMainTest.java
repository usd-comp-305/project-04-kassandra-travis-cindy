package edu.sandiego.comp305;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

class CyberSecurityMainTest {
    @Test
    void createsFirstComeScheduler() {
        assertInstanceOf(
                FirstComeScheduler.class,
                CyberSecurityMain.createScheduler("-f"));
    }

    @Test
    void createsPriorityScheduler() {
        assertInstanceOf(
                PriorityScheduler.class,
                CyberSecurityMain.createScheduler("-p"));
    }

    @Test
    void rejectsUnknownScheduler() {
        assertThrows(IllegalArgumentException.class,
                () -> CyberSecurityMain.createScheduler("-x"));
    }

    @Test
    void createsRequestedResponseUnits() {
        List<ResponseUnit> units =
                CyberSecurityMain.createResponseUnits(2, 1, 1);
        assertEquals(4, units.size());
    }
}
