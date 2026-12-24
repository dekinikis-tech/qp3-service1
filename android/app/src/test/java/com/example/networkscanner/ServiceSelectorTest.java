package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

public class ServiceSelectorTest {
    /** Passing (service,profile) keys mapped to an artificial delay in ms. */
    static final class FakeProbe implements ServiceSelector.Probe {
        final Map<String, Long> passSleep = new HashMap<>();
        long allSleep = 0;

        public boolean check(ServiceSelector.Service service, int profile, FastProbe.Group group) throws Exception {
            if (allSleep > 0) {
                Thread.sleep(allSleep);
                return false;
            }
            Long sleep = passSleep.get(service.name() + ":" + profile);
            if (sleep == null) return false;
            if (sleep > 0) Thread.sleep(sleep);
            return true;
        }
    }

    @Test
    public void picksFastestPassingPerServiceIndependently() throws Exception {
        FakeProbe probe = new FakeProbe();
        probe.passSleep.put("YOUTUBE:1", 150L);
        probe.passSleep.put("YOUTUBE:2", 0L);
        probe.passSleep.put("DISCORD:0", 0L);
        ServiceSelector.Selection s = ServiceSelector.select(3, 4, 60000, probe);
        assertEquals(2, s.youtube);          // fastest passing YouTube method
        assertEquals(0, s.discord);          // Discord judged independently
        assertEquals(6, s.completed);        // 3 profiles x 2 services
        assertFalse(s.timedOut);
        assertEquals(2, s.youtubePassed.size());
        assertEquals(Integer.valueOf(2), s.youtubePassed.get(0)); // ordered by elapsed
        assertEquals(Integer.valueOf(1), s.youtubePassed.get(1));
    }

    @Test
    public void noPassMeansMinusOneNotAGuess() throws Exception {
        ServiceSelector.Selection s = ServiceSelector.select(2, 2, 5000, new FakeProbe());
        assertEquals(-1, s.youtube);
        assertEquals(-1, s.discord);
        assertTrue(s.youtubePassed.isEmpty());
        assertTrue(s.discordPassed.isEmpty());
        assertEquals(4, s.completed);
        assertFalse(s.timedOut);
    }

    @Test
    public void reportsTimeoutWhenBudgetRunsOut() throws Exception {
        FakeProbe probe = new FakeProbe();
        probe.allSleep = 400;
        ServiceSelector.Selection s = ServiceSelector.select(2, 2, 150, probe);
        assertTrue(s.timedOut);
        assertTrue("completed=" + s.completed, s.completed < 4);
    }
}
