package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

public class LateProbeRetryTest {
    /** Replays scripted outcomes: Boolean results or exceptions to throw. */
    static final class Script implements LateProbeRetry.Check {
        final List<Integer> timeouts = new ArrayList<>();
        final ArrayList<Object> outcomes = new ArrayList<>();

        Script(Object... outcomes) {
            for (Object o : outcomes) this.outcomes.add(o);
        }

        public boolean run(int timeoutMs) throws Exception {
            timeouts.add(timeoutMs);
            Object next = outcomes.remove(0);
            if (next instanceof Exception) throw (Exception) next;
            return (Boolean) next;
        }
    }

    static final class CountingListener implements LateProbeRetry.Listener {
        int calls;
        String lastPhase;

        public void lateRetry(String phase) {
            calls++;
            lastPhase = phase;
        }
    }

    @Test
    public void cleanSuccessUsesShortTimeoutTwice() throws Exception {
        Script script = new Script(true, true);
        CountingListener listener = new CountingListener();
        assertTrue(LateProbeRetry.twice(script, listener, new FastProbe.Group()));
        assertEquals(java.util.Arrays.asList(2800, 2800), script.timeouts);
        assertEquals(0, listener.calls);
    }

    @Test
    public void lateHttpTimeoutRetriesFreshWithLongerTimeout() throws Exception {
        Script script = new Script(new QuickStrategy.ProbeTimeout("HTTP заголовки"), true, true);
        CountingListener listener = new CountingListener();
        assertTrue(LateProbeRetry.twice(script, listener, new FastProbe.Group()));
        // No reuse of the earlier half-result: two fresh long probes must pass.
        assertEquals(java.util.Arrays.asList(2800, 7000, 7000), script.timeouts);
        assertEquals(1, listener.calls);
    }

    @Test
    public void tlsHandshakeTimeoutRetriesFreshWithLongerTimeout() throws Exception {
        Script script = new Script(new QuickStrategy.ProbeTimeout("TLS handshake"), true, true);
        CountingListener listener = new CountingListener();
        assertTrue(LateProbeRetry.twice(script, listener, new FastProbe.Group()));
        assertEquals(java.util.Arrays.asList(2800, 7000, 7000), script.timeouts);
        assertEquals(1, listener.calls);
        assertEquals("TLS handshake", listener.lastPhase);
    }

    @Test
    public void earlyPhaseTimeoutIsNotRetried() throws Exception {
        Script script = new Script(new QuickStrategy.ProbeTimeout("SOCKS приветствие"));
        CountingListener listener = new CountingListener();
        try {
            LateProbeRetry.twice(script, listener, new FastProbe.Group());
            fail("expected ProbeTimeout to propagate");
        } catch (QuickStrategy.ProbeTimeout expected) {
            assertEquals(java.util.Arrays.asList(2800), script.timeouts);
            assertEquals(0, listener.calls);
        }
    }

    @Test
    public void shortCheckFailureDoesNotRetry() throws Exception {
        Script script = new Script(false);
        CountingListener listener = new CountingListener();
        assertTrue(!LateProbeRetry.twice(script, listener, new FastProbe.Group()));
        assertEquals(java.util.Arrays.asList(2800), script.timeouts);
        assertEquals(0, listener.calls);
    }
}
