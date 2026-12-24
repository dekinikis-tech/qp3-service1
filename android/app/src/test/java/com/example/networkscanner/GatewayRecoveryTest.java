package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.Test;

public class GatewayRecoveryTest {
    static final class FakeOps implements GatewayRecovery.Ops {
        final ArrayDeque<Boolean> verifyQueue = new ArrayDeque<>();
        final List<Integer> installs = new ArrayList<>();
        final Set<Integer> failInstallOn = new HashSet<>();
        final AtomicLong clock = new AtomicLong();

        public void ensureRunning() {
        }

        public void install(int method) throws Exception {
            installs.add(method);
            if (failInstallOn.contains(method)) throw new Exception("install failed: " + method);
        }

        public boolean verify() {
            Boolean b = verifyQueue.poll();
            return b != null && b;
        }

        public long now() {
            return clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(1));
        }
    }

    private static FakeOps ops(boolean... verifyResults) {
        FakeOps ops = new FakeOps();
        for (boolean b : verifyResults) ops.verifyQueue.add(b);
        return ops;
    }

    @Test
    public void originalVerifiedLeavesEverythingAlone() throws Exception {
        FakeOps ops = ops(true);
        GatewayRecovery.Result r = GatewayRecovery.run(1, new int[] {0, 1, 2}, TimeUnit.SECONDS.toNanos(45), ops);
        assertEquals(1, r.method);
        assertTrue(r.verified);
        assertEquals(0, r.retries);
        assertTrue(ops.installs.isEmpty());
    }

    @Test
    public void retriesAlternativesInOrder() throws Exception {
        FakeOps ops = ops(false, false, true); // original fails, method 1 fails, method 2 passes
        GatewayRecovery.Result r = GatewayRecovery.run(0, new int[] {0, 1, 2}, TimeUnit.SECONDS.toNanos(45), ops);
        assertEquals(2, r.method);
        assertTrue(r.verified);
        assertEquals(2, r.retries);
        assertEquals(java.util.Arrays.asList(1, 2), ops.installs);
    }

    @Test
    public void nothingWorksRollsBackToOriginal() throws Exception {
        FakeOps ops = ops(false, false, false);
        GatewayRecovery.Result r = GatewayRecovery.run(0, new int[] {0, 1, 2}, TimeUnit.SECONDS.toNanos(45), ops);
        assertEquals(0, r.method);
        assertFalse(r.verified);
        assertEquals(2, r.retries);
        assertEquals(java.util.Arrays.asList(1, 2, 0), ops.installs); // original reinstalled last
    }

    @Test
    public void installFailureRollsBackThenPropagates() throws Exception {
        FakeOps ops = ops(false);
        ops.failInstallOn.add(1);
        try {
            GatewayRecovery.run(0, new int[] {0, 1, 2}, TimeUnit.SECONDS.toNanos(45), ops);
            fail("expected the install failure to propagate");
        } catch (Exception expected) {
            assertEquals(java.util.Arrays.asList(1, 0), ops.installs); // failed 1, rollback to 0
        }
    }

}
