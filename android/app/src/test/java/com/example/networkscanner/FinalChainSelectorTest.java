package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import org.junit.Test;

public class FinalChainSelectorTest {
    static final class FakeOps implements FinalChainSelector.Ops {
        final Set<Integer> yPass = new HashSet<>();
        final Set<Integer> dPass = new HashSet<>();
        int lastY = Integer.MIN_VALUE, lastD = Integer.MIN_VALUE, installs = 0;
        boolean cancelled;

        public void install(int youtube, int discord) {
            installs++;
            lastY = youtube;
            lastD = discord;
        }

        public boolean check(ServiceSelector.Service service) {
            return service == ServiceSelector.Service.YOUTUBE ? yPass.contains(lastY) : dPass.contains(lastD);
        }

        public boolean cancelled() {
            return cancelled;
        }
    }

    @Test
    public void bothPassOnFirstPair() throws Exception {
        FakeOps ops = new FakeOps();
        ops.yPass.add(1);
        ops.dPass.add(3);
        FinalChainSelector.Result r = FinalChainSelector.select(Arrays.asList(1, 2), Arrays.asList(3), 6, ops);
        assertEquals(1, r.youtube);
        assertEquals(3, r.discord);
        assertEquals(1, r.installs);
        assertEquals(FinalChainSelector.Verdict.PASS, r.youtubeStatus);
        assertEquals(FinalChainSelector.Verdict.PASS, r.discordStatus);
    }

    @Test
    public void fallsThroughPairsUntilBothPass() throws Exception {
        FakeOps ops = new FakeOps();
        ops.yPass.add(2);
        ops.dPass.add(4);
        FinalChainSelector.Result r = FinalChainSelector.select(Arrays.asList(1, 2), Arrays.asList(3, 4), 6, ops);
        assertEquals(2, r.youtube);
        assertEquals(4, r.discord);
        assertEquals(4, r.installs); // (1,3) (1,4) (2,3) (2,4)
    }

    @Test
    public void respectsInstallLimitAndKeepsBestScore() throws Exception {
        FakeOps ops = new FakeOps();
        FinalChainSelector.Result r = FinalChainSelector.select(Arrays.asList(1, 2), Arrays.asList(3), 1, ops);
        assertEquals(1, r.installs);
        assertEquals(1, r.youtube);
        assertEquals(3, r.discord);
        assertEquals(FinalChainSelector.Verdict.FAIL, r.youtubeStatus);
        assertEquals(FinalChainSelector.Verdict.FAIL, r.discordStatus);
    }

    @Test
    public void emptyListsMeanNotTestedWithoutChecks() throws Exception {
        FakeOps ops = new FakeOps() {
            @Override
            public boolean check(ServiceSelector.Service service) {
                throw new AssertionError("check() must not be called for a -1 method");
            }
        };
        FinalChainSelector.Result r = FinalChainSelector.select(
                Collections.<Integer>emptyList(), Collections.<Integer>emptyList(), 6, ops);
        assertEquals(-1, r.youtube);
        assertEquals(-1, r.discord);
        assertEquals(1, r.installs);
        assertEquals(FinalChainSelector.Verdict.NOT_TESTED, r.youtubeStatus);
    }

    @Test
    public void cancelledThrowsInsteadOfReturningStaleResult() throws Exception {
        FakeOps ops = new FakeOps();
        ops.cancelled = true;
        try {
            FinalChainSelector.select(Arrays.asList(1), Arrays.asList(2), 6, ops);
            fail("expected InterruptedException");
        } catch (InterruptedException expected) {
            assertTrue(true);
        }
    }
}
