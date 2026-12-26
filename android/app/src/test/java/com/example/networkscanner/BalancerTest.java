package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;

import org.flowseal.tgwsproxy.proxy.Balancer;
import org.junit.Test;

public class BalancerTest {
    @Test public void currentDomainFirstAndSwitchPins() {
        Balancer b = new Balancer();
        b.updateDomainsList(Arrays.asList("a.co.uk", "b.co.uk", "c.co.uk"));
        List<String> first = b.domainsForDc(2);
        assertEquals(3, first.size());
        assertEquals(new HashSet<>(Arrays.asList("a.co.uk", "b.co.uk", "c.co.uk")), new HashSet<>(first));
        String current = first.get(0);
        assertFalse(b.updateDomainForDc(2, current));
        String other = "a.co.uk".equals(current) ? "b.co.uk" : "a.co.uk";
        assertTrue(b.updateDomainForDc(2, other));
        assertEquals(other, b.domainsForDc(2).get(0));
    }

    @Test public void failedDomainDemoted() {
        Balancer b = new Balancer();
        b.updateDomainsList(Arrays.asList("a.co.uk", "b.co.uk", "c.co.uk"));
        b.updateDomainForDc(2, "a.co.uk");
        b.markFailed(2, "a.co.uk");
        List<String> order = b.domainsForDc(2);
        assertEquals(3, order.size());
        assertFalse("a.co.uk".equals(order.get(0)));
        assertTrue(order.contains("a.co.uk"));
    }

    @Test public void emptyPoolYieldsEmptyList() {
        Balancer b = new Balancer();
        assertTrue(b.domainsForDc(4).isEmpty());
    }
}
