package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public class ServicePlannerTest {
    @Before public void resetStatics() {
        ServicePlanner.youtubeiMethod = 8;
        ServicePlanner.gatewayVariant = 0;
        ServicePlanner.tgVariant = 0;
    }
    @After public void restoreStatics() {
        ServicePlanner.youtubeiMethod = 8;
        ServicePlanner.gatewayVariant = 0;
        ServicePlanner.tgVariant = 0;
    }

    private static ArrayList<String> build() {
        return ServicePlanner.build("byedpi", 19993, -1, -1);
    }

    private static int indexOfToken(List<String> tokens, String needle) {
        for (int i = 0; i < tokens.size(); i++) if (tokens.get(i).contains(needle)) return i;
        return -1;
    }

    /** Tokens of the group whose --hosts value contains needle, up to its --auto terminator. */
    private static String segment(List<String> tokens, String needle) {
        int start = indexOfToken(tokens, needle);
        assertTrue("group not found for " + needle, start >= 0);
        int end = tokens.indexOf("--auto");
        int segEnd = -1;
        for (int i = start + 1; i < tokens.size(); i++) {
            if ("--auto".equals(tokens.get(i))) { segEnd = i; break; }
        }
        assertTrue("group not terminated for " + needle, segEnd > start);
        return String.join(" ", tokens.subList(start, segEnd));
    }

    @Test public void youtubeiGroupIsFirstWithDefaultMethod() {
        ArrayList<String> tokens = build();
        assertEquals("--hosts", tokens.get(5));
        assertTrue(tokens.get(6).contains("youtubei.googleapis.com"));
        String seg = segment(tokens, "youtubei.googleapis.com");
        assertTrue(seg.contains("-q1+s"));
        assertFalse(seg.contains("--fake-sni"));
    }

    @Test public void youtubeiHostfakeWhenProbeSelectsIt() {
        ServicePlanner.youtubeiMethod = 9;
        String seg = segment(build(), "youtubei.googleapis.com");
        assertTrue(seg.contains("--fake-sni"));
        assertTrue(seg.contains("www.google.com"));
    }

    @Test public void discordMainGroupFollowsGatewayVariant() {
        ServicePlanner.gatewayVariant = 2;
        assertTrue(segment(build(), "discord.com").contains("--fake-sni"));
        ServicePlanner.gatewayVariant = 1;
        assertTrue(segment(build(), "discord.com").contains("-q1+s"));
        ServicePlanner.gatewayVariant = 0;
        assertTrue(segment(build(), "discord.com").contains("-At,r,s"));
    }

    @Test public void googlevideoGroupUsesStrongShape() {
        assertTrue(segment(build(), "googlevideo.com").contains("-q1+s"));
    }

    @Test public void gatewayVariantsProduceDistinctGroups() {
        ServicePlanner.gatewayVariant = 0;
        assertTrue(segment(build(), "gateway.discord.gg").contains("-At,r,s"));
        ServicePlanner.gatewayVariant = 1;
        assertTrue(segment(build(), "gateway.discord.gg").contains("-q1+s"));
        ServicePlanner.gatewayVariant = 2;
        assertTrue(segment(build(), "gateway.discord.gg").contains("--fake-sni"));
        ServicePlanner.gatewayVariant = 3;
        String seg = segment(build(), "gateway.discord.gg");
        assertTrue(seg.contains("-d35+s"));
        assertFalse(seg.contains("-At,r,s"));
    }

    @Test public void telegramRelayHostsGetHostfakeBeforeIpset() {
        ArrayList<String> tokens = build();
        int tg = indexOfToken(tokens, "web.telegram.org");
        assertTrue(tg >= 0);
        assertTrue(tokens.get(tg).contains("pclead.co.uk"));
        assertTrue(tokens.get(tg).contains("nothingthere.co.uk"));
        assertTrue(segment(tokens, "web.telegram.org").contains("--fake-sni"));
        assertTrue(tg < tokens.indexOf("--ipset"));
    }

    @Test public void dedicatedGroupsAreNotShadowed() {
        ArrayList<String> tokens = build();
        int yt = indexOfToken(tokens, "ytimg.com");
        int dc = indexOfToken(tokens, "discordcdn.com");
        int gw = indexOfToken(tokens, "gateway.discord.gg");
        assertTrue(yt >= 0 && dc >= 0 && gw >= 0);
        assertFalse(tokens.get(yt).contains("youtubei"));
        assertFalse(tokens.get(dc).contains("gateway.discord.gg"));
        assertTrue(gw < dc);
    }

    @Test public void telegramRelayVariantsProduceDistinctGroups() {
        ServicePlanner.tgVariant = 0;
        assertTrue(segment(build(), "web.telegram.org").contains("--fake-sni"));
        ServicePlanner.tgVariant = 1;
        assertTrue(segment(build(), "web.telegram.org").contains("-q1+s"));
        ServicePlanner.tgVariant = 2;
        assertTrue(segment(build(), "web.telegram.org").contains("-At,r,s"));
        ServicePlanner.tgVariant = 3;
        String seg = segment(build(), "web.telegram.org");
        assertTrue(seg.contains("--split 1 --fake -1"));
        ServicePlanner.tgVariant = 7;
        assertTrue(segment(build(), "web.telegram.org").contains("--fake-sni"));
    }

    @Test public void catchAllKeepsQuicUpgrade() {
        ArrayList<String> tokens = build();
        assertTrue(tokens.contains("--quic-upgrade"));
        assertTrue(tokens.lastIndexOf("--tlsrec") > tokens.indexOf("--ipset"));
    }
}
