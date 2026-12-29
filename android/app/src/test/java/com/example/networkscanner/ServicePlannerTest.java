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
        ServicePlanner.googlevideoShape = 0;
        ServicePlanner.discordRestVariant = -1;
        ServicePlanner.discordMediaVariant = -1;
        ServicePlanner.hostCacheFile = null;
    }
    @After public void restoreStatics() {
        ServicePlanner.youtubeiMethod = 8;
        ServicePlanner.gatewayVariant = 0;
        ServicePlanner.tgVariant = 0;
        ServicePlanner.googlevideoShape = 0;
        ServicePlanner.discordRestVariant = -1;
        ServicePlanner.discordMediaVariant = -1;
        ServicePlanner.hostCacheFile = null;
    }

    /** Segments of every Discord ladder rung (groups whose --hosts value carries gateway.discord.gg). */
    private static List<String> discordLadderSegments(List<String> tokens) {
        List<String> segs = new ArrayList<>();
        for (int i = 0; i + 1 < tokens.size(); i++) {
            if ("--hosts".equals(tokens.get(i)) && tokens.get(i + 1).contains("gateway.discord.gg")) {
                int end = i + 1;
                while (end < tokens.size() && !"--auto".equals(tokens.get(end))) end++;
                segs.add(String.join(" ", tokens.subList(i, end)));
            }
        }
        return segs;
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

    @Test public void youtubeiGroupUsesDefaultMethod() {
        // 96096: voice/QUIC UDP groups lead the plan (the engine's
        // UDP pick ignores --hosts and takes the first group), so
        // the youtubei group is no longer at a fixed token index.
        String seg = segment(build(), "youtubei.googleapis.com");
        assertTrue(seg.contains("-q1+s"));
        assertFalse(seg.contains("--fake-sni"));
    }

    @Test public void voiceGroupsLeadThePlan() {
        ArrayList<String> tokens = build();
        int yi = indexOfToken(tokens, "youtubei.googleapis.com");
        assertTrue(yi > 0);
        assertTrue(tokens.indexOf("-Ku") >= 0 && tokens.indexOf("-Ku") < yi);
        // 96154 rollback: QUIC fake group retired, plain relay.
        assertFalse(tokens.contains("-Kq"));
        assertFalse(tokens.contains("--quic-rand"));
        assertFalse(tokens.contains("--quic-upgrade"));
        // Both voice ranges present before the youtubei group.
        assertTrue(tokens.contains("19294-19344"));
        assertTrue(tokens.contains("50000-60000"));
    }

    @Test public void hostfakeGroupsUseAutottl() {
        // 96096: fixed TTL reached nearby anycast edges and broke
        // sustained flows; the engine now measures hops per IP.
        // 96166: hostfake autottl delta2 leads the ladder
        // (rung 1, the rung that won races in the 96165 journal),
        // fakedsplit+md5sig is rung 3.
        List<String> ladder = discordLadderSegments(build());
        assertEquals(6, ladder.size());
        assertTrue(ladder.get(0).contains("--fake 0+he"));
        assertTrue(ladder.get(0).contains("--fake-sni"));
        assertTrue(ladder.get(0).contains("--autottl 2:3-12"));
        assertTrue(ladder.get(0).contains("--rcvbuf 256:131072"));
        assertTrue(ladder.get(2).contains("--fake 0+ne"));
        assertTrue(ladder.get(2).contains("hostfake"));
        assertTrue(ladder.get(2).contains("--autottl 2:3-12"));
        ServicePlanner.youtubeiMethod = 9;
        String yi = segment(build(), "youtubei.googleapis.com");
        assertTrue(yi.contains("--autottl 1:3-12"));
    }

    @Test public void cascadeFirstGroupCarriesTheLadder() {
        // 96096 regression: the cascade used to start with -An,
        // leaving the --hosts group empty (plain passthrough) and
        // putting the ladder into an unlimited group that shadowed
        // every later group. It also carried -t10/-b1500/-f-1/-S.
        // 96166: the clean cascade is ladder rung 5.
        String seg = discordLadderSegments(build()).get(4);
        assertTrue(seg.contains("-d1"));
        assertTrue(seg.contains("-d35+s"));
        assertTrue(seg.contains("-At,r,s"));
        assertFalse(seg.contains("-An"));
        assertFalse(seg.contains("-t10"));
        assertFalse(seg.contains("-b1500"));
        assertFalse(seg.contains("-f-1"));
        assertFalse(seg.contains(" -S "));
        ServicePlanner.tgVariant = 2;
        String tg = segment(build(), "web.telegram.org");
        assertTrue(tg.contains("-d35+s"));
        assertFalse(tg.contains("-An"));
    }

    @Test public void youtubeiHostfakeWhenProbeSelectsIt() {
        ServicePlanner.youtubeiMethod = 9;
        String seg = segment(build(), "youtubei.googleapis.com");
        assertTrue(seg.contains("--fake-sni"));
        assertTrue(seg.contains("www.google.com"));
    }

    @Test public void discordLadderIgnoresPinnedVariant() {
        // 96164: no pinned variant reaches the plan - the ladder
        // is identical for every gatewayVariant value.
        ServicePlanner.gatewayVariant = 0;
        List<String> a = discordLadderSegments(build());
        ServicePlanner.gatewayVariant = 2;
        assertEquals(a, discordLadderSegments(build()));
        ServicePlanner.gatewayVariant = 11;
        assertEquals(a, discordLadderSegments(build()));
        // Rung order = 96165 journal evidence (hostfake won the
        // gateway race and was learned): HF+rcvbuf first, disoob
        // second, light oob+tlsrec last.
        assertTrue(a.get(0).contains("--fake 0+he"));
        assertTrue(a.get(1).contains("-q1+s"));
        assertTrue(a.get(5).contains("--tlsrec -5+se"));
        // 96166: rcvbuf return segmentation on the race pair and
        // fallthrough rungs 3/5; plain hostfake rung 4 excluded.
        assertTrue(a.get(0).contains("--rcvbuf"));
        assertTrue(a.get(1).contains("--rcvbuf"));
        assertTrue(a.get(2).contains("--rcvbuf"));
        assertFalse(a.get(3).contains("--rcvbuf"));
        assertTrue(a.get(4).contains("--rcvbuf"));
        assertFalse(a.get(5).contains("--rcvbuf"));
        // Group names land in the engine dump for journal mapping.
        assertTrue(a.get(0).contains("--comment ladder1-hf-rcvbuf"));
        assertTrue(a.get(5).contains("--comment ladder6-oob-tlsrec"));
    }

    @Test public void discordLadderChainsAutoDetect() {
        // Fork semantics (disassembly): "--auto t,r,s,c" marks the
        // NEXT group as trigger fallback and enables
        // auto_reconnect/racing; "--auto-mode o,s" must ride on
        // every rung (onreconn+sort, never noreconn which the
        // race loop skips).
        ArrayList<String> tokens = build();
        List<String> autos = new ArrayList<>();
        for (int i = 0; i + 1 < tokens.size(); i++) {
            if ("--hosts".equals(tokens.get(i)) && tokens.get(i + 1).contains("gateway.discord.gg")) {
                int end = i + 1;
                while (!"--auto".equals(tokens.get(end))) end++;
                autos.add(tokens.get(end + 1));
                assertTrue(String.join(" ", tokens.subList(i, end)).contains("--auto-mode o,s"));
                // Same full host list on every rung.
                assertTrue(tokens.get(i + 1).contains("discord.com"));
                assertTrue(tokens.get(i + 1).contains("discordapp.net"));
                assertTrue(tokens.get(i + 1).contains("discordcdn.com"));
            }
        }
        assertEquals(6, autos.size());
        for (int i = 0; i < 5; i++) assertEquals("t,r,s,c", autos.get(i));
        assertEquals("n", autos.get(5));
        // Ladder precedes Telegram groups, ipset and catch-all.
        int ladder = indexOfToken(tokens, "gateway.discord.gg");
        assertTrue(ladder < tokens.indexOf("--ipset"));
        assertTrue(ladder < indexOfToken(tokens, "web.telegram.org"));
    }

    @Test public void hostCacheOptionsAppendedWhenFileSet() {
        // --host-cache is unconditional (in-memory learning);
        // only the persisted file is optional.
        assertTrue(build().contains("--host-cache"));
        assertFalse(build().contains("--host-cache-file"));
        ServicePlanner.hostCacheFile = "/data/user/0/x/files/hostcache.txt";
        ArrayList<String> tokens = build();
        assertTrue(tokens.contains("--host-cache"));
        int i = tokens.indexOf("--host-cache-file");
        assertTrue(i >= 0 && tokens.get(i + 1).equals("/data/user/0/x/files/hostcache.txt"));
    }


    @Test public void googlevideoFallsUnderYoutubeGroup() {
        // 96154 rollback: no dedicated googlevideo group; the
        // host rides in the YOUTUBE group (ytimg.com sibling)
        // under the page-selected method (fallback #2 here).
        String seg = segment(build(), "googlevideo.com");
        assertTrue(seg.contains("ytimg.com"));
        assertFalse(seg.contains("--fake-sni"));
        assertFalse(seg.contains("--fake 0+ne"));
    }

    @Test public void googlevideoShapeNoLongerAffectsPlan() {
        // 96154 rollback: googlevideoShape is inert - every
        // value yields the identical googlevideo segment.
        ServicePlanner.googlevideoShape = 0;
        String base = segment(build(), "googlevideo.com");
        for (int shape = 1; shape <= 7; shape++) {
            ServicePlanner.googlevideoShape = shape;
            assertEquals(base, segment(build(), "googlevideo.com"));
        }
    }

    @Test public void telegramRelayHostsGetHostfakeBeforeIpset() {
        ArrayList<String> tokens = build();
        int tg = indexOfToken(tokens, "web.telegram.org");
        assertTrue(tg >= 0);
        assertTrue(tokens.get(tg).contains("pclead.co.uk"));
        assertTrue(tokens.get(tg).contains("nothingthere.co.uk"));
        assertTrue(segment(tokens, "web.telegram.org").contains("--fake 0+ne"));
        assertTrue(tg < tokens.indexOf("--ipset"));
    }

    @Test public void dedicatedGroupsAreNotShadowed() {
        ArrayList<String> tokens = build();
        int yt = indexOfToken(tokens, "ytimg.com");
        int dc = indexOfToken(tokens, "discordcdn.com");
        int gw = indexOfToken(tokens, "gateway.discord.gg");
        assertTrue(yt >= 0 && dc >= 0 && gw >= 0);
        assertFalse(tokens.get(yt).contains("youtubei"));
        // 96164: gateway and CDN hosts share the single ladder
        // host list (same token on every rung).
        assertEquals(tokens.get(dc), tokens.get(gw));
        assertTrue(tokens.get(gw).contains("discordcdn.com"));
        assertTrue(gw < tokens.indexOf("--ipset"));
    }

    @Test public void telegramRelayVariantsProduceDistinctGroups() {
        ServicePlanner.tgVariant = 0;
        assertTrue(segment(build(), "web.telegram.org").contains("--fake 0+ne"));
        ServicePlanner.tgVariant = 1;
        assertTrue(segment(build(), "web.telegram.org").contains("-q1+s"));
        ServicePlanner.tgVariant = 2;
        assertTrue(segment(build(), "web.telegram.org").contains("-At,r,s"));
        ServicePlanner.tgVariant = 3;
        String seg = segment(build(), "web.telegram.org");
        assertTrue(seg.contains("--split 1 --fake -1"));
        ServicePlanner.tgVariant = 7;
        assertTrue(segment(build(), "web.telegram.org").contains("--fake 0+ne"));
    }

    @Test public void catchAllRelaysQuicPlain() {
        // 96154 rollback: no QUIC desync group at all - UDP/443
        // relays plain (the 96116 -Kq fake-Initial group and the
        // earlier v2 upgrade decoy are both gone).
        ArrayList<String> tokens = build();
        assertFalse(tokens.contains("-Kq"));
        assertFalse(tokens.contains("--quic-rand"));
        assertFalse(tokens.contains("--quic-upgrade"));
        assertTrue(tokens.lastIndexOf("--tlsrec") > tokens.indexOf("--ipset"));
    }
}
