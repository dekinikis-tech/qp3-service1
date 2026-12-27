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
    }
    @After public void restoreStatics() {
        ServicePlanner.youtubeiMethod = 8;
        ServicePlanner.gatewayVariant = 0;
        ServicePlanner.tgVariant = 0;
        ServicePlanner.googlevideoShape = 0;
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

    @Test public void voiceAndQuicGroupsLeadThePlan() {
        ArrayList<String> tokens = build();
        int yi = indexOfToken(tokens, "youtubei.googleapis.com");
        assertTrue(yi > 0);
        assertTrue(tokens.indexOf("-Ku") >= 0 && tokens.indexOf("-Ku") < yi);
        int qu = tokens.indexOf("-Kq");
        assertTrue(qu >= 0 && qu < yi);
        assertFalse(tokens.contains("--quic-upgrade"));
        // Both voice ranges present before the youtubei group.
        assertTrue(tokens.contains("19294-19344"));
        assertTrue(tokens.contains("50000-60000"));
    }

    @Test public void hostfakeGroupsUseAutottl() {
        // 96096: fixed TTL reached nearby anycast edges and broke
        // sustained flows; the engine now measures hops per IP.
        ServicePlanner.gatewayVariant = 2;
        String seg = segment(build(), "gateway.discord.gg");
        // 96103: variant 2 is fakedsplit+md5sig.
        assertTrue(seg.contains("--fake 0+ne"));
        assertTrue(seg.contains("hostfake"));
        assertTrue(seg.contains("--fake-sni"));
        assertTrue(seg.contains("--autottl 2:3-12"));
        ServicePlanner.youtubeiMethod = 9;
        String yi = segment(build(), "youtubei.googleapis.com");
        assertTrue(yi.contains("--autottl 1:3-12"));
    }

    @Test public void cascadeFirstGroupCarriesTheLadder() {
        // 96096 regression: the cascade used to start with -An,
        // leaving the --hosts group empty (plain passthrough) and
        // putting the ladder into an unlimited group that shadowed
        // every later group. It also carried -t10/-b1500/-f-1/-S.
        ServicePlanner.gatewayVariant = 0;
        String seg = segment(build(), "gateway.discord.gg");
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

    @Test public void discordMainGroupFollowsGatewayVariant() {
        ServicePlanner.gatewayVariant = 2;
        assertTrue(segment(build(), "discord.com").contains("--fake 0+ne"));
        ServicePlanner.gatewayVariant = 1;
        assertTrue(segment(build(), "discord.com").contains("-q1+s"));
        ServicePlanner.gatewayVariant = 0;
        assertTrue(segment(build(), "discord.com").contains("-At,r,s"));
    }

    @Test public void googlevideoGroupUsesHostfake() {
        // 96105: default shape 0 is the segment hostfake again
        // (fakedsplit is shape 3; it broke googlevideo/TLS).
        String seg = segment(build(), "googlevideo.com");
        assertTrue(seg.contains("--split 0+h"));
        assertTrue(seg.contains("--fake-sni"));
        assertTrue(seg.contains("--autottl 1:3-12"));
    }

    @Test public void googlevideoShapesProduceDistinctGroups() {
        // 96098: the startup A/B flips googlevideoShape; each
        // shape must land in the FIRST googlevideo group.
        ServicePlanner.googlevideoShape = 1;
        assertTrue(segment(build(), "googlevideo.com").contains("-q1+s"));
        ServicePlanner.googlevideoShape = 2;
        String seg = segment(build(), "googlevideo.com");
        assertTrue(seg.contains("-d35+s"));
        assertFalse(seg.contains("--fake-sni"));
        ServicePlanner.googlevideoShape = 0;
        assertTrue(segment(build(), "googlevideo.com").contains("--split 0+h"));
        assertTrue(segment(build(), "googlevideo.com").contains("--fake-sni"));
        // 96105: shape 3 is fakedsplit (kept for Discord/TG).
        ServicePlanner.googlevideoShape = 3;
        String ff = segment(build(), "googlevideo.com");
        assertTrue(ff.contains("--fake 0+ne"));
        assertTrue(ff.contains("hostfake"));
        // 96108: shape 4 = segment hostfake + userspace wssize
        // (--rcvbuf b:rest), the upstream youtube-ws return-path
        // segmentation mechanism for googlevideo.
        ServicePlanner.googlevideoShape = 4;
        String rc = segment(build(), "googlevideo.com");
        assertTrue(rc.contains("--rcvbuf"));
        assertTrue(rc.contains("256:131072"));
        assertTrue(rc.contains("--fake-sni"));
        // 96112: shape 5 = clean cascade (multidisorder half of
        // upstream ws-disorder2) + rcvbuf (wssize half).
        ServicePlanner.googlevideoShape = 5;
        String rc5 = segment(build(), "googlevideo.com");
        assertTrue(rc5.contains("--rcvbuf"));
        assertTrue(rc5.contains("-d35+s"));
        // 96116: shape 6 = full-hello hostfake without md5sig.
        ServicePlanner.googlevideoShape = 6;
        String rc6 = segment(build(), "googlevideo.com");
        assertTrue(rc6.contains("--fake 0+ne"));
        assertTrue(rc6.contains("hostfake"));
        assertTrue(rc6.contains("--autottl"));
    }

    @Test public void gatewayVariantsProduceDistinctGroups() {
        ServicePlanner.gatewayVariant = 0;
        assertTrue(segment(build(), "gateway.discord.gg").contains("-At,r,s"));
        ServicePlanner.gatewayVariant = 1;
        assertTrue(segment(build(), "gateway.discord.gg").contains("-q1+s"));
        ServicePlanner.gatewayVariant = 2;
        assertTrue(segment(build(), "gateway.discord.gg").contains("--fake 0+ne"));
        ServicePlanner.gatewayVariant = 3;
        String seg = segment(build(), "gateway.discord.gg");
        // 96109: variant 3 is now disoob + rcvbuf (media segment).
        assertTrue(seg.contains("-q1+s"));
        assertTrue(seg.contains("--rcvbuf"));
        assertFalse(seg.contains("-At,r,s"));
        ServicePlanner.gatewayVariant = 4;
        seg = segment(build(), "gateway.discord.gg");
        // 96120: variant 4 = clean hostfake autottl delta 2 (the
        // 96096 full-score shape, absent from variants since 96085).
        assertTrue(seg.contains("--fake 0+he"));
        assertTrue(seg.contains("--autottl"));
        assertTrue(seg.contains("2:3-12"));
        assertFalse(seg.contains("-At,r,s"));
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
        assertFalse(tokens.get(dc).contains("gateway.discord.gg"));
        assertTrue(gw < dc);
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
        // 96114: QUIC to 443 relays plain through the -Kq group; the
        // v2 upgrade decoy is gone (carrier QUIC passage untested
        // before because the local Xray decoy intercepted first).
        ArrayList<String> tokens = build();
        assertTrue(tokens.contains("-Kq"));
        assertTrue(tokens.contains("--quic-rand"));
        assertFalse(tokens.contains("--quic-upgrade"));
        assertTrue(tokens.lastIndexOf("--tlsrec") > tokens.indexOf("--ipset"));
    }
}
