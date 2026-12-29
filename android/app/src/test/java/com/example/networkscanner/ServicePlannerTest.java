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
    }
    @After public void restoreStatics() {
        ServicePlanner.youtubeiMethod = 8;
        ServicePlanner.gatewayVariant = 0;
        ServicePlanner.tgVariant = 0;
        ServicePlanner.googlevideoShape = 0;
        ServicePlanner.discordRestVariant = -1;
        ServicePlanner.discordMediaVariant = -1;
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

    @Test public void discordComponentsDecouple() {
        // 96156: REST and MEDIA may follow their own variants;
        // -1 (default) follows the gateway variant.
        ServicePlanner.gatewayVariant = 0;
        assertTrue(segment(build(), "discord.com").contains("-At,r,s"));
        assertTrue(segment(build(), "media.discordapp.net").contains("-At,r,s"));
        ServicePlanner.discordRestVariant = 2;
        ServicePlanner.discordMediaVariant = 4;
        assertTrue(segment(build(), "gateway.discord.gg").contains("-At,r,s"));
        assertTrue(segment(build(), "discord.com").contains("--fake 0+ne"));
        String media = segment(build(), "media.discordapp.net");
        assertTrue(media.contains("--fake 0+he"));
        assertTrue(media.contains("2:3-12"));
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
        // 96157: old light DiscordMediaAuto candidates.
        ServicePlanner.gatewayVariant = 5;
        seg = segment(build(), "gateway.discord.gg");
        assertTrue(seg.contains("--oob 1"));
        assertTrue(seg.contains("--tlsrec -5+se"));
        ServicePlanner.gatewayVariant = 6;
        seg = segment(build(), "gateway.discord.gg");
        assertTrue(seg.contains("--disorder 1"));
        ServicePlanner.gatewayVariant = 7;
        seg = segment(build(), "gateway.discord.gg");
        assertTrue(seg.contains("--oob 1"));
        assertTrue(seg.contains("--tlsrec 1+s"));
        // 96159: variant 8 = clean cascade + rcvbuf.
        ServicePlanner.gatewayVariant = 8;
        seg = segment(build(), "gateway.discord.gg");
        assertTrue(seg.contains("--rcvbuf"));
        assertTrue(seg.contains("-At,r,s"));
        // 96161: Flowseal 2.0 translations (variants 9/10).
        ServicePlanner.gatewayVariant = 9;
        seg = segment(build(), "gateway.discord.gg");
        assertTrue(seg.contains("--split 1+s"));
        assertTrue(seg.contains("--disorder 3+s"));
        ServicePlanner.gatewayVariant = 10;
        seg = segment(build(), "gateway.discord.gg");
        assertTrue(seg.contains("--fake 0+he"));
        assertTrue(seg.contains("--fake-sni"));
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
