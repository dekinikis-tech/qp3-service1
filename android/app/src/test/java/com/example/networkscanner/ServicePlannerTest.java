package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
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

    /** Segments of the Discord group(s) (groups whose --hosts value carries gateway.discord.gg). */
    private static List<String> discordLadderSegments(List<String> tokens) {
        List<String> segs = new ArrayList<>();
        for (int i = 0; i + 1 < tokens.size(); i++) {
            if ("--hosts".equals(tokens.get(i)) && (tokens.get(i + 1).contains("gateway.discord.gg") || tokens.get(i + 1).contains("discord.com") || tokens.get(i + 1).contains("discordcdn.com"))) {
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
        // 96207 discriminator B2: Discord is disoob(+rcvbuf) -
        // no hostfake/fakedsplit siblings, no autottl.
        // 96228: gw/rest disoob+rcvbuf, media hostfake+rcvbuf;
        // no tlsrec on any Discord segment.
        List<String> ladder = discordLadderSegments(build());
        assertEquals(3, ladder.size());
        String gw = null, rest = null, media = null;
        for (String s : ladder) {
            if (s.contains("gw-disoob-trickle")) gw = s;
            if (s.contains("discord-rest-fakedsplit")) rest = s;
            if (s.contains("discord-media-oobtlsrec")) media = s;
        }
        assertNotNull("gateway-clean-disoob segment", gw);
        assertNotNull("disoob-rcvbuf segment", rest);
        assertNotNull("discord-media-oobtlsrec segment", media);
        assertFalse(gw.contains("--fake"));
        assertTrue(rest.contains("--fake-sni www.google.com"));
        assertTrue(media.contains("--oob 1"));
        assertFalse(gw.contains("--autottl"));
        assertTrue(rest.contains("--autottl 2:3-12"));
        assertFalse(media.contains("--autottl"));
        assertTrue(gw.contains("-q1+s"));
        assertFalse(rest.contains("-q1+s"));
        assertFalse(media.contains("-q1+s"));
        assertTrue(gw.contains("--rcvbuf 256:256"));
        assertTrue(rest.contains("--rcvbuf 256:2048"));
        assertFalse(media.contains("--rcvbuf"));
        assertFalse(gw.contains("--tlsrec"));
        assertFalse(rest.contains("--tlsrec"));
        assertTrue(media.contains("--tlsrec 1+s"));
        ServicePlanner.youtubeiMethod = 9;
        String yi = segment(build(), "youtubei.googleapis.com");
        assertTrue(yi.contains("--autottl 1:3-12"));
    }

    @Test public void discordGroupIsDisoobRcvbufShape() {
        // 96096 regression: the cascade used to start with -An,
        // leaving the --hosts group empty (plain passthrough) and
        // putting the ladder into an unlimited group that shadowed
        // every later group. It also carried -t10/-b1500/-f-1/-S.
        // 96207 discriminator B2: single disoob+rcvbuf group -
        // no cascade rung, no oob+tlsrec rung.
        // 96209 split: TWO segments - the gateway-clean-disoob
        // group (disoob + rcvbuf 256:256 trickle, 96215) and the full-list
        // disoob+rcvbuf group. Pick by comment, order-free.
        List<String> segs = discordLadderSegments(build());
        assertEquals(3, segs.size());
        String gw = null, rest = null, media = null;
        for (String s : segs) {
            if (s.contains("gw-disoob-trickle")) gw = s;
            if (s.contains("discord-rest-fakedsplit")) rest = s;
            if (s.contains("discord-media-oobtlsrec")) media = s;
        }
        assertNotNull("gateway-clean-disoob segment", gw);
        assertNotNull("disoob-rcvbuf segment", rest);
        assertNotNull("discord-media-oobtlsrec segment", media);
        assertTrue(gw.contains("-q1+s"));
        assertTrue(gw.contains("-s25+s"));
        assertTrue(gw.contains("-o5+s"));
        assertTrue(gw.contains("--rcvbuf 256:256"));
        assertTrue(rest.contains("--fake-sni www.google.com"));
        assertTrue(rest.contains("--fake-offset 0"));
        assertTrue(rest.contains("--autottl 2:3-12"));
        assertTrue(rest.contains("--rcvbuf 256:2048"));
        assertFalse(rest.contains("--tlsrec"));
        assertFalse(rest.contains("-d1"));
        assertFalse(rest.contains("-d35+s"));
        assertFalse(rest.contains("-At,r,s"));
        assertFalse(rest.contains("-An"));
        assertTrue(media.contains("--oob 1"));
        assertTrue(media.contains("--disorder 1"));
        assertTrue(media.contains("--tlsrec 1+s"));
        assertFalse(media.contains("--fake"));
        assertFalse(media.contains("--rcvbuf"));
        assertFalse(media.contains("-q1+s"));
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
        // 96207 B2 + 96209 split: exactly TWO groups carry the
        // gateway host - the clean-disoob gateway group FIRST
        // (its 96162-proven form; 96208 verdict: rcvbuf on the
        // gateway WS killed the app although probes went green),
        // then the full-list disoob+rcvbuf group for REST/media.
        // No race pair, no hostfake sibling, no tlsrec rung.
        assertEquals(3, a.size());
        // Order-insensitive: pick segments by group comment.
        String gw = null, rest = null, media = null;
        for (String seg : a) {
            if (seg.contains("gw-disoob-trickle")) gw = seg;
            if (seg.contains("discord-rest-fakedsplit")) rest = seg;
            if (seg.contains("discord-media-oobtlsrec")) media = seg;
        }
        assertNotNull("gateway-clean-disoob segment present", gw);
        assertNotNull("disoob-rcvbuf segment present", rest);
        assertNotNull("discord-media-oobtlsrec segment present", media);
        assertTrue(gw.contains("-q1+s"));
        assertTrue(gw.contains("-s25+s"));
        assertTrue(gw.contains("-o5+s"));
        assertTrue(gw.contains("--rcvbuf 256:256"));
        assertFalse(rest.contains("-q1+s"));
        assertTrue(rest.contains("--rcvbuf 256:2048"));
        assertTrue(rest.contains("--fake-sni www.google.com"));
        assertTrue(media.contains("--oob 1"));
        assertTrue(media.contains("--tlsrec 1+s"));
        assertFalse(media.contains("--rcvbuf"));
        assertFalse(gw.contains("--fake"));
        assertTrue(rest.contains("--fake-offset 0"));
        assertFalse(gw.contains("--tlsrec"));
        assertFalse(rest.contains("--tlsrec"));
        assertFalse(gw.contains("--auto-mode"));
        assertFalse(rest.contains("--auto-mode"));
        assertFalse(gw.contains("--auto t"));
        assertFalse(rest.contains("--auto t"));
        assertFalse(media.contains("-q1+s"));
        assertTrue(media.contains("--tlsrec 1+s"));
        assertFalse(media.contains("--auto-mode"));
        assertFalse(media.contains("--auto t"));
    }

    @Test public void discordGroupsNoAutoChain() {
        // 96204 discriminator B: race/trigger machinery fully off -
        // no "--auto t,r,s,c" chain, no "--auto-mode o,s" racing.
        // 96209: two groups - gateway-clean-disoob (gateway host
        // only, NO rcvbuf) then the full-list disoob+rcvbuf group.
        ArrayList<String> tokens = build();
        List<String> autos = new ArrayList<>();
        for (int i = 0; i + 1 < tokens.size(); i++) {
            if ("--hosts".equals(tokens.get(i)) && (tokens.get(i + 1).contains("gateway.discord.gg") || tokens.get(i + 1).contains("discord.com") || tokens.get(i + 1).contains("discordcdn.com"))) {
                int end = i + 1;
                while (!"--auto".equals(tokens.get(end))) end++;
                autos.add(tokens.get(end + 1));
                String seg = String.join(" ", tokens.subList(i, end));
                assertFalse(seg.contains("--auto-mode"));
                if (seg.contains("gw-disoob-trickle")) {
                    // Gateway split group: host list is the gateway
                    // only, pure trickle (96215-proven holder).
                    assertTrue(seg.contains("--rcvbuf 256:256"));
                } else if (seg.contains("discord-media-oobtlsrec")) {
                    // Media/CDN hosts: 96244 walk-verified winner
                    // installed exactly as probed, no rcvbuf.
                    assertFalse(tokens.get(i + 1).contains("gateway.discord.gg"));
                    assertTrue(tokens.get(i + 1).contains("discordapp.net"));
                    assertTrue(tokens.get(i + 1).contains("cdn.discordapp.com"));
                    assertTrue(tokens.get(i + 1).contains("discordcdn.com"));
                    assertFalse(seg.contains("--rcvbuf"));
                    assertTrue(seg.contains("--tlsrec 1+s"));
                } else {
                    // REST host list (96218 split).
                    // 96214: gateway host must NOT be in this list.
                    assertFalse(tokens.get(i + 1).contains("gateway.discord.gg"));
                    assertTrue(tokens.get(i + 1).contains("discord.com"));
                    assertTrue(seg.contains("--rcvbuf 256:2048"));
                }
            }
        }
        assertEquals(3, autos.size());
        assertEquals("n", autos.get(0));
        assertEquals("n", autos.get(1));
        assertEquals("n", autos.get(2));
        // 96227: emission order is load-bearing (first match wins;
        // cdn.discordapp.com suffix-matches REST discordapp.com) -
        // pin gw < media < rest token order mechanically.
        assertTrue(indexOfToken(tokens, "gw-disoob-trickle") < indexOfToken(tokens, "discord-media-oobtlsrec"));
        assertTrue(indexOfToken(tokens, "discord-media-oobtlsrec") < indexOfToken(tokens, "discord-rest-fakedsplit"));
        // Ladder precedes Telegram groups, ipset and catch-all.
        int ladder = indexOfToken(tokens, "gateway.discord.gg");
        assertTrue(ladder < tokens.indexOf("--ipset"));
        assertTrue(ladder < indexOfToken(tokens, "web.telegram.org"));
    }

    @Test public void hostCacheInMemoryOnlyNoPersistedFile() {
        // 96214: persisted host-cache REMOVED. A cache file from
        // the 96208 plan routed gateway.discord.gg into the rcvbuf
        // group in 96213 (clean group g3 got zero calls). The
        // in-memory --host-cache stays; --host-cache-file is gone.
        assertTrue(build().contains("--host-cache"));
        assertFalse(build().contains("--host-cache-file"));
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
        // 96209 split: the gateway host rides its OWN clean-disoob
        // group (first gateway token = ":gateway.discord.gg" only),
        // emitted BEFORE the full-list disoob+rcvbuf group that
        // carries discordcdn.com. 96214: the gateway host is
        // removed from the full list entirely (see ServicePlanner).
        assertTrue(tokens.get(gw).contains("gateway.discord.gg"));
        assertFalse(tokens.get(gw).contains("discordcdn.com"));
        assertTrue(tokens.get(dc).contains("discordcdn.com"));
        assertFalse(tokens.get(dc).contains("gateway.discord.gg"));
        assertTrue(gw < dc);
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

    @Test public void discordAutoMethodDispatch() {
        // 96234: -1 keeps the pinned built-in forms (covered by
        // the shape tests above); >=0 installs the Auto-class
        // candidate flags for that component, exactly as probed.
        try {
            ServicePlanner.mediaMethod = 9;
            assertTrue(segment(build(), "discordapp.net").contains("--disorder 1"));
            ServicePlanner.restMethod = 6;
            assertTrue(segment(build(), "discord.com").contains("--oob 1"));
            ServicePlanner.gatewayMethod = 9;
            assertTrue(segment(build(), "gateway.discord.gg").contains("--disorder 1"));
            assertTrue(segment(build(), "gateway.discord.gg").contains("gateway.discord.gg"));
            } finally {
            ServicePlanner.mediaMethod = -1;
            ServicePlanner.restMethod = -1;
            ServicePlanner.gatewayMethod = -1;
            }
        }

    @Test public void masqueOuterGroupShapedBeforeCatchAll() {
        // 96250: usque outer flow (www.cloudflare.com /
        // cloudflareaccess.com) gets the heavy cascade instead
        // of the light catch-all record split - journals
        // 96246-96249 show the MASQUE data phase dying under
        // the catch-all tlsrec.
        ArrayList<String> tokens = build();
        String seg = segment(tokens, "www.cloudflare.com");
        assertTrue(seg.contains("cloudflareaccess.com"));
        assertTrue(seg.contains("-d35+s"));
        assertFalse(seg.contains("--tlsrec"));
        int mo = indexOfToken(tokens, "masque-outer");
        assertTrue(mo > tokens.indexOf("--ipset"));
        assertTrue(mo < indexOfToken(tokens, "catchall"));
        }
}
