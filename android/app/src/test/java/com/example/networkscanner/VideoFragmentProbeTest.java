package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class VideoFragmentProbeTest {
    @Test
    public void extractsUrlWithEscapedSeparators() {
        String html = "{\"url\":\"https://rr2---sn-abc.googlevideo.com/videoplayback?expire=1\\u0026itag=18\\u0026sig=x\"}";
        String url = VideoFragmentProbe.extractVideoUrl(html);
        assertTrue(url.startsWith("https://rr2---sn-abc.googlevideo.com/videoplayback?"));
        assertTrue(url.contains("&itag=18"));
        assertFalse(url.contains("\\u0026"));
    }

    @Test
    public void extractsUrlWithEscapedSlashes() {
        String html = "\"https:\\/\\/rr1---sn-xyz.googlevideo.com\\/videoplayback?itag=22&x=1\"";
        String url = VideoFragmentProbe.extractVideoUrl(html);
        assertEquals("https://rr1---sn-xyz.googlevideo.com/videoplayback?itag=22&x=1", url);
    }

    @Test
    public void prefersProgressiveItag18OverEarlierFormats() {
        String html = "\"https://rr1---sn-a.googlevideo.com/videoplayback?itag=22&x=1\""
                + "\"https://rr2---sn-b.googlevideo.com/videoplayback?itag=18&x=2\"";
        String url = VideoFragmentProbe.extractVideoUrl(html);
        assertTrue(url.contains("itag=18"));
    }

    @Test
    public void returnsNullWhenPageHasNoVideoUrl() {
        assertNull(VideoFragmentProbe.extractVideoUrl("<html><body>consent page</body></html>"));
        assertNull(VideoFragmentProbe.extractVideoUrl(null));
        assertNull(VideoFragmentProbe.extractVideoUrl(
                "\"https://example.com/videoplayback?itag=18\""));
    }

    @Test
    public void videoOkRequires206Or200AndAtLeastOneMiB() {
        assertTrue(VideoFragmentProbe.videoOk(206, 1024 * 1024));
        assertTrue(VideoFragmentProbe.videoOk(206, 2 * 1024 * 1024));
        assertTrue(VideoFragmentProbe.videoOk(200, 2 * 1024 * 1024));
        assertTrue(VideoFragmentProbe.videoOk(200, 1024 * 1024));
        assertFalse(VideoFragmentProbe.videoOk(206, 4096));
        assertFalse(VideoFragmentProbe.videoOk(206, 1024 * 1024 - 1));
        assertFalse(VideoFragmentProbe.videoOk(200, 4096));
        assertFalse(VideoFragmentProbe.videoOk(403, 2 * 1024 * 1024));
        assertFalse(VideoFragmentProbe.videoOk(404, 2 * 1024 * 1024));
    }
}
