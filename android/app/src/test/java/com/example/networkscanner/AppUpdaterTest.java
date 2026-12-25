package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class AppUpdaterTest {
    @Test
    public void assetVersionParsesBuildNumber() {
        assertEquals(Integer.valueOf(96123), AppUpdater.assetVersion("vpn-scout-96123.apk"));
        assertEquals(Integer.valueOf(96), AppUpdater.assetVersion("vpn-scout-96.apk"));
        }

    @Test
    public void assetVersionRejectsOtherNames() {
        assertNull(AppUpdater.assetVersion("app-debug.apk"));
        assertNull(AppUpdater.assetVersion("vpn-scout-abc.apk"));
        assertNull(AppUpdater.assetVersion("vpn-scout-.apk"));
        assertNull(AppUpdater.assetVersion("VPN-SCOUT-1.apk"));
        assertNull(AppUpdater.assetVersion(null));
        }

    @Test
    public void pickAssetFindsUpdaterApk() {
        String json = "{\"assets\":["
                + "{\"name\":\"notes.txt\",\"browser_download_url\":\"https://example.com/notes.txt\"},"
                + "{\"name\":\"vpn-scout-96100.apk\",\"size\":17496053,\"browser_download_url\":\"https://example.com/vpn-scout-96100.apk\"}]}";
        String[] hit = AppUpdater.pickAsset(json);
        assertNotNull(hit);
        assertEquals("vpn-scout-96100.apk", hit[0]);
        assertEquals("https://example.com/vpn-scout-96100.apk", hit[1]);
        }

    @Test
    public void pickAssetFallsBackToDownloadUrl() {
        String json = "{\"assets\":[{\"browser_download_url\":\"https://example.com/dl/vpn-scout-96200.apk\"}]}";
        String[] hit = AppUpdater.pickAsset(json);
        assertNotNull(hit);
        assertEquals("vpn-scout-96200.apk", hit[0]);
        assertEquals("https://example.com/dl/vpn-scout-96200.apk", hit[1]);
        }

    @Test
    public void pickAssetPicksHighestVersion() {
        String olderFirst = "{\"assets\":["
                + "{\"name\":\"vpn-scout-96060.apk\",\"browser_download_url\":\"https://example.com/vpn-scout-96060.apk\"},"
                + "{\"name\":\"vpn-scout-96061.apk\",\"browser_download_url\":\"https://example.com/vpn-scout-96061.apk\"}]}";
        String[] hit = AppUpdater.pickAsset(olderFirst);
        assertNotNull(hit);
        assertEquals("vpn-scout-96061.apk", hit[0]);
        String newerFirst = "{\"assets\":["
                + "{\"name\":\"vpn-scout-96061.apk\",\"browser_download_url\":\"https://example.com/vpn-scout-96061.apk\"},"
                + "{\"name\":\"vpn-scout-96060.apk\",\"browser_download_url\":\"https://example.com/vpn-scout-96060.apk\"}]}";
        hit = AppUpdater.pickAsset(newerFirst);
        assertNotNull(hit);
        assertEquals("vpn-scout-96061.apk", hit[0]);
        }

    @Test
    public void pickAssetNullWhenAbsent() {
        assertNull(AppUpdater.pickAsset(null));
        assertNull(AppUpdater.pickAsset("{\"assets\":[]}"));
        assertNull(AppUpdater.pickAsset("{}"));
        assertNull(AppUpdater.pickAsset("{\"assets\":[{\"name\":\"app-debug.apk\",\"browser_download_url\":\"https://example.com/app-debug.apk\"}]}"));
        }
    }
