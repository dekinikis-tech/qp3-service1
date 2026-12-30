package com.example.networkscanner;
import android.app.*;
import android.os.*;
import android.content.*;
import android.net.*;
import android.view.*;
import android.widget.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import org.json.*;
import java.net.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.nio.charset.StandardCharsets;
import android.security.keystore.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import java.security.*;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
public class MainActivity extends Activity {
    private int selectedEmergencyProfile = - 1;
    static java.lang.ref.WeakReference < MainActivity > visibleActivity = new java.lang.ref.WeakReference < > (null);
    @Override protected void onResume() {
        super.onResume();
        visibleActivity = new java.lang.ref.WeakReference < > (this);
        if (tunnelDot != null) updateTunnelDot(VpnTunnelService.state, VpnTunnelService.active);
        }
    @Override protected void onPause() {
        if (visibleActivity.get() == this) visibleActivity.clear();
        if (tunnelPulse != null) {
            tunnelPulse.cancel();
            tunnelPulse = null;
            }
        if (tunnelDot != null) tunnelDot.setAlpha(1f);
        super.onPause();
        }
    final String[] [] DEFAULT_RESOURCES = {
        {
            "Igareck · мобильные", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt" }, {
            "Igareck · белые CIDR", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt" }, {
            "Igareck · Reality мобильные", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt" }, {
            "VLESS Parser · RU SNI", "https://raw.githubusercontent.com/coloramamoe/vless-parser/main/githubmirror/ru-sni-best-vless.txt" }, {
            "Grisha · Россия", "https://raw.githubusercontent.com/grisha-seleznev/free-vless-keys-russia/main/sub.txt" }, {
            "TelegaVPN · Codeberg", "https://codeberg.org/telegavpn/free-vpn-keys/raw/branch/main/sub/base64/for-russia.txt" }, {
            "TelegaVPN · весь список", "https://cdn.jsdelivr.net/gh/TelegaVPN/free-vpn-keys@main/sub/base64/all.txt" }, {
            "FreeVPNKeys · API Россия", "https://freevpnkeys.com/api/v1/keys?protocol=vless,trojan,ss&for_russia=1&sort=reputation&limit=300&format=plain" }, {
            "ShadowProxy66 · подписка", "https://kral.shadowproxy66.cc.cd" }, {
            "FreeVPNKeys · подписка Россия", "https://freevpnkeys.com/sub/for-russia" }, {
            "Endi Boost · общая", "https://raw.githubusercontent.com/MrEndi777709/Endi-Boost/main/endi-boost-all.txt" }, {
            "Igareck · GitLab мобильные", "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main/BLACK_VLESS_RUS_mobile.txt" }, {
            "Igareck · GitLab Reality", "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main/Vless-Reality-White-Lists-Rus-Mobile.txt" }, {
            "Au1rxx · общая подписка", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt" }, {
            "Igareck · SS и другие", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS+All_RUS.txt" }, {
            "VLESS Parser · белые", "https://raw.githubusercontent.com/coloramamoe/vless-parser/main/githubmirror/whitelist-vless.txt" }, {
            "RJSXRD · Bypass", "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt" }, {
            "Igareck · полный VLESS", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt" }, {
            "Barry-far · VLESS", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vless.txt" }, {
            "0xRadikal · общая", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt" }, {
            "Barry-far · Trojan", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/trojan.txt" }, {
            "Barry-far · Shadowsocks", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/ss.txt" }
        };
    final String[] CIDRS = {
        "https://raw.githubusercontent.com/ancored/ru-mobile-whitelist/release/ru-mobile-whitelist-ip.txt", "https://cdn.jsdelivr.net/gh/hxehex/russia-mobile-internet-whitelist/cidrwhitelist.txt", "https://raw.githubusercontent.com/escapingworm/russia-whitelist/refs/heads/main/ru-whitelist-cidr.txt", "https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geoip/release/text/whitelist.txt" };
    LinearLayout root, results;
    View tunnelDot;
    android.animation.ObjectAnimator tunnelPulse;
    final HashMap < String, TextView > serviceIndicators = new HashMap < > ();
    long indicatorLastStart = 0;
    int indicatorGeneration = 0;
    TextView status, counts, baseInfo, whitelistInfo, resultInfo, vpnInfo;
    EditText limit, timeout, repeats;
    Button start, stop, resume, speedAll, vpnStop, sortButton, emergency;
    android.content.SharedPreferences prefs;
    boolean fullScan = true;
    static volatile boolean cancelled = false, running = false;
    static volatile int ok = 0, tested = 0;
    static volatile String lastStatus = "";
    static volatile MainActivity scanOwner = null;
    Handler ui = new Handler(Looper.getMainLooper());
    final ArrayList < long[] > ranges = new ArrayList < > ();
    ArrayList < String > passed = new ArrayList < > ();
    int dp(float x) {
        return (int) (x * getResources().getDisplayMetrics().density + 0.5f);
        }
    GradientDrawable bg(int color, int radius, int border) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radius));
        if (border != 0) d.setStroke(dp(1), border);
        return d;
        }
    LinearLayout panel(int color, int pad) {
        LinearLayout p = new LinearLayout(this);
        p.setOrientation(1);
        p.setPadding(dp(pad), dp(pad), dp(pad), dp(pad));
        p.setBackground(bg(color, 20, 0));
        return p;
        }
    LinearLayout.LayoutParams space(int margin) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(- 1, - 2);
        p.topMargin = dp(margin);
        return p;
        }
    TextView label(LinearLayout p, String content, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(content);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setLineSpacing(dp(2), 1f);
        if (bold) t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        p.addView(t);
        return t;
        }
    Button action(String title, int color, int textColor) {
        Button b = new Button(this);
        b.setText(title);
        b.setTextSize(14);
        b.setAllCaps(false);
        b.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        b.setTextColor(textColor);
        b.setPadding(dp(14), 0, dp(14), 0);
        b.setMinHeight(dp(50));
        b.setBackground(bg(color, 14, 0));
        return b;
        }
    public void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("scanner", MODE_PRIVATE);
        if (!prefs.getBoolean("fast_start_088_migrated", false)) {
            prefs.edit().putBoolean("skip_tg_startup", true).putBoolean("fast_start_088_migrated", true).apply();
            }
        getWindow().setStatusBarColor(0xff0c101c);
        getWindow().setNavigationBarColor(0xff0c101c);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        root = new LinearLayout(this);
        root.setOrientation(1);
        root.setPadding(dp(20), dp(18), dp(20), dp(30));
        root.setBackgroundColor(0xff0c101c);
        scroll.addView(root);
        setContentView(scroll);
        if (!running) migrateBaseNames();
        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setOrientation(0);
        root.addView(header);
        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(1);
        header.addView(brand, new LinearLayout.LayoutParams(0, - 2, 1));
        label(brand, "VPN SCOUT", 24, 0xfff6f8ff, true);
        label(brand, "ДОСТУП И СЕТЬ", 10, 0xff8c9bc2, true);
        Button settings = action("⚙", 0xff222a3d, 0xffe1eaff);
        header.addView(settings, new LinearLayout.LayoutParams(dp(52), dp(48)));
        settings.setOnClickListener(v -> settings());
        LinearLayout vpnCard = panel(0xff202632, 16);
        root.addView(vpnCard, space(16));
        label(vpnCard, "СОЕДИНЕНИЕ", 11, 0xffaab7ca, true);
        LinearLayout tunnelRow = new LinearLayout(this);
        tunnelRow.setOrientation(LinearLayout.HORIZONTAL);
        tunnelRow.setGravity(Gravity.CENTER_VERTICAL);
        vpnCard.addView(tunnelRow, space(9));
        tunnelDot = new View(this);
        tunnelDot.setBackground(bg(0xff8d99a8, 9, 0));
        tunnelDot.setContentDescription("Состояние Scout: отключено");
        tunnelRow.addView(tunnelDot, new LinearLayout.LayoutParams(dp(10), dp(10)));
        vpnInfo = label(tunnelRow, "Отключено", 16, 0xffedf3ff, false);
        LinearLayout.LayoutParams vip = (LinearLayout.LayoutParams) vpnInfo.getLayoutParams();
        vip.leftMargin = dp(10);
        vpnInfo.setLayoutParams(vip);
        emergency = action("Подключить", 0xffb6c9e7, 0xff162238);
        vpnCard.addView(emergency, space(14));
        emergency.setOnClickListener(v -> requestEmergency());
        vpnStop = action("Отключить VPN", 0xff303c59, 0xffecf2ff);
        vpnCard.addView(vpnStop, space(8));
        vpnStop.setOnClickListener(v -> stopOwnVpn());
        TextView vnote = label(vpnCard, "Локальный режим · IP-адрес не скрывается", 11, 0xffa4b4c4, false);
        LinearLayout.LayoutParams vnp = (LinearLayout.LayoutParams) vnote.getLayoutParams();
        vnp.topMargin = dp(10);
        vnote.setLayoutParams(vnp);
        baseInfo = label(vpnCard, "", 11, 0xff9dd4c0, true);
        baseInfo.setVisibility(View.GONE);
        updateBase();
        TextView appsTitle = label(root, "ПРИЛОЖЕНИЯ", 11, 0xff9eacbd, true);
        LinearLayout.LayoutParams ap = (LinearLayout.LayoutParams) appsTitle.getLayoutParams();
        ap.topMargin = dp(22);
        appsTitle.setLayoutParams(ap);
        LinearLayout first = tileRow(root);
        appTile(first, "youtube", "YouTube", false);
        appTile(first, "discord", "Discord", false);
        LinearLayout second = tileRow(root);
        appTile(second, "telegram", "Telegram", true);
        appTile(second, "instagram", "Instagram", false);
        TextView hint = label(root, "Ползунки управляют только индикаторами. Подбор маршрутов при запуске — в настройках сервисов. Зелёный означает сетевой ответ, а не проверку видео или звонков.", 11, 0xff9ba9ba, false);
        LinearLayout.LayoutParams hp = (LinearLayout.LayoutParams) hint.getLayoutParams();
        hp.topMargin = dp(10);
        hint.setLayoutParams(hp);
        Button recheck = action("Обновить сетевые проверки", 0xff252f43, 0xffdbe7f6);
        root.addView(recheck, space(12));
        recheck.setOnClickListener(v -> startIndicators(true));
        Button telegramButton = action("✈  Настроить Telegram", 0xff2d4059, 0xffe2edff);
        root.addView(telegramButton, space(14));
        telegramButton.setOnClickListener(v -> requestTelegramBridge());
        Button options = action("⚙  Настройки сервисов", 0xff252f43, 0xffdbe7f6);
        root.addView(options, space(8));
        options.setOnClickListener(v -> serviceSettings());
        LinearLayout scanRoot = new LinearLayout(this);
        scanRoot.setOrientation(1);
        scanRoot.setVisibility(View.GONE);
        Button scanToggle = action("Сканер серверов  ▾", 0xff252f43, 0xffdbe7f6);
        root.addView(scanToggle, space(8));
        root.addView(scanRoot);
        scanToggle.setOnClickListener(v -> {
            boolean opening = scanRoot.getVisibility() != View.VISIBLE; scanRoot.setVisibility(opening ? View.VISIBLE : View.GONE); scanToggle.setText(opening ? "Сканер серверов  ▴" : "Сканер серверов  ▾"); });
        monitorVpn();
        TextView mode = label(scanRoot, "Найти серверы", 17, 0xfff4f7ff, true);
        LinearLayout.LayoutParams mp = (LinearLayout.LayoutParams) mode.getLayoutParams();
        mp.topMargin = dp(24);
        mode.setLayoutParams(mp);
        Button full = action("Начать сканирование", 0xff9cb4ff, 0xff111b38);
        scanRoot.addView(full, space(12));
        Button saved = action("Проверить мою базу", 0xff25314a, 0xffe9efff);
        scanRoot.addView(saved, space(9));
        resume = action("Продолжить проверку", 0xff344765, 0xffecf2ff);
        scanRoot.addView(resume, space(9));
        resume.setOnClickListener(v -> beginResume());
        updateResume();
        LinearLayout controls = new LinearLayout(this);
        controls.setOrientation(0);
        scanRoot.addView(controls, space(9));
        stop = action("■   Остановить", 0xff222a3a, 0xffc7d4ec);
        Button gist = action("↑   Gist", 0xff222a3a, 0xffc7d4ec);
        LinearLayout.LayoutParams left = new LinearLayout.LayoutParams(0, dp(48), 1);
        left.rightMargin = dp(5);
        controls.addView(stop, left);
        LinearLayout.LayoutParams right = new LinearLayout.LayoutParams(0, dp(48), 1);
        right.leftMargin = dp(5);
        controls.addView(gist, right);
        gist.setOnClickListener(v -> sendGist());
        LinearLayout progress = panel(0xff171e2e, 16);
        scanRoot.addView(progress, space(18));
        label(progress, "ПРОВЕРКА", 10, 0xff8b9dbf, true);
        status = label(progress, "Готов к работе", 14, 0xffeaf0ff, false);
        counts = label(progress, "Мобильная сеть · без Wi‑Fi и VPN", 12, 0xff9cb5f4, false);
        whitelistInfo = label(progress, "Белые списки IP: ещё не загружены", 12, 0xff91a7c9, false);
        TextView title = label(scanRoot, "Найденные серверы", 18, 0xfff4f7ff, true);
        LinearLayout.LayoutParams tp = (LinearLayout.LayoutParams) title.getLayoutParams();
        tp.topMargin = dp(24);
        title.setLayoutParams(tp);
        TextView note = label(scanRoot, "Публичные серверы · не для чувствительных данных", 12, 0xff8c9bb6, false);
        LinearLayout.LayoutParams np = (LinearLayout.LayoutParams) note.getLayoutParams();
        np.topMargin = dp(5);
        note.setLayoutParams(np);
        LinearLayout resultButtons = new LinearLayout(this);
        resultButtons.setOrientation(0);
        scanRoot.addView(resultButtons, space(12));
        Button copyAll = action("⧉  Копировать все", 0xff344765, 0xffecf2ff), clearResults = action("Очистить экран", 0xff222a3a, 0xffc7d4ec);
        LinearLayout.LayoutParams b1 = new LinearLayout.LayoutParams(0, dp(50), 1);
        b1.rightMargin = dp(5);
        resultButtons.addView(copyAll, b1);
        LinearLayout.LayoutParams b2 = new LinearLayout.LayoutParams(0, dp(50), 1);
        b2.leftMargin = dp(5);
        resultButtons.addView(clearResults, b2);
        speedAll = action("⇣    Проверить скорость всех", 0xff344765, 0xffecf2ff);
        scanRoot.addView(speedAll, space(9));
        speedAll.setOnClickListener(v -> toggleBulkSpeed());
        TextView speedNote = label(scanRoot, "До 600 КБ на сервер и служебный трафик", 12, 0xff8c9bb6, false);
        LinearLayout.LayoutParams snp = (LinearLayout.LayoutParams) speedNote.getLayoutParams();
        snp.topMargin = dp(5);
        speedNote.setLayoutParams(snp);
        LinearLayout sortRow = new LinearLayout(this);
        sortRow.setOrientation(0);
        scanRoot.addView(sortRow, space(9));
        sortButton = action("⇅  Скорость ↓", 0xff303c59, 0xffecf2ff);
        Button removeFailed = action("Удалить ошибки", 0xff303c59, 0xffecf2ff);
        LinearLayout.LayoutParams sr1 = new LinearLayout.LayoutParams(0, dp(50), 1);
        sr1.rightMargin = dp(5);
        sortRow.addView(sortButton, sr1);
        LinearLayout.LayoutParams sr2 = new LinearLayout.LayoutParams(0, dp(50), 1);
        sr2.leftMargin = dp(5);
        sortRow.addView(removeFailed, sr2);
        sortButton.setTextSize(12);
        removeFailed.setTextSize(12);
        sortSpeed = prefs.getBoolean("sort_speed", true);
        sortButton.setText(sortSpeed ? "⇅  Скорость ↓" : "⇅  Без сортировки");
        sortButton.setOnClickListener(v -> {
            sortSpeed = !sortSpeed; prefs.edit().putBoolean("sort_speed", sortSpeed).apply(); sortButton.setText(sortSpeed ? "⇅  Скорость ↓" : "⇅  Без сортировки"); refreshResults(); });
        removeFailed.setOnClickListener(v -> removeSpeedFailures());
        resultInfo = label(scanRoot, "", 12, 0xff91a7c9, false);
        Button resetFilters = action("Сбросить фильтры", 0xff25314a, 0xffe9efff);
        scanRoot.addView(resetFilters, space(8));
        resetFilters.setOnClickListener(v -> new AlertDialog.Builder(this).setTitle("Сбросить фильтры?").setMessage("Будут сброшены фильтры экрана, копирования и Gist. Сами профили не изменятся.").setNegativeButton("Отмена", null).setPositiveButton("Сбросить", (d, w) -> {
            prefs.edit().putBoolean("filter_insecure", false).putBoolean("filter_tls", false).putBoolean("filter_ru", false).putBoolean("filter_reality", false).apply(); refreshResults(); }).show());
        copyAll.setOnClickListener(v -> copyVisibleLinks());
        clearResults.setTextSize(12);
        clearResults.setOnClickListener(v -> new AlertDialog.Builder(this).setTitle("Очистить результаты на экране?").setMessage("Рабочая база, прогресс и Gist не будут удалены. Во время проверки новые результаты появятся снова.").setNegativeButton("Отмена", null).setPositiveButton("Очистить", (d, w) -> {
            rows.clear(); results.removeAllViews(); updateResultInfo(); }).show());
        results = new LinearLayout(this);
        results.setOrientation(1);
        scanRoot.addView(results);
        if (!running) showStored();
        else if (scanOwner != null && scanOwner != this) for (DisplayRow r : new ArrayList < > (scanOwner.rows.values())) if (r.delay >= 0) showResult(r.parsed, r.link, r.delay, r.white);
        full.setOnClickListener(v -> begin(true));
        saved.setOnClickListener(v -> begin(false));
        stop.setOnClickListener(v -> {
            journal("Запрошена остановка пользователем"); cancelled = true; lastStatus = "Останавливаю после текущего запроса…"; status.setText(lastStatus); });
        followBackgroundScan();
        }
    LinearLayout tileRow(LinearLayout parent) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        parent.addView(row, space(8));
        return row;
        }
    void appTile(LinearLayout row, String key, String name, boolean telegram) {
        LinearLayout card = panel(0xff202632, 14);
        card.setMinimumHeight(dp(126));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, - 2, 1);
        lp.rightMargin = dp(4);
        lp.leftMargin = dp(4);
        row.addView(card, lp);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        card.addView(top, new LinearLayout.LayoutParams(- 1, - 2));
        byte[] bytes = android.util.Base64.decode(AppLogos.get(key), android.util.Base64.DEFAULT);
        android.graphics.Bitmap bitmap = android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.length);
        ImageView logo = new ImageView(this);
        logo.setImageBitmap(bitmap);
        logo.setContentDescription(name);
        top.addView(logo, new LinearLayout.LayoutParams(dp(28), dp(28)));
        View gap = new View(this);
        top.addView(gap, new LinearLayout.LayoutParams(0, 1, 1));
        Switch toggle = new Switch(this);
        toggle.setShowText(false);
        toggle.setChecked(prefs.getBoolean("indicator_enabled_" + key, true));
        toggle.setContentDescription("Сетевая проверка " + name);
        android.content.res.ColorStateList thumb = new android.content.res.ColorStateList(new int[] [] {
            new int[] {
                android.R.attr.state_checked }, new int[] {
                }
            }, new int[] {
            0xffa9d5c0, 0xffadb7c5 });
        android.content.res.ColorStateList track = new android.content.res.ColorStateList(new int[] [] {
            new int[] {
                android.R.attr.state_checked }, new int[] {
                }
            }, new int[] {
            0xff4f8f73, 0xff596270 });
        toggle.setThumbTintList(thumb);
        toggle.setTrackTintList(track);
        top.addView(toggle);
        TextView title = label(card, name, 14, 0xffedf2fa, true);
        LinearLayout.LayoutParams tp = (LinearLayout.LayoutParams) title.getLayoutParams();
        tp.topMargin = dp(9);
        title.setLayoutParams(tp);
        TextView indicator = label(card, toggle.isChecked() ? "●  Не проверено" : "●  Проверка выкл.", 11, 0xff9ba9ba, false);
        indicator.setMaxLines(2);
        indicator.setTag(name);
        serviceIndicators.put(key, indicator);
        toggle.setOnCheckedChangeListener((button, on) -> {
            prefs.edit().putBoolean("indicator_enabled_" + key, on).apply(); setIndicator(key, on ? "Не проверено" : "Проверка выкл.", ServiceReachability.NEUTRAL); if (on && VpnTunnelService.active && "Экстренный режим включён".equals(VpnTunnelService.state)) {
                indicatorLastStart = 0; startIndicators(false); }
            });
        }
    void updateTunnelDot(String state, boolean active) {
        if (tunnelDot == null) return;
        boolean connected = active && (state.equals("Экстренный режим включён") || state.equals("VPN включён"));
        int color = connected ? 0xff80d4a6 : state.equals("Ошибка VPN") ? 0xffeb9090 : active ? 0xffe2be7a : 0xff8d99a8;
        tunnelDot.setBackground(bg(color, 9, 0));
        tunnelDot.setContentDescription("Состояние Scout: " + (connected ? "подключён" : state.equals("Ошибка VPN") ? "ошибка" : active ? "подключение" : "отключён"));
        if (tunnelPulse != null) {
            tunnelPulse.cancel();
            tunnelPulse = null;
            }
        tunnelDot.setAlpha(1f);
        if (connected && visibleActivity.get() == this && android.animation.ValueAnimator.areAnimatorsEnabled()) {
            tunnelPulse = android.animation.ObjectAnimator.ofFloat(tunnelDot, "alpha", 1f, 0.4f);
            tunnelPulse.setDuration(1100);
            tunnelPulse.setRepeatMode(android.animation.ValueAnimator.REVERSE);
            tunnelPulse.setRepeatCount(android.animation.ValueAnimator.INFINITE);
            tunnelPulse.start();
            }
        }
    TextView text(LinearLayout p, String s, int size, int color) {
        TextView t = label(p, s, size, color, false);
        t.setPadding(0, dp(8), 0, dp(8));
        return t;
        }
    EditText input(LinearLayout box, String label, String value, boolean numeric) {
        text(box, label, 14, 0xffb8c4d8);
        EditText e = new EditText(this);
        e.setSingleLine();
        e.setInputType(numeric ? 2 : 1);
        e.setText(value);
        e.setTextColor(Color.WHITE);
        box.addView(e);
        return e;
        }
    void msg(String s) {
        lastStatus = s;
        ScanService.progress(s, 0, 0, ok);
        ui.post(() -> status.setText(s));
        }
    int val(EditText e, int def, int min, int max) {
        try {
            return Math.max(min, Math.min(max, Integer.parseInt(e.getText().toString())));
            } catch (Exception x) {
            return def;
            }
        }
    void showStored() {
        for (String link : loadBase()) {
            try {
                Parsed p = parse(link);
                showResult(p, link, - 1, false);
                } catch (Exception ignored) {
                }
            }
        updateResultInfo();
        }
    void settings() {
        Dialog dialog = new Dialog(this);
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(1);
        shell.setBackgroundColor(0xff0c101c);
        shell.setPadding(dp(20), dp(14), dp(20), dp(14));
        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        shell.addView(head);
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(1);
        head.addView(titles, new LinearLayout.LayoutParams(0, - 2, 1));
        label(titles, "Настройки", 23, 0xfff4f7ff, true);
        label(titles, "ПРОВЕРКА И ПУБЛИКАЦИЯ", 10, 0xff91a5ce, true);
        Button close = action("✕", 0xff222a3d, 0xffe1eaff);
        head.addView(close, new LinearLayout.LayoutParams(dp(48), dp(48)));
        close.setOnClickListener(v -> dialog.dismiss());
        ScrollView sv = new ScrollView(this);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(- 1, 0, 1);
        scrollParams.topMargin = dp(16);
        shell.addView(sv, scrollParams);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(1);
        sv.addView(body);
        LinearLayout scan = panel(0xff171e2e, 16);
        body.addView(scan);
        label(scan, "СКАНИРОВАНИЕ", 12, 0xffa5baff, true);
        EditText l = field(scan, "Максимум серверов", prefs.getString("limit", "6000"), true);
        EditText t = field(scan, "Тайм-аут запроса, сек. (1–60)", prefs.getString("timeout", "10"), true);
        EditText r = field(scan, "Успешных HTTPS-проверок (1–5)", prefs.getString("repeat", "2"), true);
        EditText par = field(scan, "Одновременных проверок (1–100)", prefs.getString("parallel", "8"), true);
        label(scan, "Тайм-аут относится к подключениям и чтению отдельно. 1 секунда и высокая параллельность могут давать ложные ошибки. Для загрузки источников минимум 6 секунд.", 12, 0xffe2bc82, false);
        Switch confirm = toggle(scan, "Повторно подтвердить рабочие (через 5 сек.)", prefs.getBoolean("confirm_pass", false));
        Switch vpnDns = toggle(scan, "VPN: DNS через Xray (новый режим)", prefs.getBoolean("vpn_dns_xray", true));
        TextView dnsHint = label(scan, "Если сайты не открываются, выключите этот режим и переподключите VPN для сравнения.", 12, 0xff94a6c6, false);
        LinearLayout baseBox = panel(0xff171e2e, 16);
        body.addView(baseBox, space(14));
        label(baseBox, "РАБОЧАЯ БАЗА", 12, 0xffa5baff, true);
        Button clearBase = action("Очистить базу", 0xff303c59, 0xffecf2ff);
        baseBox.addView(clearBase, space(10));
        clearBase.setOnClickListener(v -> clearWorkingBase());
        LinearLayout resourceBox = panel(0xff171e2e, 16);
        body.addView(resourceBox, space(14));
        label(resourceBox, "ИСТОЧНИКИ", 12, 0xffa5baff, true);
        TextView resourceDesc = label(resourceBox, "Добавляйте, отключайте и удаляйте ссылки на подписки.", 12, 0xffaebbd1, false);
        LinearLayout.LayoutParams rdp = (LinearLayout.LayoutParams) resourceDesc.getLayoutParams();
        rdp.topMargin = dp(8);
        resourceDesc.setLayoutParams(rdp);
        Button resources = action("☷    Ресурсы", 0xff303c59, 0xffecf2ff);
        resourceBox.addView(resources, space(12));
        resources.setOnClickListener(v -> showResources());
        LinearLayout logBox = panel(0xff171e2e, 16);
        body.addView(logBox, space(14));
        label(logBox, "ДИАГНОСТИКА", 12, 0xffa5baff, true);
        TextView logDesc = label(logBox, "Ошибки, источники, сканирование и Gist. Без ключей и токенов.", 12, 0xffaebbd1, false);
        LinearLayout.LayoutParams ldp = (LinearLayout.LayoutParams) logDesc.getLayoutParams();
        ldp.topMargin = dp(8);
        logDesc.setLayoutParams(ldp);
        Button journalButton = action("☰    Открыть журнал", 0xff303c59, 0xffecf2ff);
        logBox.addView(journalButton, space(12));
        journalButton.setOnClickListener(v -> showJournal());
        Button vpnDiagnostics = action("⌁    Диагностика VPN", 0xff222d45, 0xffdbe6fa);
        logBox.addView(vpnDiagnostics, space(8));
        vpnDiagnostics.setOnClickListener(v -> {
            VpnTunnelService service = VpnTunnelService.current; if (service == null || !VpnTunnelService.active) {
                Toast.makeText(this, "Сначала включите VPN", Toast.LENGTH_SHORT).show(); return; }
            new Thread(() -> {
                String data = service.diagnose(); ui.post(() -> {
                    if (!isFinishing() && !isDestroyed()) new AlertDialog.Builder(this).setTitle("Диагностика VPN").setMessage(data + "\n\nПопробуйте открыть сайт, затем снова нажмите диагностику и отправьте журнал. Счётчики не доказывают доступность интернета.").setPositiveButton("Понятно", null).show(); }); }).start(); });
        LinearLayout filters = panel(0xff171e2e, 16);
        body.addView(filters, space(14));
        label(filters, "ФИЛЬТРЫ РЕЗУЛЬТАТОВ", 12, 0xffa5baff, true);
        TextView ft = label(filters, "Действуют на экран, копирование и отправку в Gist. Рабочая база не удаляется.", 12, 0xffaebbd1, false);
        LinearLayout.LayoutParams ftp = (LinearLayout.LayoutParams) ft.getLayoutParams();
        ftp.topMargin = dp(8);
        ft.setLayoutParams(ftp);
        Switch insecure = toggle(filters, "Исключить незащищённые", prefs.getBoolean("filter_insecure", false));
        Switch tls = toggle(filters, "Исключить обычный TLS / SS", prefs.getBoolean("filter_tls", false));
        Switch russian = toggle(filters, "Исключить Россию по флагу", prefs.getBoolean("filter_ru", false));
        Switch reality = toggle(filters, "Исключить некорректные ключи Reality", prefs.getBoolean("filter_reality", false));
        TextView warn = label(filters, "Страна по имени может быть неточной. TLS/SS — не означает небезопасно. При включении нескольких фильтров они действуют совместно.", 12, 0xff94a6c6, false);
        LinearLayout.LayoutParams wp = (LinearLayout.LayoutParams) warn.getLayoutParams();
        wp.topMargin = dp(12);
        warn.setLayoutParams(wp);
        LinearLayout gistBox = panel(0xff171e2e, 16);
        body.addView(gistBox, space(14));
        label(gistBox, "GITHUB GIST", 12, 0xffa5baff, true);
        EditText id = field(gistBox, "ID существующего Gist", prefs.getString("gistid", ""), false);
        EditText tok = field(gistBox, "Токен GitHub · пусто — оставить прежний", "", false);
        tok.setInputType(129);
        TextView tip = label(gistBox, "Токен шифруется на устройстве. Ссылки в Gist дают доступ к серверам.", 12, 0xffaebbd1, false);
        LinearLayout.LayoutParams tipP = (LinearLayout.LayoutParams) tip.getLayoutParams();
        tipP.topMargin = dp(14);
        tip.setLayoutParams(tipP);
        Button remove = action("Удалить сохранённый токен", 0xff303c59, 0xffecf2ff);
        gistBox.addView(remove, space(12));
        remove.setOnClickListener(v -> new AlertDialog.Builder(this).setMessage("Удалить сохранённый токен GitHub?").setNegativeButton("Отмена", null).setPositiveButton("Удалить", (d, w) -> {
            prefs.edit().remove("token").apply(); Toast.makeText(this, "Токен удалён", Toast.LENGTH_SHORT).show(); }).show());
        LinearLayout updateBox = panel(0xff171e2e, 16);
        body.addView(updateBox, space(14));
        label(updateBox, "ОБНОВЛЕНИЕ ПРИЛОЖЕНИЯ", 12, 0xffa5baff, true);
        TextView updateStatus = label(updateBox, "Текущая сборка: " + BuildConfig.VERSION_CODE + ".", 12, 0xffaebbd1, false);
        LinearLayout.LayoutParams usp = (LinearLayout.LayoutParams) updateStatus.getLayoutParams();
        usp.topMargin = dp(8);
        updateStatus.setLayoutParams(usp);
        Button update = action("Обновить приложение", 0xff303c59, 0xffecf2ff);
        updateBox.addView(update, space(10));
        label(updateBox, "Совет: апдейтер качает напрямую с GitHub (не через туннель), быстрее всего — по Wi-Fi при выключенном VPN.", 12, 0xff94a6c6, false);
        update.setOnClickListener(v -> {
            if (!AppUpdater.canInstall(this)) {
                AppUpdater.requestInstallPermission(this);
                updateStatus.setText("Разрешите установку из этого приложения в системных настройках, вернитесь сюда и нажмите кнопку ещё раз.");
                return;
                }
            update.setEnabled(false);
            AppUpdater.checkAndUpdate(this, true, new AppUpdater.Callback() {
                public void onStatus(String text) { updateStatus.setText(text); }
                public void onFinished() { update.setEnabled(true); }
                });
            });
        AppUpdater.checkAndUpdate(this, false, new AppUpdater.Callback() {
            public void onStatus(String text) { updateStatus.setText(text); }
            public void onFinished() { }
            });
        TextView geo = label(body, "Страна определяется через ipwho.is. Названия и IP могут не совпадать со страной выхода.", 12, 0xff96a7c5, false);
        LinearLayout.LayoutParams gp = (LinearLayout.LayoutParams) geo.getLayoutParams();
        gp.setMargins(dp(4), dp(16), dp(4), dp(16));
        geo.setLayoutParams(gp);
        Button save = action("Сохранить настройки", 0xff9cb4ff, 0xff111b38);
        shell.addView(save, space(12));
        save.setOnClickListener(v -> {
            try {
                int lv = requiredNum(l, 1, 20000), tv = requiredNum(t, 1, 60), rv = requiredNum(r, 1, 5), pv = requiredNum(par, 1, 100); String value = id.getText().toString().trim(); if (value.contains("/")) value = value.substring(value.lastIndexOf('/') + 1); if (!value.isEmpty() && !value.matches("[0-9a-fA-F]{16,64}")) throw new Exception("Проверьте ID Gist"); String token = tok.getText().toString().trim(); if (!token.isEmpty()) storeToken(token); prefs.edit().putString("limit", "" + lv).putString("timeout", "" + tv).putString("repeat", "" + rv).putString("parallel", "" + pv).putBoolean("confirm_pass", confirm.isChecked()).putBoolean("vpn_dns_xray", vpnDns.isChecked()).putString("gistid", value).putBoolean("filter_insecure", insecure.isChecked()).putBoolean("filter_tls", tls.isChecked()).putBoolean("filter_ru", russian.isChecked()).putBoolean("filter_reality", reality.isChecked()).apply(); refreshResults(); dialog.dismiss(); Toast.makeText(this, "Настройки сохранены", Toast.LENGTH_SHORT).show(); } catch (Exception e) {
                Toast.makeText(this, "Проверьте значения и указанные диапазоны", Toast.LENGTH_LONG).show(); }
            });
        dialog.setContentView(shell);
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
            dialog.getWindow().setLayout(- 1, - 1);
            }
        dialog.show();
        dialog.getWindow().setLayout(- 1, - 1);
        }
    static class Resource {
        String name, url;
        boolean enabled;
        Resource(String n, String u, boolean e) {
            name = n;
            url = u;
            enabled = e;
            }
        }
    ArrayList < Resource > defaultResources() {
        ArrayList < Resource > a = new ArrayList < > ();
        for (String[] e : DEFAULT_RESOURCES) a.add(new Resource(e[ 0], e[ 1], true));
        return a;
        }
    ArrayList < Resource > getResourcesList() {
        String json = prefs.getString("resources_v1", null);
        if (json == null) return defaultResources();
        ArrayList < Resource > a = new ArrayList < > ();
        try {
            JSONArray arr = new JSONArray(json);
            for (int i = 0; i < arr.length(); i ++) {
                JSONObject o = arr.getJSONObject(i);
                String n = o.optString("name", "Источник"), u = o.optString("url", "");
                if (!u.isEmpty()) a.add(new Resource(n, u, o.optBoolean("enabled", true)));
                }
            } catch (Exception e) {
            journal("Ресурсы: ошибка чтения настроек, использованы стандартные");
            return defaultResources();
            }
        return a;
        }
    void storeResources(List < Resource > list) {
        JSONArray a = new JSONArray();
        for (Resource r : list) try {
            a.put(new JSONObject().put("name", r.name).put("url", r.url).put("enabled", r.enabled));
            } catch (Exception ignored) {
            }
        prefs.edit().putString("resources_v1", a.toString()).apply();
        }
    ArrayList < Resource > enabledResources() {
        ArrayList < Resource > list = new ArrayList < > ();
        for (Resource r : getResourcesList()) if (r.enabled) list.add(r);
        return list;
        }
    static class SourceMetrics {
        double tested, passed, downloads, downloadOk;
        long observed;
        int addTest, addPass;
        boolean attempted, downloadSuccess;
        }
    static class SourceBatch {
        Resource source;
        ArrayList < String > links = new ArrayList < > ();
        int found;
        String failure = "";
        }
    SourceMetrics readSourceMetrics(Resource source) {
        SourceMetrics m = new SourceMetrics();
        try {
            JSONObject j = new JSONObject(prefs.getString(resourceKey(source.url) + "_quality", "{}"));
            m.tested = j.optDouble("tested", 0);
            m.passed = j.optDouble("passed", 0);
            m.downloads = j.optDouble("downloads", 0);
            m.downloadOk = j.optDouble("downloadOk", 0);
            m.observed = j.optLong("observed", 0);
            } catch (Exception ignored) {
            }
        return m;
        }
    double qualityScore(SourceMetrics m, long now) {
        double age = m.observed <= 0 ? 60 : Math.max(0, Math.min(60, (now - m.observed) / 86400000.0));
        double decay = Math.pow(.5, age / 7.0);
        double tests = Math.min(100, m.tested) * decay, wins = tests * (m.tested > 0 ? Math.min(1, m.passed / m.tested) : 0);
        double rate = (wins + 1) / (tests + 10);
        double explore = .11 / Math.sqrt(1 + tests / 8);
        double reliability = (m.downloadOk + 2) / (m.downloads + 3);
        return rate + explore + .05 * reliability;
        }
    void saveSourceMetrics(Map < String, SourceMetrics > all) {
        android.content.SharedPreferences.Editor e = prefs.edit();
        long now = System.currentTimeMillis();
        for (Map.Entry < String, SourceMetrics > en : all.entrySet()) {
            SourceMetrics m = en.getValue();
            if (!m.attempted && m.addTest == 0) continue;
            try {
                double age = m.observed <= 0 ? 60 : Math.max(0, Math.min(60, (now - m.observed) / 86400000.0));
                double decay = Math.pow(.5, age / 7.0);
                double tests = Math.min(100, m.tested) * decay;
                double wins = tests * (m.tested > 0 ? Math.min(1, m.passed / m.tested) : 0);
                double downloads = Math.min(20, m.downloads) * decay;
                double good = downloads * (m.downloads > 0 ? Math.min(1, m.downloadOk / m.downloads) : 0);
                JSONObject j = new JSONObject().put("tested", tests + m.addTest).put("passed", wins + m.addPass).put("downloads", downloads + (m.attempted ? 1 : 0)).put("downloadOk", good + (m.downloadSuccess ? 1 : 0)).put("observed", now);
                e.putString(en.getKey() + "_quality", j.toString());
                } catch (Exception ignored) {
                }
            }
        e.apply();
        }
    SourceBatch fetchSource(Resource resource, int ms) {
        SourceBatch b = new SourceBatch();
        b.source = resource;
        try {
            String text = readUrl(resource.url, ms);
            if (!text.contains("vless://") && !text.contains("trojan://") && !text.contains("ss://")) {
                String d = decode(text);
                if (d.length() > 0) text = d;
                }
            HashSet < String > local = new HashSet < > ();
            for (String line : text.split("\\R")) {
                if (Thread.currentThread().isInterrupted() || cancelled) break;
                String l = line.trim();
                if (l.startsWith("vless://") || l.startsWith("trojan://") || l.startsWith("ss://")) {
                    b.found ++;
                    String key = l.split("#", 2) [ 0];
                    if (local.add(key) && b.links.size() < 20000) b.links.add(l);
                    } else if (l.length() >= 16) {
                    // Mixed feeds: plain lines plus whole-line base64 blobs. The
                    // whole-text decode above is skipped when any plain scheme is
                    // present, so decode blob lines individually; decoded garbage
                    // without a known scheme is ignored.
                    String d = decode(l);
                    if (d.contains("vless://") || d.contains("trojan://") || d.contains("ss://")) for (String dl : d.split("\\R")) {
                        String t = dl.trim();
                        if (t.startsWith("vless://") || t.startsWith("trojan://") || t.startsWith("ss://")) {
                            b.found ++;
                            String key = t.split("#", 2) [ 0];
                            if (local.add(key) && b.links.size() < 20000) b.links.add(t);
                            }
                        }
                    }
                }
            } catch (Exception e) {
            b.failure = safeError(e);
            }
        return b;
        }
    String resourceKey(String url) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(url.getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder("resource_");
            for (byte v : digest) b.append(String.format(Locale.ROOT, "%02x", v & 255));
            return b.toString();
            } catch (Exception e) {
            return "resource_error";
            }
        }
    void sourceStatus(String url, String status) {
        prefs.edit().putString(resourceKey(url), new java.text.SimpleDateFormat("dd.MM HH:mm", Locale.getDefault()).format(new Date()) + " · " + status).apply();
        }
    void followBackgroundScan() {
        if (!running || scanOwner == this) return;
        final MainActivity owner = scanOwner;
        status.setText("Проверка продолжается в фоне…");
        ui.postDelayed(new Runnable() {
            public void run() {
                if (isFinishing() || isDestroyed()) return; if (running) {
                    status.setText(lastStatus.isEmpty() ? "Проверка продолжается в фоне…" : lastStatus); counts.setText("Проверено: " + tested + " · Прошли проверку: " + ok); ui.postDelayed(this, 1200); } else {
                    status.setText(lastStatus.isEmpty() ? "Проверка завершена" : lastStatus); rows.clear(); results.removeAllViews(); if (owner != null) for (DisplayRow r : new ArrayList < > (owner.rows.values())) if (r.delay >= 0) showResult(r.parsed, r.link, r.delay, r.white); updateResultInfo(); updateResume(); }
                }
            }, 1200);
        }
    void showResources() {
        Dialog dialog = new Dialog(this);
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(1);
        shell.setPadding(dp(20), dp(18), dp(20), dp(16));
        shell.setBackgroundColor(0xff0c101c);
        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        shell.addView(header);
        TextView title = label(header, "Ресурсы", 23, 0xfff5f7ff, true);
        header.removeView(title);
        header.addView(title, new LinearLayout.LayoutParams(0, - 2, 1));
        Button close = action("✕", 0xff222a3d, 0xffe1eaff);
        header.addView(close, new LinearLayout.LayoutParams(dp(48), dp(48)));
        close.setOnClickListener(v -> dialog.dismiss());
        TextView desc = label(shell, "Очередь автоматически учитывает результаты предыдущих проверок. Изменения действуют при новом проходе; продолжение сохраняет прежний список.", 12, 0xffaebbd1, false);
        LinearLayout.LayoutParams hp = (LinearLayout.LayoutParams) desc.getLayoutParams();
        hp.setMargins(0, dp(8), 0, dp(12));
        desc.setLayoutParams(hp);
        ScrollView scroll = new ScrollView(this);
        shell.addView(scroll, new LinearLayout.LayoutParams(- 1, 0, 1));
        LinearLayout entries = new LinearLayout(this);
        entries.setOrientation(1);
        scroll.addView(entries);
        ArrayList < Resource > items = getResourcesList();
        Runnable redraw = new Runnable() {
            public void run() {
                entries.removeAllViews();
                if (items.isEmpty()) label(entries, "Источников нет — добавьте ссылку ниже.", 14, 0xffbbc8dd, false);
                int active = 0;
                for (Resource item : items) {
                    if (item.enabled) active ++;
                    final int number = active;
                    LinearLayout card = panel(0xff171e2e, 14);
                    entries.addView(card, space(9));
                    LinearLayout row = new LinearLayout(MainActivity.this);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    card.addView(row);
                    Switch toggle = new Switch(MainActivity.this);
                    toggle.setText((item.enabled ? "#" + number + "  " : "○  ") + item.name);
                    toggle.setTextColor(0xffedf3ff);
                    toggle.setTextSize(14);
                    toggle.setChecked(item.enabled);
                    row.addView(toggle, new LinearLayout.LayoutParams(0, - 2, 1));
                    toggle.setOnCheckedChangeListener((v, on) -> {
                        item.enabled = on; storeResources(items); run(); });
                    Button del = action("✕", 0xff303c59, 0xffe4ebff);
                    LinearLayout.LayoutParams delp = new LinearLayout.LayoutParams(dp(48), dp(48));
                    delp.leftMargin = dp(8);
                    row.addView(del, delp);
                    del.setOnClickListener(v -> new AlertDialog.Builder(MainActivity.this).setTitle("Удалить источник?").setMessage(item.name).setNegativeButton("Отмена", null).setPositiveButton("Удалить", (d, w) -> {
                        items.remove(item); storeResources(items); run(); }).show());
                    SourceMetrics quality = readSourceMetrics(item);
                    String history = quality.tested > 0 ? String.format(Locale.ROOT, "\nСтатистика очереди (с весом давности): %.1f успешно / %.1f проверено", quality.passed, quality.tested) : "\nСтатистики успешных проверок пока нет";
                    TextView state = label(card, prefs.getString(resourceKey(item.url), "Пока не проверялся") + history, 12, 0xffa7bee6, false);
                    LinearLayout.LayoutParams stateP = (LinearLayout.LayoutParams) state.getLayoutParams();
                    stateP.topMargin = dp(8);
                    state.setLayoutParams(stateP);
                    TextView url = label(card, item.url, 11, 0xff94a9cc, false);
                    url.setTextIsSelectable(true);
                    LinearLayout.LayoutParams up = (LinearLayout.LayoutParams) url.getLayoutParams();
                    up.topMargin = dp(8);
                    url.setLayoutParams(up);
                    }
                }
            };
        redraw.run();
        TextView credit = label(shell, "Источники TelegaVPN: vpnkeys.me / freevpnkeys.com · github.com/TelegaVPN/free-vpn-keys. Списки IP находятся отдельно и здесь не меняются.", 11, 0xff94a6c6, false);
        LinearLayout.LayoutParams cp = (LinearLayout.LayoutParams) credit.getLayoutParams();
        cp.setMargins(dp(3), dp(16), dp(3), dp(8));
        credit.setLayoutParams(cp);
        Button add = action("＋    Добавить источник", 0xff9cb4ff, 0xff111b38);
        shell.addView(add, space(12));
        add.setOnClickListener(v -> {
            LinearLayout box = panel(0xff171e2e, 16); EditText name = field(box, "Название", "", false); EditText url = field(box, "HTTPS-ссылка на список конфигураций", "", false); url.setInputType(17); new AlertDialog.Builder(this).setTitle("Добавить ресурс").setView(box).setNegativeButton("Отмена", null).setPositiveButton("Добавить", (d, w) -> {
                String n = name.getText().toString().trim(), u = url.getText().toString().trim(); try {
                    Uri uri = Uri.parse(u); if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || u.length() > 4096 || u.contains("\n") || u.contains("\r")) throw new Exception(); for (Resource old : items) if (old.url.equals(u)) {
                        Toast.makeText(this, "Источник уже есть", Toast.LENGTH_SHORT).show(); return; }
                    if (n.isEmpty()) n = uri.getHost(); if (n.length() > 80) n = n.substring(0, 80); items.add(new Resource(n, u, true)); storeResources(items); redraw.run(); } catch (Exception e) {
                    Toast.makeText(this, "Нужна корректная HTTPS-ссылка", Toast.LENGTH_LONG).show(); }
                }).show(); });
        Button restore = action("Восстановить стандартные", 0xff222a3a, 0xffc7d4ec);
        shell.addView(restore, space(9));
        restore.setOnClickListener(v -> new AlertDialog.Builder(this).setTitle("Восстановить список?").setMessage("Текущий список ресурсов, включая добавленные вручную, будет заменён стандартным.").setNegativeButton("Отмена", null).setPositiveButton("Восстановить", (d, w) -> {
            items.clear(); items.addAll(defaultResources()); storeResources(items); redraw.run(); }).show());
        dialog.setContentView(shell);
        dialog.show();
        dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
        dialog.getWindow().setLayout(- 1, - 1);
        }
    static final Object journalLock = new Object();
    String readJournal() {
        synchronized (journalLock) {
            try(BufferedReader r = new BufferedReader(new InputStreamReader(openFileInput("journal.txt"), StandardCharsets.UTF_8))) {
                StringBuilder out = new StringBuilder();
                String line;
                while ((line = r.readLine()) != null) out.append(line).append('\n');
                return out.toString();
                } catch (Exception e) {
                return "";
                }
            }
        }
    void journal(String message) {
        synchronized (journalLock) {
            try {
                String previous = readJournal();
                String now = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT).format(new Date());
                String entry = now + "  " + message.replace('\n', ' ').replace('\r', ' ') + "\n";
                String combined = previous + entry;
                while (combined.length() > 120000) {
                    int end = combined.indexOf('\n');
                    if (end < 0) {
                        combined = "";
                        break;
                        }
                    combined = combined.substring(end + 1);
                    }
                File temp = new File(getFilesDir(), "journal.tmp");
                try(FileOutputStream out = new FileOutputStream(temp)) {
                    out.write(combined.getBytes(StandardCharsets.UTF_8));
                    }
                temp.renameTo(new File(getFilesDir(), "journal.txt"));
                } catch (Exception ignored) {
                }
            }
        }
    String safeError(Throwable e) {
        if (e instanceof java.net.SocketTimeoutException) return "тайм-аут";
        if (e instanceof java.net.UnknownHostException) return "ошибка DNS";
        if (e instanceof javax.net.ssl.SSLException) return "ошибка TLS";
        if (e instanceof java.net.ConnectException) return "ошибка соединения";
        if (e instanceof InterruptedException) return "прервано";
        String m = e.getMessage();
        if (m != null && m.matches("HTTP [0-9]{3}")) return m;
        if (m != null && m.matches("GitHub: HTTP/1\\.[01] [0-9]{3}.*")) {
            java.util.regex.Matcher z = java.util.regex.Pattern.compile("HTTP/1\\.[01] ([0-9]{3})").matcher(m);
            if (z.find()) return "HTTP " + z.group(1);
            }
        return "ошибка " + e.getClass().getSimpleName();
        }
    String sourceName(String url) {
        try {
            Uri u = Uri.parse(url);
            String host = u.getHost(), path = u.getPath();
            if (host == null) return "источник";
            String name = path == null ? "" : path.substring(path.lastIndexOf('/') + 1);
            return host + "/" + name;
            } catch (Exception e) {
            return "источник";
            }
        }
    void showJournal() {
        Dialog d = new Dialog(this);
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(1);
        shell.setPadding(dp(20), dp(18), dp(20), dp(16));
        shell.setBackgroundColor(0xff0c101c);
        LinearLayout top = new LinearLayout(this);
        top.setGravity(Gravity.CENTER_VERTICAL);
        shell.addView(top);
        TextView title = label(top, "Журнал", 23, 0xfff5f7ff, true);
        top.removeView(title);
        top.addView(title, new LinearLayout.LayoutParams(0, - 2, 1));
        Button close = action("✕", 0xff222a3d, 0xffe1eaff);
        top.addView(close, new LinearLayout.LayoutParams(dp(48), dp(48)));
        close.setOnClickListener(v -> d.dismiss());
        TextView hint = label(shell, "Локально на телефоне · без ключей, ссылок и токенов", 12, 0xff96a7c5, false);
        LinearLayout.LayoutParams hp = (LinearLayout.LayoutParams) hint.getLayoutParams();
        hp.setMargins(0, dp(10), 0, dp(10));
        hint.setLayoutParams(hp);
        ScrollView scroll = new ScrollView(this);
        shell.addView(scroll, new LinearLayout.LayoutParams(- 1, 0, 1));
        TextView content = new TextView(this);
        content.setTextColor(0xffd6e2f7);
        content.setTextSize(12);
        content.setTypeface(Typeface.MONOSPACE);
        content.setTextIsSelectable(true);
        content.setPadding(dp(14), dp(14), dp(14), dp(14));
        content.setBackground(bg(0xff171e2e, 16, 0));
        String history = readJournal();
        content.setText(history.isEmpty() ? "Журнал пока пуст." : history);
        scroll.addView(content);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(0);
        LinearLayout.LayoutParams rp = space(12);
        shell.addView(row, rp);
        Button copy = action("Копировать", 0xff303c59, 0xffecf2ff), share = action("Поделиться", 0xff9cb4ff, 0xff111b38);
        LinearLayout.LayoutParams one = new LinearLayout.LayoutParams(0, dp(50), 1);
        one.rightMargin = dp(5);
        row.addView(copy, one);
        LinearLayout.LayoutParams two = new LinearLayout.LayoutParams(0, dp(50), 1);
        two.leftMargin = dp(5);
        row.addView(share, two);
        copy.setOnClickListener(v -> {
            String log = readJournal(); if (log.isEmpty()) {
                Toast.makeText(this, "Журнал пуст", Toast.LENGTH_SHORT).show(); return; }
            ((android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("Журнал VPN Scout", log)); Toast.makeText(this, "Журнал скопирован", Toast.LENGTH_SHORT).show(); });
        share.setOnClickListener(v -> {
            String log = readJournal(); if (log.isEmpty()) {
                Toast.makeText(this, "Журнал пуст", Toast.LENGTH_SHORT).show(); return; }
            Intent send = new Intent(Intent.ACTION_SEND); send.setType("text/plain"); send.putExtra(Intent.EXTRA_TEXT, log); startActivity(Intent.createChooser(send, "Отправить журнал")); });
        Button clear = action("Очистить журнал", 0xff222a3a, 0xffc7d4ec);
        shell.addView(clear, space(9));
        clear.setOnClickListener(v -> new AlertDialog.Builder(this).setMessage("Очистить журнал? Рабочая база не изменится.").setNegativeButton("Отмена", null).setPositiveButton("Очистить", (a, b) -> {
            synchronized (journalLock) {
                new File(getFilesDir(), "journal.txt").delete(); }
            content.setText("Журнал очищен."); }).show());
        d.setContentView(shell);
        d.show();
        d.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
        d.getWindow().setLayout(- 1, - 1);
        scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
        }
    EditText field(LinearLayout parent, String title, String value, boolean numeric) {
        TextView t = label(parent, title, 13, 0xffb7c5df, false);
        LinearLayout.LayoutParams tp = (LinearLayout.LayoutParams) t.getLayoutParams();
        tp.topMargin = dp(15);
        t.setLayoutParams(tp);
        EditText e = new EditText(this);
        e.setSingleLine(true);
        e.setTextSize(15);
        e.setTextColor(0xfff3f6ff);
        e.setHintTextColor(0xff7c8ba7);
        e.setPadding(dp(14), 0, dp(14), 0);
        e.setBackground(bg(0xff242e43, 12, 0xff36435f));
        e.setInputType(numeric ? 2 : 1);
        e.setText(value);
        LinearLayout.LayoutParams ep = new LinearLayout.LayoutParams(- 1, dp(48));
        ep.topMargin = dp(7);
        parent.addView(e, ep);
        return e;
        }
    Switch toggle(LinearLayout box, String title, boolean checked) {
        Switch sw = new Switch(this);
        sw.setText(title);
        sw.setTextSize(14);
        sw.setTextColor(0xffe7edfa);
        sw.setPadding(0, dp(14), 0, dp(4));
        sw.setChecked(checked);
        box.addView(sw, new LinearLayout.LayoutParams(- 1, - 2));
        return sw;
        }
    int requiredNum(EditText e, int min, int max) throws Exception {
        int n = Integer.parseInt(e.getText().toString());
        if (n < min || n > max) throw new Exception();
        return n;
        }
    int prefNum(String key, int def, int min, int max) {
        try {
            return Math.max(min, Math.min(max, Integer.parseInt(prefs.getString(key, "" + def))));
            } catch (Exception e) {
            return def;
            }
        }
    boolean networkGood() {
        if (VpnTunnelService.active || vpnRequestPending) return false;
        ConnectivityManager c = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        Network n = c.getActiveNetwork();
        NetworkCapabilities a = n == null ? null : c.getNetworkCapabilities(n);
        return a != null && a.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) && !a.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        }
    File checkpointFile() {
        return new File(getFilesDir(), "scan_checkpoint.json");
        }
    void updateResume() {
        if (resume != null) {
            resume.setEnabled(!running && checkpointFile().exists());
            resume.setAlpha(resume.isEnabled() ? 1f : 0.4f);
            }
        }
    void begin(boolean full) {
        if (running) return;
        if (checkpointFile().exists()) {
            new AlertDialog.Builder(this).setTitle("Начать новый проход?").setMessage("Незавершённый проход будет заменён. Чтобы сохранить прогресс, нажмите «Продолжить проверку».").setNegativeButton("Отмена", null).setPositiveButton("Начать новый", (d, w) -> startScan(full, false)).show();
            } else startScan(full, false);
        }
    void beginResume() {
        if (!checkpointFile().exists()) {
            Toast.makeText(this, "Нет остановленного прохода", Toast.LENGTH_SHORT).show();
            return;
            }
        startScan(true, true);
        }
    void startScan(boolean full, boolean resumeScan) {
        if (speedRunning) {
            Toast.makeText(this, "Сначала остановите проверку скорости", Toast.LENGTH_LONG).show();
            return;
            }
        if (running) {
            Toast.makeText(this, "Проверка уже выполняется", Toast.LENGTH_SHORT).show();
            return;
            }
        if (!networkGood()) {
            journal("Запуск отклонён: требуется мобильная сеть без VPN");
            new AlertDialog.Builder(this).setTitle("Нужна мобильная сеть без VPN").setMessage("Отключите VPN и Wi-Fi и включите мобильные данные.").setPositiveButton("Понятно", null).show();
            return;
            }
        if (!resumeScan && full && enabledResources().isEmpty()) {
            Toast.makeText(this, "Включите хотя бы один источник в разделе «Ресурсы»", Toast.LENGTH_LONG).show();
            return;
            }
        if (!resumeScan && !full && loadBase().isEmpty()) {
            Toast.makeText(this, "Рабочая база пуста. Сначала запустите общее сканирование.", Toast.LENGTH_LONG).show();
            return;
            }
        if (!resumeScan) checkpointFile().delete();
        seedGroupCounts();
        final int max = full ? prefNum("limit", 6000, 1, 20000) : 20000, ms = prefNum("timeout", 10, 1, 60) * 1000, repeat = prefNum("repeat", 2, 1, 5);
        cancelled = false;
        running = true;
        scanOwner = this;
        tested = 0;
        ok = 0;
        passed.clear();
        if (resumeScan) {
            Iterator < DisplayRow > it = rows.values().iterator();
            while (it.hasNext()) if (it.next().delay < 0) it.remove();
            refreshResults();
            } else {
            rows.clear();
            results.removeAllViews();
            updateResultInfo();
            }
        updateResume();
        final int parallel = prefNum("parallel", 8, 1, 100);
        journal("VPN Scout 0.34 · " + (resumeScan ? "продолжение" : full ? "общее сканирование" : "проверка базы") + " · лимит " + max + " · тайм-аут " + (ms / 1000) + "с · HTTPS раундов " + repeat + " · параллельно " + parallel + " · подтверждение " + (prefs.getBoolean("confirm_pass", false) ? "вкл" : "выкл"));
        try {
            startForegroundService(new Intent(this, ScanService.class));
            } catch (Exception e) {
            journal("Фоновый сервис не запущен: " + safeError(e));
            }
        new Thread(() -> scan(max, ms, repeat, full, parallel, resumeScan)).start();
        }
    void writeCheckpoint(Collection < String > links, Set < String > done, int success, int bad) throws Exception {
        JSONObject obj = new JSONObject().put("links", new JSONArray(links)).put("done", new JSONArray(done)).put("ok", success).put("bad", bad);
        File tmp = new File(getFilesDir(), "checkpoint.tmp");
        try(FileOutputStream f = new FileOutputStream(tmp)) {
            f.write(obj.toString().getBytes(StandardCharsets.UTF_8));
            f.getFD().sync();
            }
        if (!tmp.renameTo(checkpointFile())) throw new IOException("Не удалось сохранить прогресс");
        }
    JSONObject readCheckpoint() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try(InputStream in = new FileInputStream(checkpointFile())) {
            byte[] b = new byte[ 8192];
            int n;
            while ((n = in.read(b)) > 0) {
                out.write(b, 0, n);
                if (out.size() > 15000000) throw new IOException("Файл прогресса слишком велик");
                }
            }
        return new JSONObject(out.toString("UTF-8"));
        }
    void clearWorkingBase() {
        if (running || speedRunning) {
            Toast.makeText(this, "Сначала остановите проверку", Toast.LENGTH_LONG).show();
            return;
            }
        int count = loadBase().size();
        if (count == 0) {
            Toast.makeText(this, "Рабочая база уже пуста", Toast.LENGTH_SHORT).show();
            return;
            }
        new AlertDialog.Builder(this).setTitle("Очистить рабочую базу?").setMessage("Будут удалены " + count + " профилей из локальной рабочей базы. Текущий список на экране, Gist и скопированные ссылки не изменятся. Продолжение старого прохода может снова добавить профили в базу.").setNegativeButton("Отмена", null).setPositiveButton("Очистить базу", (d, w) -> {
            try {
                saveBase(Collections.< String > emptyList()); journal("Рабочая база очищена пользователем: " + count + " профилей"); Toast.makeText(this, "Рабочая база очищена", Toast.LENGTH_SHORT).show(); } catch (Exception e) {
                Toast.makeText(this, "Не удалось очистить базу", Toast.LENGTH_LONG).show(); }
            }).show();
        }
    File baseFile() {
        return new File(getFilesDir(), "working.txt");
        }
    ArrayList < String > loadBase() {
        ArrayList < String > a = new ArrayList < > ();
        try(BufferedReader b = new BufferedReader(new InputStreamReader(openFileInput("working.txt"), StandardCharsets.UTF_8))) {
            String l;
            while ((l = b.readLine()) != null) if (!l.trim().isEmpty()) a.add(l);
            } catch (Exception ignored) {
            }
        return a;
        }
    synchronized void saveBase(Collection < String > a) throws Exception {
        File tmp = new File(getFilesDir(), "working.tmp");
        try(FileOutputStream f = new FileOutputStream(tmp)) {
            for (String l : a) f.write((l + "\n").getBytes(StandardCharsets.UTF_8));
            f.getFD().sync();
            }
        if (!tmp.renameTo(baseFile())) throw new IOException("Не удалось сохранить базу");
        ui.post(() -> updateBase());
        }
    void updateBase() {
        baseInfo.setText("◈  " + loadBase().size() + " профилей в рабочей базе");
        }
    SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        String alias = "scanner-gist-key";
        if (!ks.containsAlias(alias)) {
            KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            kg.generateKey();
            }
        return ((SecretKey) ks.getKey(alias, null));
        }
    void storeToken(String value) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        byte[] a = c.getIV(), b = c.doFinal(value.getBytes(StandardCharsets.UTF_8));
        byte[] all = new byte[ a.length + b.length];
        System.arraycopy(a, 0, all, 0, a.length);
        System.arraycopy(b, 0, all, a.length, b.length);
        prefs.edit().putString("token", android.util.Base64.encodeToString(all, android.util.Base64.NO_WRAP)).apply();
        }
    String token() throws Exception {
        byte[] all = android.util.Base64.decode(prefs.getString("token", ""), android.util.Base64.DEFAULT);
        if (all.length < 29) throw new Exception("Укажите токен в настройках");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, all, 0, 12));
        return new String(c.doFinal(all, 12, all.length - 12), StandardCharsets.UTF_8);
        }
    String securityLevel(String link) {
        try {
            Uri u = Uri.parse(link);
            String proto = u.getScheme();
            if ("ss".equals(proto)) {
                String a = u.getUserInfo();
                if (a == null) return "insecure";
                if (!a.contains(":")) a = decode(a);
                int i = a.indexOf(':');
                String method = i < 0 ? "" : a.substring(0, i).toLowerCase(Locale.ROOT);
                return Arrays.asList("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305").contains(method) ? "secure" : "insecure";
                }
            String sec = q(u, "security", "trojan".equals(proto) ? "tls" : "none").toLowerCase(Locale.ROOT);
            String unsafe = q(u, "allowInsecure", q(u, "insecure", ""));
            if (unsafe.equals("1") || unsafe.equalsIgnoreCase("true")) return "insecure";
            if (sec.equals("reality")) return "reality";
            if (sec.equals("tls")) return "secure";
            if ("vless".equals(proto) && !q(u, "encryption", "none").equalsIgnoreCase("none")) return "secure";
            } catch (Exception ignored) {
            }
        return "insecure";
        }
    boolean validReality(String link) {
        try {
            Uri u = Uri.parse(link);
            if (!q(u, "security", "").equals("reality")) return true;
            String pbk = q(u, "pbk", "").trim(), sid = q(u, "sid", "");
            return pbk.matches("[A-Za-z0-9_\\-]{43}") && sid.length() <= 16 && (sid.length() % 2) == 0 && sid.matches("[0-9a-fA-F]*");
            } catch (Exception e) {
            return false;
            }
        }
    ArrayList < String > filterForGist(Collection < String > base) {
        ArrayList < String > out = new ArrayList < > ();
        boolean insecure = prefs.getBoolean("filter_insecure", false), tls = prefs.getBoolean("filter_tls", false), ru = prefs.getBoolean("filter_ru", false), reality = prefs.getBoolean("filter_reality", false);
        for (String link : base) {
            String level = securityLevel(link);
            if (insecure && level.equals("insecure")) continue;
            if (tls && level.equals("secure")) continue;
            if (reality && !validReality(link)) continue;
            if (ru && "RU".equals(tagFlag(Uri.parse(link).getFragment()))) continue;
            out.add(correctedIcon(link));
            }
        return out;
        }
    void sendGist() {
        if (running) {
            Toast.makeText(this, "Дождитесь завершения проверки", Toast.LENGTH_SHORT).show();
            return;
            }
        String id = prefs.getString("gistid", "");
        if (id.isEmpty()) {
            Toast.makeText(this, "Укажите ID Gist и токен в настройках", Toast.LENGTH_LONG).show();
            return;
            }
        ArrayList < String > original = loadBase();
        if (original.isEmpty()) {
            Toast.makeText(this, "Рабочая база пуста", Toast.LENGTH_SHORT).show();
            return;
            }
        ArrayList < String > base = filterForGist(original);
        journal("Gist: подготовка, в базе " + original.size() + ", после фильтров " + base.size());
        if (base.isEmpty()) {
            new AlertDialog.Builder(this).setTitle("Нечего отправлять").setMessage("После фильтров не осталось профилей. Gist и рабочая база не изменены. Измените фильтры в настройках.").setPositiveButton("Понятно", null).show();
            return;
            }
        new AlertDialog.Builder(this).setTitle("Отправить в Gist?").setMessage("В базе: " + original.size() + " · после фильтров: " + base.size() + ".\n\nФайлы working.txt, vps.txt и sub.txt в выбранном Gist будут заменены. Все, у кого есть доступ к нему, получат ссылки подключения.").setNegativeButton("Отмена", null).setPositiveButton("Отправить", (d, w) -> new Thread(() -> {
            SSLSocket sock = null; try {
                String t = token(); String lines = android.text.TextUtils.join("\n", base) + "\n"; String sub = android.util.Base64.encodeToString(lines.getBytes(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP); JSONObject j = new JSONObject().put("files", new JSONObject().put("working.txt", new JSONObject().put("content", lines)).put("vps.txt", new JSONObject().put("content", lines)).put("sub.txt", new JSONObject().put("content", sub))); byte[] payload = j.toString().getBytes(StandardCharsets.UTF_8); sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket("api.github.com", 443); sock.setSoTimeout(20000); javax.net.ssl.SSLParameters sp = sock.getSSLParameters(); sp.setEndpointIdentificationAlgorithm("HTTPS"); sock.setSSLParameters(sp); sock.startHandshake(); OutputStream o = sock.getOutputStream(); String head = "PATCH /gists/" + id + " HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: NetworkScanner\r\nAccept: application/vnd.github+json\r\nAuthorization: Bearer " + t + "\r\nContent-Type: application/json\r\nContent-Length: " + payload.length + "\r\nConnection: close\r\n\r\n"; o.write(head.getBytes(StandardCharsets.UTF_8)); o.write(payload); o.flush(); BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8)); String status = in.readLine(); sock.close(); if (status == null || !status.matches("HTTP/1\\.[01] 2[0-9][0-9].*")) throw new IOException("GitHub: " + status); journal("Gist: успешно отправлено профилей " + base.size()); msg("Gist обновлён: " + base.size() + " профилей"); } catch (Exception ex) {
                journal("Gist: отправка не удалась, " + safeError(ex)); msg("Gist не обновлён: " + safeError(ex)); } finally {
                if (sock != null) try {
                    sock.close(); } catch (Exception ignored) {
                    }
                }
            }).start()).show();
        }
    String readUrl(String u, int ms) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection();
        c.setConnectTimeout(ms);
        c.setReadTimeout(ms);
        c.setUseCaches(false);
        c.setRequestProperty("Cache-Control", "no-cache");
        c.setRequestProperty("User-Agent", "NetworkScanner/0.1");
        if (c.getResponseCode() != 200) throw new IOException("HTTP " + c.getResponseCode());
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        try(InputStream in = c.getInputStream()) {
            byte[] b = new byte[ 8192];
            int n;
            while ((n = in.read(b)) != - 1) {
                o.write(b, 0, n);
                if (o.size() > 4000000) throw new IOException("Слишком большой ответ");
                }
            } finally {
            c.disconnect();
            }
        return o.toString("UTF-8");
        }
    String decode(String s) {
        String cleaned = s.replaceAll("\\s+", "");
        for (int flags : new int[] {
            android.util.Base64.DEFAULT, android.util.Base64.URL_SAFE }) try {
            return new String(android.util.Base64.decode(cleaned, flags), StandardCharsets.UTF_8);
            } catch (Exception ignored) {
            }
        return "";
        }
    void scan(int max, int ms, int repeat, boolean full, int parallel, boolean resumeScan) {
        try {
            ranges.clear();
            int netOk = 0, cacheOk = 0;
            for (int ci = 0; ci < CIDRS.length; ci ++) {
                if (cancelled) break;
                String data = null;
                File cache = new File(getFilesDir(), "whitelist-" + ci + ".txt");
                try {
                    msg("Загружаю белые списки IP… " + (ci + 1) + " / " + CIDRS.length);
                    data = readUrl(CIDRS[ ci], Math.max(ms, 6000));
                    if (data.length() > 0) {
                        journal("Белые списки " + (ci + 1) + ": загружено " + sourceName(CIDRS[ ci]));
                        try(FileOutputStream f = new FileOutputStream(cache)) {
                            f.write(data.getBytes(StandardCharsets.UTF_8));
                            }
                        netOk ++;
                        }
                    } catch (Exception e) {
                    journal("Белые списки " + (ci + 1) + ": " + safeError(e));
                    try {
                        ByteArrayOutputStream o = new ByteArrayOutputStream();
                        try(InputStream in = new FileInputStream(cache)) {
                            byte[] buf = new byte[ 8192];
                            int n;
                            while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
                            }
                        data = o.toString("UTF-8");
                        cacheOk ++;
                        journal("Белые списки " + (ci + 1) + ": использована сохранённая копия");
                        } catch (Exception ignored) {
                        }
                    }
                if (data == null) continue;
                for (String l : data.split("\\R")) {
                    String clean = l.split("#", 2) [ 0].trim();
                    if (clean.isEmpty()) continue;
                    String[] a = clean.split("\\s+") [ 0].split("/");
                    if (a.length != 2 || a[ 0].indexOf(':') >= 0) continue;
                    try {
                        long ip = ipv4(a[ 0]);
                        int bits = Integer.parseInt(a[ 1]);
                        if (bits < 8 || bits > 32) continue;
                        long mask = 0xffffffffL << (32 - bits) & 0xffffffffL;
                        ranges.add(new long[] {
                            ip & mask, mask });
                        } catch (Exception ignored) {
                        }
                    }
                }
            final int rangesCount = ranges.size(), loadedNet = netOk, loadedCache = cacheOk;
            journal("Белые списки: подсетей " + rangesCount + ", из сети " + loadedNet + ", из кэша " + loadedCache);
            ui.post(() -> whitelistInfo.setText(rangesCount > 0 ? "Белые списки IP: " + rangesCount + " подсетей" + (loadedCache > 0 ? " · есть сохранённые" : "") : ("Белые списки IP недоступны: метки не определяются")));
            LinkedHashSet < String > links = new LinkedHashSet < > ();
            HashSet < String > seenLinks = new HashSet < > (), completed = new HashSet < > ();
            Map < String, SourceMetrics > sourceMetrics = new LinkedHashMap < > ();
            Map < String, String > linkSource = new HashMap < > ();
            int bad = 0;
            if (resumeScan) {
                JSONObject cp = readCheckpoint();
                JSONArray la = cp.getJSONArray("links"), da = cp.getJSONArray("done");
                for (int z = 0; z < la.length(); z ++) links.add(la.getString(z));
                for (int z = 0; z < da.length(); z ++) completed.add(da.getString(z));
                bad = cp.optInt("bad", 0);
                ok = cp.optInt("ok", 0);
                tested = completed.size();
                max = links.size();
                } else if (!full) links.addAll(loadBase());
            if (!resumeScan && full) {
                ArrayList < Resource > sources = enabledResources();
                HashMap < String, Integer > originalOrder = new HashMap < > ();
                for (int i = 0; i < sources.size(); i ++) {
                    Resource x = sources.get(i);
                    originalOrder.put(x.url, i + 1);
                    sourceMetrics.put(resourceKey(x.url), readSourceMetrics(x));
                    }
                final long rankingTime = System.currentTimeMillis();
                final int rotation = prefs.getInt("source_rotation", 0);
                final int size = Math.max(1, sources.size());
                Collections.sort(sources, (a, b) -> {
                    double x = qualityScore(sourceMetrics.get(resourceKey(a.url)), rankingTime), y = qualityScore(sourceMetrics.get(resourceKey(b.url)), rankingTime); int cmp = Double.compare(y, x); if (cmp != 0) return cmp; return Integer.compare(Math.floorMod(originalOrder.get(a.url) - 1 - rotation, size), Math.floorMod(originalOrder.get(b.url) - 1 - rotation, size)); });
                prefs.edit().putInt("source_rotation", (rotation + 1) % size).apply();
                journal("Умная очередь: источников " + sources.size() + ", загрузка до 4 одновременно; профили чередуются порциями по 16");
                ExecutorService downloads = Executors.newFixedThreadPool(Math.min(4, Math.max(1, sources.size())));
                ArrayList < Future < SourceBatch >> futures = new ArrayList < > ();
                for (Resource source : sources) futures.add(downloads.submit(() -> fetchSource(source, Math.max(ms, 6000))));
                ArrayList < SourceBatch > batches = new ArrayList < > ();
                try {
                    for (int index = 0; index < sources.size() && !cancelled; index ++) {
                        Resource source = sources.get(index);
                        msg("Загружаю источники параллельно… " + (index + 1) + " / " + sources.size());
                        SourceBatch b;
                        try {
                            b = futures.get(index).get();
                            } catch (Exception e) {
                            b = new SourceBatch();
                            b.source = source;
                            b.failure = safeError(e);
                            }
                        SourceMetrics m = sourceMetrics.get(resourceKey(source.url));
                        if (cancelled) break;
                        m.attempted = true;
                        m.downloadSuccess = b.failure.isEmpty();
                        int number = originalOrder.get(source.url);
                        if (!b.failure.isEmpty()) {
                            bad ++;
                            sourceStatus(source.url, "ошибка: " + b.failure);
                            journal("Источник №" + number + ": " + b.failure);
                            } else {
                            batches.add(b);
                            sourceStatus(source.url, b.found == 0 ? "нет поддерживаемых ссылок" : "найдено " + b.found + " · уникальных в источнике " + b.links.size());
                            journal("Источник №" + number + ": найдено " + b.found + ", уникальных в источнике " + b.links.size());
                            }
                        }
                    } finally {
                    downloads.shutdownNow();
                    }
                int position = 0;
                boolean more = true;
                while (more && !cancelled) {
                    more = false;
                    for (SourceBatch b : batches) {
                        int to = Math.min(position + 16, b.links.size());
                        if (position < b.links.size()) more = true;
                        for (int j = position; j < to; j ++) {
                            String link = b.links.get(j);
                            String key = link.split("#", 2) [ 0];
                            if (seenLinks.add(key)) {
                                links.add(link);
                                linkSource.put(key, resourceKey(b.source.url));
                                }
                            }
                        }
                    position += 16;
                    }
                journal("Умная очередь: уникальных профилей " + links.size() + ", предел проверки " + max);
                }
            if (!resumeScan) {
                if (cancelled) {
                    msg("Остановлено во время загрузки источников. Начните новый проход.");
                    journal("Остановлено во время загрузки источников; продолжение недоступно");
                    return;
                    }
                ArrayList < String > limited = new ArrayList < > ();
                for (String l : links) {
                    if (limited.size() >= max) break;
                    limited.add(l);
                    }
                links.clear();
                links.addAll(limited);
                writeCheckpoint(links, completed, 0, bad);
                }
            LinkedHashMap < String, String > working = new LinkedHashMap < > ();
            for (String item : loadBase()) working.put(item.split("#", 2) [ 0], item);
            final int failSources = bad;
            final int total = Math.min(max, links.size());
            msg("Источники загружены. Ошибок: " + bad + ". Параллельных проверок: " + parallel);
            ExecutorService pool = Executors.newFixedThreadPool(parallel);
            CompletionService < CheckResult > done = new ExecutorCompletionService < > (pool);
            ArrayBlockingQueue < Integer > slots = new ArrayBlockingQueue < > (parallel);
            for (int i = 0; i < parallel; i ++) slots.add(i);
            ArrayList < String > pending = new ArrayList < > ();
            for (String l : links) if (!completed.contains(historyKey(l))) pending.add(l);
            Iterator < String > it = pending.iterator();
            int submitted = tested, inflight = 0;
            boolean networkLost = false;
            HashMap < String, Integer > failures = new HashMap < > ();
            try {
                while (inflight > 0 || (!cancelled && submitted < total && it.hasNext())) {
                    while (!cancelled && inflight < parallel && submitted < total && it.hasNext()) {
                        if (!networkGood()) {
                            networkLost = true;
                            break;
                            }
                        String link = it.next();
                        done.submit(() -> {
                            int slot = slots.take(); try {
                                return checkLink(link, ms, repeat, slot); } finally {
                                slots.offer(slot); }
                            });
                        submitted ++;
                        inflight ++;
                        }
                    if (inflight == 0) break;
                    Future < CheckResult > future = done.poll(400, TimeUnit.MILLISECONDS);
                    if (future == null) continue;
                    inflight --;
                    CheckResult r;
                    try {
                        r = future.get();
                        } catch (Exception e) {
                        continue;
                        }
                    if (cancelled && !r.valid) continue;
                    String sourceKey = linkSource.get(r.link.split("#", 2) [ 0]);
                    SourceMetrics sm = sourceKey == null ? null : sourceMetrics.get(sourceKey);
                    if (sm != null && (r.valid || (r.confirmFailure && !cancelled && networkGood()))) {
                        sm.addTest ++;
                        if (r.valid) sm.addPass ++;
                        }
                    completed.add(historyKey(r.link));
                    tested = completed.size();
                    if (!r.valid) {
                        String why = r.reason;
                        failures.put(why, failures.containsKey(why) ? failures.get(why) + 1 : 1);
                        }
                    if (r.valid) {
                        clearMiss(r.link);
                        ok ++;
                        String named = renameLink(r.link, r.parsed, r.whitelisted);
                        passed.add(named);
                        working.put(named.split("#", 2) [ 0], named);
                        boolean white = r.whitelisted;
                        ui.post(() -> {
                            showResult(r.parsed, named, r.delay, white); MainActivity visible = visibleActivity.get(); if (visible != null && visible != this && !visible.isFinishing() && !visible.isDestroyed()) visible.showResult(r.parsed, named, r.delay, white); });
                        } else if (r.confirmFailure && !cancelled && networkGood() && miss(r.link) >= 3) working.remove(r.link.split("#", 2) [ 0]);
                    if (tested % 10 == 0) {
                        saveBase(working.values());
                        writeCheckpoint(links, completed, ok, bad);
                        }
                    final int i = tested, oo = ok;
                    ScanService.progress("", i, total, oo);
                    ui.post(() -> counts.setText("Проверено: " + i + " / " + total + " · Прошли проверку: " + oo));
                    if (!cancelled && !networkLost) msg("Проверка: " + tested + " / " + total + " · одновременно: " + parallel);
                    if (!networkGood()) networkLost = true;
                    if (networkLost) cancelled = true;
                    }
                } finally {
                pool.shutdownNow();
                pool.awaitTermination(3, TimeUnit.SECONDS);
                saveSourceMetrics(sourceMetrics);
                if (tested > 0) saveBase(working.values());
                writeCheckpoint(links, completed, ok, bad);
                if (completed.size() >= total) checkpointFile().delete();
                }
            journal("Итог: проверено " + tested + "/" + total + ", успешно " + ok + ", ошибок источников " + failSources + ", остановлено " + (cancelled || networkLost) + ", можно продолжить " + checkpointFile().exists());
            for (Map.Entry < String, Integer > entry : failures.entrySet()) journal("Результаты текущего прохода: " + entry.getKey() + " = " + entry.getValue());
            if (networkLost) msg("Остановлено: мобильная сеть изменилась или включён VPN");
            else if (cancelled) msg("Остановлено. Проверено: " + tested + ", рабочих: " + ok);
            else msg("Готово. Проверено: " + tested + ", рабочих: " + ok + ". Ошибки источников: " + failSources);
            } catch (Exception e) {
            journal("Ошибка сканирования: " + safeError(e));
            msg("Ошибка: " + e.getMessage());
            } finally {
            running = false;
            scanOwner = null;
            try {
                stopService(new Intent(this, ScanService.class));
                } catch (Exception ignored) {
                }
            ui.post(() -> updateResume());
            }
        }
    static class CheckResult {
        String link;
        Parsed parsed;
        boolean valid, confirmFailure, whitelisted;
        int delay;
        String reason = "неизвестная причина";
        }
    String safeParseError(Exception e) {
        String m = e.getMessage();
        for (String allowed : new String[] {
            "нет корректного адреса или порта", "нет данных авторизации", "плагин Shadowsocks не поддерживается", "не удалось разобрать шифр или пароль Shadowsocks", "неподдерживаемый протокол", "неподдерживаемый тип защиты", "неподдерживаемый транспорт" }) if (allowed.equals(m)) return allowed;
        return "внутренняя ошибка " + e.getClass().getSimpleName();
        }
    CheckResult checkLink(String link, int ms, int repeat, int slot) {
        CheckResult r = new CheckResult();
        r.link = link;
        try {
            Parsed p = parse(link);
            ProbeResult result = probe(p.config, ms, repeat, slot);
            if (result.valid && prefs.getBoolean("confirm_pass", false) && !cancelled) {
                long until = android.os.SystemClock.elapsedRealtime() + 5000;
                while (!cancelled && android.os.SystemClock.elapsedRealtime() < until) Thread.sleep(100);
                if (cancelled) {
                    result.valid = false;
                    result.reason = "остановлено до подтверждения";
                    } else {
                    ProbeResult second = probe(p.config, ms, 1, slot);
                    if (!second.valid) {
                        result.valid = false;
                        result.confirmFailure = false;
                        result.reason = "не прошёл повторное подтверждение";
                        } else {
                        p.confirmed = true;
                        result.delay = second.delay;
                        if (!second.code.isEmpty()) {
                            result.code = second.code;
                            result.country = second.country;
                            }
                        }
                    }
                }
            r.valid = result.valid;
            r.confirmFailure = result.confirmFailure;
            r.reason = result.reason;
            r.delay = result.delay;
            p.exitCountry = result.country;
            p.exitCode = result.code;
            r.parsed = p;
            if (r.valid) {
                r.whitelisted = white(p.host);
                resolveCountry(p, r.whitelisted, ms);
                }
            } catch (Exception e) {
            r.reason = "разбор/проверка: " + safeParseError(e);
            }
        return r;
        }
    static class ProbeResult {
        boolean valid, confirmFailure;
        int delay;
        String country = "", code = "", reason = "Xray не запустился или не открыл порт";
        }
    String historyKey(String link) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] b = d.digest(link.split("#", 2) [ 0].getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte x : b) out.append(String.format(Locale.ROOT, "%02x", x & 255));
            return "miss_" + out;
            } catch (Exception e) {
            return "miss_unknown";
            }
        }
    int miss(String link) {
        String k = historyKey(link);
        int n = prefs.getInt(k, 0) + 1;
        prefs.edit().putInt(k, n).apply();
        return n;
        }
    void clearMiss(String link) {
        prefs.edit().remove(historyKey(link)).apply();
        }
    long ipv4(String s) throws Exception {
        String[] p = s.split("\\.");
        if (p.length != 4) throw new Exception();
        long v = 0;
        for (String x : p) {
            int n = Integer.parseInt(x);
            if (n < 0 || n > 255) throw new Exception();
            v = (v << 8) | n;
            }
        return v;
        }
    boolean white(String host) {
        try {
            for (InetAddress a : InetAddress.getAllByName(host)) {
                if (a.getAddress().length != 4) continue;
                long v = ipv4(a.getHostAddress());
                for (long[] r : ranges) if ((v & r[ 1]) == r[ 0]) return true;
                }
            } catch (Exception ignored) {
            }
        return false;
        }
    static class DisplayRow {
        Parsed parsed;
        String link;
        int delay;
        boolean white;
        String speed = "Скорость: не проверена", speedState = "none", vpnKey = "";
        double speedMbps = - 1;
        TextView speedView;
        Button connectButton;
        LinearLayout card;
        DisplayRow(Parsed p, String l, int d, boolean w) {
            parsed = p;
            link = l;
            delay = d;
            white = w;
            }
        }
    final LinkedHashMap < String, DisplayRow > rows = new LinkedHashMap < > ();
    boolean sortSpeed = true;
    String correctedIcon(String link) {
        try {
            Uri u = Uri.parse(link);
            if (!"ss".equals(u.getScheme())) return link;
            String name = u.getFragment();
            if (name == null) return link;
            String icon = securityLevel(link).equals("secure") ? "🔒" : "⚠️";
            name = name.replaceFirst("^(?:🔑|🔒|⚠️?|)\\s*", "");
            return link.split("#", 2) [ 0] + "#" + Uri.encode(icon + " " + name);
            } catch (Exception e) {
            return link;
            }
        }
    boolean included(String link) {
        return !filterForGist(Collections.singletonList(link)).isEmpty();
        }
    void updateResultInfo() {
        if (resultInfo == null) return;
        int total = 0;
        for (DisplayRow r : rows.values()) if (included(r.link)) total ++;
        resultInfo.setText("На экране: " + Math.min(total, 200) + " из " + rows.size() + " · скрыто фильтрами: " + (rows.size() - total) + (total > 200 ? " · копируются все прошедшие фильтр" : ""));
        }
    void copyVisibleLinks() {
        ArrayList < String > links = new ArrayList < > ();
        for (DisplayRow r : orderedRows()) if (included(r.link)) links.add(r.link);
        if (links.isEmpty()) {
            Toast.makeText(this, "Нет результатов после фильтров", Toast.LENGTH_SHORT).show();
            return;
            }
        ((android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("VPN Scout", android.text.TextUtils.join("\n", links)));
        Toast.makeText(this, "Скопировано профилей: " + links.size(), Toast.LENGTH_LONG).show();
        }
    ArrayList < DisplayRow > orderedRows() {
        ArrayList < DisplayRow > list = new ArrayList < > (rows.values());
        if (sortSpeed) Collections.sort(list, (a, b) -> Double.compare(b.speedMbps, a.speedMbps));
        return list;
        }
    void refreshResults() {
        if (results == null) return;
        for (DisplayRow r : rows.values()) {
            r.speedView = null;
            r.connectButton = null;
            r.card = null;
            }
        results.removeAllViews();
        int shown = 0;
        for (DisplayRow r : orderedRows()) if (included(r.link) && shown ++ < 200) renderResult(r);
        updateResultInfo();
        }
    void removeSpeedFailures() {
        if (running || speedRunning) {
            Toast.makeText(this, "Сначала остановите текущую проверку", Toast.LENGTH_LONG).show();
            return;
            }
        HashSet < String > keys = new HashSet < > ();
        for (DisplayRow r : rows.values()) if (included(r.link) && r.speedState.equals("error")) keys.add(r.link.split("#", 2) [ 0]);
        if (keys.isEmpty()) {
            Toast.makeText(this, "Нет результатов с ошибкой скорости", Toast.LENGTH_SHORT).show();
            return;
            }
        new AlertDialog.Builder(this).setTitle("Удалить профили с ошибкой скорости?").setMessage("Найдено: " + keys.size() + ". Они будут удалены с экрана и из рабочей базы; Gist и v2rayNG не изменятся. Ошибка может быть временной или связанной с сервисом теста — это не доказывает, что сервер мёртв.").setNegativeButton("Отмена", null).setPositiveButton("Удалить", (d, w) -> {
            try {
                ArrayList < String > keep = new ArrayList < > (); for (String link : loadBase()) if (!keys.contains(link.split("#", 2) [ 0])) keep.add(link); saveBase(keep); for (String key : keys) rows.remove(key); refreshResults(); journal("Удалены профили с ошибкой скорости: " + keys.size()); Toast.makeText(this, "Удалено: " + keys.size(), Toast.LENGTH_SHORT).show(); } catch (Exception e) {
                Toast.makeText(this, "Не удалось сохранить базу", Toast.LENGTH_LONG).show(); journal("Ошибка удаления профилей: " + safeError(e)); }
            }).show();
        }
    void showResult(Parsed p, String link, int delay, boolean white) {
        link = correctedIcon(link);
        String key = link.split("#", 2) [ 0];
        DisplayRow old = rows.get(key);
        DisplayRow r = new DisplayRow(p, link, delay, white);
        r.vpnKey = historyKey(link);
        if (old != null) {
            r.speed = old.speed;
            r.speedState = old.speedState;
            r.speedMbps = old.speedMbps;
            }
        rows.put(key, r);
        if (old != null) {
            if (old.card != null) {
                int index = results.indexOfChild(old.card);
                if (index >= 0) {
                    results.removeViewAt(index);
                    if (included(link)) {
                        renderResult(r);
                        View card = r.card;
                        results.removeView(card);
                        results.addView(card, Math.min(index, results.getChildCount()), space(12));
                        }
                    }
                } else if (included(link) && results.getChildCount() < 200) renderResult(r);
            updateResultInfo();
            return;
            }
        if (included(link) && results.getChildCount() < 200) renderResult(r);
        updateResultInfo();
        }
    void renderResult(DisplayRow r) {
        Parsed p = r.parsed;
        String link = r.link;
        int delay = r.delay;
        boolean white = r.white;
        LinearLayout card = panel(0xff1b2334, 16);
        r.card = card;
        results.addView(card, space(12));
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(0);
        row.setGravity(Gravity.CENTER_VERTICAL);
        card.addView(row);
        String country = Uri.parse(link).getFragment();
        if (country == null || country.isEmpty()) country = countryLabel(p);
        label(row, country, 17, 0xfff7f9ff, true);
        String sec = p.proto.equals("ss") ? (securityLevel(link).equals("secure") ? "AEAD" : "неизвестное шифрование") : p.security.toUpperCase();
        TextView info = label(card, p.proto.toUpperCase() + "  /  " + p.transport.toUpperCase() + "  /  " + sec, 11, 0xffa8bbff, true);
        LinearLayout.LayoutParams il = (LinearLayout.LayoutParams) info.getLayoutParams();
        il.topMargin = dp(10);
        info.setLayoutParams(il);
        String detail = (white ? "Совпадает с IP-списком  •  " : "") + (delay < 0 ? "Сохранён ранее · требуется перепроверка" : "HTTPS: " + delay + " мс" + (p.confirmed ? " · подтверждён повторно" : ""));
        TextView details = label(card, detail, 12, 0xffaebbd1, false);
        LinearLayout.LayoutParams dl = (LinearLayout.LayoutParams) details.getLayoutParams();
        dl.topMargin = dp(6);
        details.setLayoutParams(dl);
        TextView speed = label(card, r.speed, 13, 0xff9cc3ff, true);
        LinearLayout.LayoutParams speedP = (LinearLayout.LayoutParams) speed.getLayoutParams();
        speedP.topMargin = dp(10);
        speed.setLayoutParams(speedP);
        r.speedView = speed;
        Button connect = action("▶    Подключить", 0xff9cb4ff, 0xff111b38);
        card.addView(connect, space(13));
        r.connectButton = connect;
        updateConnectionButton(r);
        connect.setOnClickListener(v -> {
            if (VpnTunnelService.active && r.vpnKey.equals(VpnTunnelService.selectedKey)) stopOwnVpn(); else requestVpn(link); });
        Button copy = action("⧉    Копировать профиль", 0xff303c59, 0xffecf2ff);
        card.addView(copy, space(8));
        copy.setOnClickListener(v -> {
            ((android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("VPN", link)); Toast.makeText(this, "Скопировано", Toast.LENGTH_SHORT).show(); });
        }
    static volatile boolean vpnRequestPending = false;
    volatile int emergencyGen = 0;
    String pendingVpnLink = null;
    void updateConnectionButton(DisplayRow r) {
        Button b = r.connectButton;
        if (b == null) return;
        boolean selected = r.vpnKey.equals(VpnTunnelService.selectedKey) && !r.vpnKey.isEmpty();
        String state = VpnTunnelService.state;
        boolean busy = state.equals("Отключение…");
        String renderKey = selected + "|" + state + "|" + VpnTunnelService.active + "|" + vpnRequestPending;
        if (renderKey.equals(b.getTag())) return;
        b.setTag(renderKey);
        if (selected && (VpnTunnelService.active || vpnRequestPending)) {
            b.setText(busy ? "Отключение…" : state.equals("Подключение…") ? "■    Остановить подключение" : "■    Отключить");
            b.setBackground(bg(0xff394460, 14, 0));
            b.setTextColor(0xffecf2ff);
            b.setEnabled(!busy);
            } else {
            b.setText("▶    Подключить");
            b.setBackground(bg(0xff9cb4ff, 14, 0));
            b.setTextColor(0xff111b38);
            b.setEnabled(!busy && !vpnRequestPending);
            }
        }
    void monitorVpn() {
        ui.post(new Runnable() {
            String previous = ""; public void run() {
                if (isFinishing() || isDestroyed()) return; String st = VpnTunnelService.state, desc = VpnTunnelService.detail; boolean active = VpnTunnelService.active; String key = st + "|" + desc + "|" + active + "|" + VpnTunnelService.selectedKey + "|" + vpnRequestPending; if (!key.equals(previous)) {
                    previous = key; boolean connected = active && (st.equals("Экстренный режим включён") || st.equals("VPN включён")); vpnInfo.setText(connected ? (desc.contains("не подтвержд") ? "Подключено · способ не подтверждён" : "Подключено") : st.equals("Ошибка VPN") ? "Ошибка подключения" : st.startsWith("Отключение") ? "Отключение…" : active ? "Подключение…" : "Отключено"); vpnInfo.setTextColor(st.equals("Ошибка VPN") ? 0xffffaeb1 : 0xffedf3ff); updateTunnelDot(st, active); vpnStop.setEnabled(active && !st.equals("Отключение…")); vpnStop.setAlpha(vpnStop.isEnabled() ? 1f : 0.45f); boolean dpi = active && "LOCAL_DPI".equals(VpnTunnelService.selectedKey); vpnStop.setVisibility(active && !dpi ? View.VISIBLE : View.GONE); emergency.setText(dpi ? "Отключить" : "Подключить"); emergency.setEnabled(!vpnRequestPending && !st.equals("Отключение…")); emergency.setAlpha(emergency.isEnabled() ? 1f : 0.5f); for (DisplayRow row : rows.values()) if (row.connectButton != null) updateConnectionButton(row); }
                if ("Экстренный режим включён".equals(st) && active && "LOCAL_DPI".equals(VpnTunnelService.selectedKey) && visibleActivity.get() == MainActivity.this) {
                    long elapsed = android.os.SystemClock.elapsedRealtime() - indicatorLastStart; if (indicatorLastStart == 0 || elapsed >= 60000) startIndicators(false); } else if ((!active || !"Экстренный режим включён".equals(st) || !"LOCAL_DPI".equals(VpnTunnelService.selectedKey)) && indicatorLastStart != 0) {
                    resetIndicators(); }
                ui.postDelayed(this, 600); }
            });
        }
    void setIndicator(String id, String text, int color) {
        TextView t = serviceIndicators.get(id);
        if (t != null) {
            t.setText("●  " + text);
            t.setTextColor(color);
            }
        }
    void resetIndicators() {
        indicatorGeneration ++;
        indicatorLastStart = 0;
        for (String k : new String[] {
            "youtube", "discord", "instagram", "telegram" }) setIndicator(k, prefs.getBoolean("indicator_enabled_" + k, true) ? "Не проверено" : "Проверка выкл.", ServiceReachability.NEUTRAL);
        }
    void startIndicators(boolean manual) {
        if (!VpnTunnelService.active || !"Экстренный режим включён".equals(VpnTunnelService.state) || !"LOCAL_DPI".equals(VpnTunnelService.selectedKey)) {
            if (manual) Toast.makeText(this, "Сначала подключите Scout", Toast.LENGTH_SHORT).show();
            return;
            }
        long now = android.os.SystemClock.elapsedRealtime();
        if (indicatorLastStart != 0 && now - indicatorLastStart < 8000) {
            if (manual) Toast.makeText(this, "Проверка уже выполняется или недавно завершилась", Toast.LENGTH_SHORT).show();
            return;
            }
        indicatorLastStart = now;
        final int generation = ++ indicatorGeneration;
        final VpnTunnelService statusSession = VpnTunnelService.current;
        for (String id : new String[] {
            "youtube", "discord", "instagram" }) {
            if (!prefs.getBoolean("indicator_enabled_" + id, true)) {
                setIndicator(id, "Проверка выкл.", ServiceReachability.NEUTRAL);
                continue;
                }
            setIndicator(id, "Проверяю…", ServiceReachability.NEUTRAL);
            Thread worker = new Thread(() -> {
                ServiceReachability.Result result = ServiceReachability.probe(id); runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed() || generation != indicatorGeneration || !VpnTunnelService.active || VpnTunnelService.current != statusSession || !"Экстренный режим включён".equals(VpnTunnelService.state) || !prefs.getBoolean("indicator_enabled_" + id, true)) return; setIndicator(id, result.text, result.color); }); }, "scout-status-" + id);
            worker.setDaemon(true);
            worker.start();
            }
        if (!prefs.getBoolean("indicator_enabled_telegram", true)) {
            setIndicator("telegram", "Проверка выкл.", ServiceReachability.NEUTRAL);
            return;
            }
        setIndicator("telegram", "Проверяю…", ServiceReachability.NEUTRAL);
        VpnTunnelService service = statusSession;
        Thread tg = new Thread(() -> {
            String result = service == null ? "Мост не запущен" : service.checkTelegramBridge(); runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || generation != indicatorGeneration || !VpnTunnelService.active || VpnTunnelService.current != statusSession || !"Экстренный режим включён".equals(VpnTunnelService.state) || !prefs.getBoolean("indicator_enabled_telegram", true)) return; if (result.contains("ответ resPQ получен")) setIndicator("telegram", "DC2 ответил", ServiceReachability.OK); else if (result.contains("Мост не запущен")) setIndicator("telegram", "Мост выключен", ServiceReachability.NEUTRAL); else setIndicator("telegram", "DC2: ошибка", ServiceReachability.BAD); }); }, "scout-status-telegram");
        tg.setDaemon(true);
        tg.start();
        }
    Dialog makeScoutDialog(LinearLayout shell) {
        Dialog d = new Dialog(this);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(false);
        scroll.addView(shell);
        d.setContentView(scroll);
        if (d.getWindow() != null) d.getWindow().setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT));
        return d;
        }
    void showScoutDialog(Dialog d) {
        d.show();
        if (d.getWindow() != null) d.getWindow().setLayout(getResources().getDisplayMetrics().widthPixels - dp(36), WindowManager.LayoutParams.WRAP_CONTENT);
        }
    void dialogSpacer(LinearLayout p, int n) {
        View v = new View(this);
        p.addView(v, new LinearLayout.LayoutParams(1, dp(n)));
        }
    Switch serviceSwitch(LinearLayout p, String title, String desc, boolean checked) {
        LinearLayout box = panel(0xff222c3b, 12);
        p.addView(box, space(8));
        Switch sw = new Switch(this);
        sw.setText(title);
        sw.setTextSize(15);
        sw.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        sw.setTextColor(0xffedf3ff);
        sw.setChecked(checked);
        sw.setThumbTintList(android.content.res.ColorStateList.valueOf(0xffb8cee9));
        box.addView(sw, new LinearLayout.LayoutParams(- 1, - 2));
        TextView t = label(box, desc, 12, 0xffadbbcb, false);
        LinearLayout.LayoutParams lp = (LinearLayout.LayoutParams) t.getLayoutParams();
        lp.topMargin = dp(5);
        t.setLayoutParams(lp);
        return sw;
        }
    void serviceSettings() {
        LinearLayout shell = panel(0xff17202c, 20);
        label(shell, "Профили обхода", 21, 0xfff4f7ff, true);
        dialogSpacer(shell, 8);
        label(shell, "При подключении выберите раздельный умный подбор для YouTube и Discord или один из отдельных профилей. Профили не работают одновременно. Журнал показывает отдельные проверки DNS, Discord и YouTube через локальный прокси. Проверки не подтверждают видео или голос. UDP 443 блокируется для перехода на TCP; влияние на звонки не проверено.", 14, 0xffc4d0df, false);
        Dialog d = makeScoutDialog(shell);
        Button close = action("Закрыть", 0xff2b3544, 0xffdbe6f4);
        shell.addView(close, space(8));
        close.setOnClickListener(v -> d.dismiss());
        showScoutDialog(d);
        }
    void reportDialog(String title, String message, boolean copy) {
        LinearLayout shell = panel(0xff17202c, 20);
        label(shell, title, 20, 0xfff4f7ff, true);
        dialogSpacer(shell, 9);
        ScrollView reportScroll = new ScrollView(this);
        shell.addView(reportScroll, new LinearLayout.LayoutParams(- 1, Math.min(dp(440), getResources().getDisplayMetrics().heightPixels / 2)));
        LinearLayout reportBody = new LinearLayout(this);
        reportBody.setOrientation(1);
        reportScroll.addView(reportBody);
        TextView t = label(reportBody, message, 13, 0xffc4d0df, false);
        t.setTextIsSelectable(true);
        Dialog d = makeScoutDialog(shell);
        if (copy) {
            Button b = action("Скопировать", 0xffb6c9e7, 0xff162238);
            shell.addView(b, space(14));
            b.setOnClickListener(v -> {
                ((android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("Проверка Telegram", message)); Toast.makeText(this, "Скопировано", Toast.LENGTH_SHORT).show(); });
            }
        Button close = action("Закрыть", 0xff2b3544, 0xffdbe6f4);
        shell.addView(close, space(8));
        close.setOnClickListener(v -> d.dismiss());
        showScoutDialog(d);
        }
    void diagnoseTelegramBridge() {
        VpnTunnelService service = VpnTunnelService.current;
        if (service == null) {
            Toast.makeText(this, "Сначала включите подключение", Toast.LENGTH_LONG).show();
            return;
            }
        Toast.makeText(this, "Проверяю мост Telegram — до 45 секунд", Toast.LENGTH_LONG).show();
        new Thread(() -> {
            String result = service.checkTelegramBridgeDetailed(); runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return; reportDialog("Проверка Telegram", result, true); }); }, "telegram-bridge-check").start();
        }
    void activateTelegramBridge() {
        VpnTunnelService service = VpnTunnelService.current;
        if (service == null) {
            Toast.makeText(this, "Сначала включите подключение", Toast.LENGTH_LONG).show();
            return;
            }
        new Thread(() -> {
            try {
                String link = service.enableTelegramBridge(); runOnUiThread(() -> {
                    indicatorLastStart = 0; startIndicators(false); try {
                        Intent i = new Intent(Intent.ACTION_VIEW, android.net.Uri.parse(link)); i.setPackage("org.telegram.messenger"); startActivity(i); } catch (Exception e) {
                        reportDialog("Официальный Telegram не найден", "Мост запущен. Сервер 127.0.0.1, порт 1443. Секрет ниже нужен только для настройки на этом телефоне; никому его не передавайте.\n\n" + android.net.Uri.parse(link).getQueryParameter("secret"), false); }
                    }); } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(this, e.getMessage() == null ? "Не удалось запустить мост" : e.getMessage(), Toast.LENGTH_LONG).show()); }
            }, "telegram-bridge-start").start();
        }
    void requestTelegramBridge() {
        LinearLayout shell = panel(0xff17202c, 20);
        label(shell, "Telegram", 22, 0xfff4f7ff, true);
        dialogSpacer(shell, 6);
        label(shell, "Локальный мост работает на этом телефоне. После запуска подтвердите настройки прокси в Telegram.", 13, 0xffc0cdde, false);
        LinearLayout note = panel(0xff243140, 12);
        shell.addView(note, space(12));
        label(note, "Без стороннего прокси", 13, 0xffdceaf7, true);
        label(note, "Медиа DC203: без внешнего TLS, шифрование Telegram сохраняется. После отключения Scout мост остановится. Локальный порт доступен и другим приложениям телефона.", 12, 0xffb2c1cf, false);
        Switch direct = serviceSwitch(shell, "Подбор прямого подключения", "В этой быстрой сборке проверка при запуске отключена.", !prefs.getBoolean("skip_tg_startup", false));
        direct.setChecked(false);
        direct.setEnabled(false);
        Dialog d = makeScoutDialog(shell);
        Button open = action("Подключить Telegram", 0xffb6c9e7, 0xff162238);
        shell.addView(open, space(14));
        open.setOnClickListener(v -> {
            d.dismiss(); activateTelegramBridge(); });
        Button check = action("Проверить мост", 0xff2b3544, 0xffdbe6f4);
        shell.addView(check, space(8));
        check.setOnClickListener(v -> {
            d.dismiss(); diagnoseTelegramBridge(); });
        Button official = action("Проверить резерв Telegram", 0xff2b3544, 0xffdbe6f4);
        shell.addView(official, space(8));
        official.setOnClickListener(v -> {
            d.dismiss(); VpnTunnelService service = VpnTunnelService.current; if (service == null) {
                Toast.makeText(this, "Сначала включите Scout", Toast.LENGTH_LONG).show(); return; }
            Toast.makeText(this, "Проверяю резерв Telegram; результат появится в окне и журнале", Toast.LENGTH_LONG).show(); new Thread(() -> {
                String data = service.checkOfficialRecovery(); runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) reportDialog("Резерв Telegram", data, true); }); }, "telegram-official-recovery-test").start(); });
        Button close = action("Закрыть", 0xff2b3544, 0xffdbe6f4);
        shell.addView(close, space(8));
        close.setOnClickListener(v -> d.dismiss());
        showScoutDialog(d);
        }
    void requestEmergency() {
        if (VpnTunnelService.active && "LOCAL_DPI".equals(VpnTunnelService.selectedKey)) {
            stopOwnVpn();
            return;
            }
        if (running || speedRunning || vpnRequestPending || VpnTunnelService.active) {
            Toast.makeText(this, "Сначала остановите текущее подключение", Toast.LENGTH_LONG).show();
            return;
            }
        selectedEmergencyProfile = - 1;
        requestEmergencyProfile();
        }
    void requestEmergencyProfile() {
        if (running || speedRunning || vpnRequestPending) {
            Toast.makeText(this, "Остановите проверку и дождитесь завершения подключения", Toast.LENGTH_LONG).show();
            return;
            }
        if (VpnTunnelService.active) {
            Toast.makeText(this, "Сначала отключите текущее VPN", Toast.LENGTH_LONG).show();
            return;
            }
        prefs.edit().putInt("dpi_strategy", 1).putBoolean("dpi_block_quic", false).putBoolean("dpi_ipv4_only", true).apply();
        try {
            Intent permission = android.net.VpnService.prepare(this);
            if (permission != null) {
                vpnRequestPending = true;
                startActivityForResult(permission, 8742);
                } else beginEmergency();
            } catch (Exception ex) {
            vpnRequestPending = false;
            Toast.makeText(this, "Не удалось запросить разрешение Android", Toast.LENGTH_LONG).show();
            }
        }
    void beginEmergency() {
        if (running || speedRunning || VpnTunnelService.active) {
            Toast.makeText(this, "Сначала остановите проверку или VPN", Toast.LENGTH_LONG).show();
            return;
            }
        try {
            JSONObject cfg;
            try(InputStream in = getAssets().open("dpi-xray.json"); ByteArrayOutputStream data = new ByteArrayOutputStream()) {
                byte[] b = new byte[ 4096];
                int n;
                while ((n = in.read(b)) != - 1) data.write(b, 0, n);
                cfg = new JSONObject(data.toString("UTF-8"));
                }
            if (prefs.getBoolean("dpi_ipv4_only", true)) cfg.getJSONObject("dns").put("queryStrategy", "UseIPv4");
            // 96114: QUIC is NOT decoyed anymore. The old local rule
            // redirected every UDP/443 packet to a junk responder so
            // QUIC-preferring apps fell back to TCP fast - but on this
            // carrier the TCP/TLS path itself is dead (server flight
            // truncated at ~1.5 KB on googlevideo/discord media under
            // every desync shape, 96109-96113 journals), while whether
            // the carrier passes QUIC Initials at all was never tested
            // (the local rule intercepted them first; the 96069-era
            // "QUIC stalls" were this same local decoy). UDP/443 now
            // relays plain through the engine's -Kq group
            // (ServicePlanner). If the carrier blackholes UDP/443 the
            // apps fall back to TCP on their own after QUIC timeout -
            // no worse than the dead TCP-only status quo.
            // 96167: WARP relay for Discord only (LAB-REPORT-96166.md).
            // Cached account applies synchronously; first run registers in
            // the background and finishes on the UI thread. Failure simply
            // keeps the previous byedpi path (no regression vs 96166).
            final int gen = ++emergencyGen;
            WarpAccount.Account warp = WarpAccount.cached(getFilesDir());
            if (warp != null) {
                finishEmergency(cfg, warp, null);
                } else {
                Toast.makeText(this, "Подключаю релей Cloudflare для Discord (первый раз)…", Toast.LENGTH_SHORT).show();
                finishEmergency(cfg, null, null);
                if (RELAY_ENABLED) new Thread(() -> registerWarpBackground(cfg, gen), "warp-reg").start();
                }
            } catch (Exception e) {
            vpnRequestPending = false;
            VpnTunnelService.selectedKey = "";
            VpnTunnelService.state = "Ошибка VPN";
            VpnTunnelService.detail = "Не удалось запустить экстренный режим";
            new File(getCacheDir(), "vpn-config.json").delete();
            journal("Экстренный режим: ошибка подготовки " + safeError(e));
            }
        }
    // Cloudflare relay (MASQUE/WG) master switch. Off since 96202:
    // the carrier blackholes every Cloudflare relay endpoint, and
    // engine-only Discord (discriminator B/B2) is being tested. Off
    // also skips the background WARP registration entirely.
    static boolean RELAY_ENABLED = false;
    // MASQUE relay via the bundled usque client: the wireguard data
    // plane to Cloudflare is dead on this carrier (96189 journal: tun
    // connect timeouts, handshake never completes), while MASQUE over
    // HTTP/2 (TCP/443) passes warp-lab egress. The embedded config is a
    // per-build MASQUE account registered by CI (assets/masque-config.json);
    // usque runs as a subprocess SOCKS5 (127.0.0.1:19994) started by
    // VpnTunnelService when the "masque" extra is set. Any failure here
    // falls back to the wireguard outbound in applyWarp.
    boolean applyMasqueOutbound(JSONObject cfg) {
        try {
            java.io.File exe = new java.io.File(getApplicationInfo().nativeLibraryDir, "libusque.so");
            if (!exe.canExecute()) return false;
            byte[] conf;
            try (java.io.InputStream in = getAssets().open("masque-config.json")) {
                java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
                conf = bos.toByteArray();
                }
            if (conf == null || conf.length == 0) return false;
            java.io.File f = new java.io.File(getCacheDir(), "usque-config.json");
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(f)) {
                out.write(conf);
                out.getFD().sync();
                }
            cfg.getJSONArray("outbounds").put(new JSONObject("{\"tag\":\"warp\",\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":19994}]}}"));
            journal("WARP: MASQUE-релей (usque, HTTP/2) применён вместо WireGuard");
            return true;
            } catch (Exception e) {
                journal("WARP: MASQUE недоступен (" + e + "), откат на WireGuard");
                return false;
                }
        }
    boolean applyWarp(JSONObject cfg, WarpAccount.Account a) throws Exception {
        // Discriminator test B (LAB-REPORT-96166): the Cloudflare
        // relay is unreachable on this carrier (96202) and the
        // clean single-group engine test was skipped in its
        // favour. Until it runs, NO relay outbound or Discord
        // routing rule is added: Discord goes through the engine
        // (single clean r6 group) like everything else. The relay
        // block below is kept intact for re-enabling.
        journal("WARP: релей выключен (тест движка B2), Discord через движок");
        boolean masque = RELAY_ENABLED;
        if (masque) {
            boolean relayMasque = applyMasqueOutbound(cfg);
            if (!relayMasque) {
            cfg.getJSONArray("outbounds").put(new JSONObject(WarpAccount.buildOutboundJson(a)));
            }
        JSONArray rules = cfg.getJSONObject("routing").getJSONArray("rules");
        JSONArray domains = new JSONArray();
        for (String d : WarpAccount.DISCORD_DOMAINS) domains.put("domain:" + d);
        rules.put(1, new JSONObject().put("type", "field").put("domain", domains).put("outboundTag", "warp"));
        JSONArray inbounds = cfg.getJSONArray("inbounds");
        for (int i = 0; i < inbounds.length(); i++) {
            JSONObject ib = inbounds.getJSONObject(i);
            if ("tun-socks".equals(ib.optString("tag"))) {
                // routeOnly (96180): sniffed SNI domain steers routing to the
                // warp outbound, but the dial target stays the IP the app
                // already resolved via tun DNS. Without it the wireguard
                // outbound resolves domains itself via remoteDNS inside the
                // tunnel, which times out on-device (journal XRAY-CORE:
                // "lookup discord.com. on 1.0.0.1: read udp: i/o timeout");
                // warp-lab showed core dns.hosts is NOT consulted for
                // wireguard dials, while routeOnly egress passes.
                ib.put("sniffing", new JSONObject().put("enabled", true).put("destOverride", new JSONArray().put("tls").put("http")).put("routeOnly", true));
                }
            }
            }
        return masque;
        }
    void finishEmergency(JSONObject cfg, WarpAccount.Account warp, String warpErr) {
        try {
            vpnRequestPending = false;
            File f = new File(getCacheDir(), "vpn-config.json");
            boolean masque = false;
            if (warp != null) {
                try { masque = applyWarp(cfg, warp); if (!masque) { warp = null; warpErr = "тест движка B2 (релей выключен)"; } } catch (Exception e) { warp = null; warpErr = e.toString(); }
                }
            journal(warp != null ? "WARP: релей Discord включён (Cloudflare); YouTube прежним путём" : warpErr != null ? "WARP: релей недоступен (" + warpErr + "), Discord через движок" : RELAY_ENABLED ? "WARP: регистрация релея в фоне, Discord пока через движок" : "WARP: релей выключен, Discord через движок");
            try(FileOutputStream out = new FileOutputStream(f)) {
                out.write(cfg.toString().getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
                }
            VpnTunnelService.selectedKey = "LOCAL_DPI";
            VpnTunnelService.state = "Подключение…";
            VpnTunnelService.detail = "Запускаю локальный обход DPI";
            vpnRequestPending = true;
            startForegroundService(new Intent(this, VpnTunnelService.class).setAction(VpnTunnelService.START).putExtra("dpi_mode", true).putExtra("scout_profile", selectedEmergencyProfile).putExtra("skip_tg_startup", prefs.getBoolean("skip_tg_startup", false)).putExtra("check_instagram", prefs.getBoolean("check_instagram", true)).putExtra("dpi_strategy", prefs.getInt("dpi_strategy", 1)).putExtra("dpi_preview_fix", prefs.getBoolean("dpi_preview_fix", true)).putExtra("dpi_discord_fix", prefs.getBoolean("dpi_discord_fix", true)).putExtra("dns_xray", true).putExtra("masque", masque));
            ui.postDelayed(() -> {
                vpnRequestPending = false; if (!VpnTunnelService.active && VpnTunnelService.state.equals("Подключение…") && "LOCAL_DPI".equals(VpnTunnelService.selectedKey)) {
                    VpnTunnelService.state = "Ошибка VPN"; VpnTunnelService.selectedKey = ""; VpnTunnelService.detail = "Экстренный режим не запустился"; new File(getCacheDir(), "vpn-config.json").delete(); }
                }, 3000);
            journal("Экстренный режим: " + (selectedEmergencyProfile < 0 ? "умный подбор" : "вариант " + (selectedEmergencyProfile + 1) + " · " + ScoutProfiles.NAMES[ selectedEmergencyProfile]) + "; UDP 443: QUIC через движок, DNS " + (prefs.getBoolean("dpi_ipv4_only", true) ? "IPv4" : "режим по умолчанию"));
            } catch (Exception e) {
            vpnRequestPending = false;
            VpnTunnelService.selectedKey = "";
            VpnTunnelService.state = "Ошибка VPN";
            VpnTunnelService.detail = "Не удалось запустить экстренный режим";
            new File(getCacheDir(), "vpn-config.json").delete();
            journal("Экстренный режим: ошибка подготовки " + safeError(e));
            }
        }
    // 96172: first-run WARP registration in the background, in two phases.
    // Phase 1 (the fallback byedpi path) is already up from
    // finishEmergency, so the user is never blocked on registration.
    // Direct attempts first; if the carrier stalls the
    // api.cloudflareclient.com SNI, retries go through the engine SOCKS
    // on 19993, whose desync path already carries YouTube on this
    // carrier. Success rewrites vpn-config.json with the warp outbound
    // and restarts the service (a START while active is ignored). The
    // gen counter plus the service lastStopAt stamp make a manual stop
    // win over the upgrade restart.
    void registerWarpBackground(JSONObject cfg, int gen) {
        java.util.function.Consumer<String> log = m -> journal(m);
        WarpAccount.Account a = null;
        String lastErr = null;
        try { a = WarpAccount.ensure(getFilesDir(), null, "прямо", 2, log); }
        catch (Exception e) { lastErr = e.toString(); }
        if (a == null && gen == emergencyGen) {
            try (InputStream in = getAssets().open("warp-fallback.json")) {
                a = WarpAccount.assetFallback(in);
                } catch (Exception e) { }
            if (a != null) {
                journal("WARP: прямая регистрация недоступна, беру встроенный аккаунт сборки");
                try { WarpAccount.adopt(getFilesDir(), a); } catch (Exception e) { }
                }
            }
        if (a == null && gen == emergencyGen) {
            journal("WARP: живая регистрация не удалась (" + lastErr + "), пробую через движок…");
            if (awaitEnginePort(19993, 45000, gen)) {
                try { a = WarpAccount.ensure(getFilesDir(), new java.net.Proxy(java.net.Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", 19993)), "через движок", 3, log); }
                catch (Exception e) { lastErr = e.toString(); }
                } else if (gen == emergencyGen) {
                journal("WARP: движок не поднялся за 45 с — регистрация через него пропущена");
                }
            }
        if (a == null) {
            if (gen == emergencyGen) journal("WARP: регистрация релея не удалась (" + lastErr + "); Discord через движок, повтор при следующем включении");
            return;
            }
        final WarpAccount.Account fa = a;
        ui.post(() -> upgradeToWarp(cfg, fa, gen));
        }
    boolean awaitEnginePort(int port, int waitMs, int gen) {
        long end = System.currentTimeMillis() + waitMs;
        while (System.currentTimeMillis() < end) {
            if (gen != emergencyGen) return false;
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", port), 400);
                return true;
                } catch (Exception e) {
                try { Thread.sleep(500); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); return false; }
                }
            }
        return false;
        }
    void upgradeToWarp(JSONObject cfg, WarpAccount.Account warp, int gen) {
        if (isFinishing() || isDestroyed()) return;
        if (gen != emergencyGen || !VpnTunnelService.active) {
            journal("WARP: аккаунт готов, но VPN уже выключен — релей применится при следующем включении");
            return;
            }
        final String preparedText;
        final boolean masque;
        try {
            JSONObject prepared = new JSONObject(cfg.toString());
            masque = applyWarp(prepared, warp);
            if (!masque) { journal("WARP: релей выключен (тест движка B2), остаюсь на движке"); return; }
            preparedText = prepared.toString();
            } catch (Exception e) {
            journal("WARP: не смог собрать конфиг релея (" + safeError(e) + "), остаюсь на движке");
            return;
            }
        journal("WARP: релей зарегистрирован, перезапуск с релеем для Discord…");
        VpnTunnelService.state = "Подключение…";
        VpnTunnelService.detail = "Применяю релей Cloudflare для Discord";
        final long beforeStamp = VpnTunnelService.lastStopAt;
        try { startService(new Intent(this, VpnTunnelService.class).setAction(VpnTunnelService.STOP)); }
        catch (Exception e) { stopService(new Intent(this, VpnTunnelService.class)); }
        final long stopSentAt = android.os.SystemClock.elapsedRealtime();
        final long deadline = stopSentAt + 15000;
        final long[] ourStamp = {0};
        ui.postDelayed(new Runnable() {
            public void run() {
                if (isFinishing() || isDestroyed()) return;
                if (gen != emergencyGen) { journal("WARP: запуск релея отменён (VPN остановлен)"); return; }
                long now = android.os.SystemClock.elapsedRealtime();
                if (now > deadline) { journal("WARP: не дождался остановки сервиса за 15 с — релей применится при следующем включении"); return; }
                if (VpnTunnelService.active) { ui.postDelayed(this, 250); return; }
                if (ourStamp[0] == 0) {
                    if (VpnTunnelService.lastStopAt == beforeStamp && now - stopSentAt < 3000) { ui.postDelayed(this, 250); return; }
                    ourStamp[0] = VpnTunnelService.lastStopAt;
                    ui.postDelayed(this, 250);
                    return;
                    }
                if (VpnTunnelService.lastStopAt != ourStamp[0]) { journal("WARP: запуск релея отменён (остановка пользователем)"); return; }
                try {
                    File f = new File(getCacheDir(), "vpn-config.json");
                    try (FileOutputStream out = new FileOutputStream(f)) {
                        out.write(preparedText.getBytes(StandardCharsets.UTF_8));
                        out.getFD().sync();
                        }
                    VpnTunnelService.selectedKey = "LOCAL_DPI";
                    VpnTunnelService.state = "Подключение…";
                    VpnTunnelService.detail = "Запускаю локальный обход DPI с релеем";
                    vpnRequestPending = true;
                    startForegroundService(new Intent(MainActivity.this, VpnTunnelService.class).setAction(VpnTunnelService.START).putExtra("dpi_mode", true).putExtra("scout_profile", selectedEmergencyProfile).putExtra("skip_tg_startup", prefs.getBoolean("skip_tg_startup", false)).putExtra("check_instagram", prefs.getBoolean("check_instagram", true)).putExtra("dpi_strategy", prefs.getInt("dpi_strategy", 1)).putExtra("dpi_preview_fix", prefs.getBoolean("dpi_preview_fix", true)).putExtra("dpi_discord_fix", prefs.getBoolean("dpi_discord_fix", true)).putExtra("dns_xray", true).putExtra("masque", masque));
                    journal("WARP: релей Discord включён (Cloudflare); YouTube прежним путём");
                    ui.postDelayed(() -> {
                        vpnRequestPending = false; if (!VpnTunnelService.active && VpnTunnelService.state.equals("Подключение…") && "LOCAL_DPI".equals(VpnTunnelService.selectedKey)) {
                            VpnTunnelService.state = "Ошибка VPN"; VpnTunnelService.selectedKey = ""; VpnTunnelService.detail = "Экстренный режим не запустился"; new File(getCacheDir(), "vpn-config.json").delete(); }
                        }, 3000);
                    } catch (Exception e) {
                    vpnRequestPending = false;
                    VpnTunnelService.selectedKey = "";
                    VpnTunnelService.state = "Ошибка VPN";
                    VpnTunnelService.detail = "Экстренный режим не запустился";
                    journal("WARP: перезапуск с релеем не удался (" + safeError(e) + "); включите VPN снова — аккаунт уже сохранён");
                    }
                }
            }, 250);
        }
    void requestVpn(String link) {
        if (running || speedRunning) {
            Toast.makeText(this, "Остановите сканирование и тест скорости", Toast.LENGTH_LONG).show();
            return;
            }
        if (vpnRequestPending) {
            Toast.makeText(this, "Дождитесь завершения подключения", Toast.LENGTH_SHORT).show();
            return;
            }
        if (VpnTunnelService.active) {
            switchVpn(link);
            return;
            }
        try {
            parse(link);
            pendingVpnLink = link;
            Intent permission = android.net.VpnService.prepare(this);
            if (permission != null) {
                vpnRequestPending = true;
                startActivityForResult(permission, 8741);
                } else beginVpn(link);
            } catch (Exception e) {
            pendingVpnLink = null;
            vpnRequestPending = false;
            Toast.makeText(this, "Профиль не поддерживается приложением", Toast.LENGTH_LONG).show();
            }
        }
    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == 8742) {
            vpnRequestPending = false;
            if (resultCode == RESULT_OK) beginEmergency();
            else Toast.makeText(this, "Разрешение VPN не получено", Toast.LENGTH_LONG).show();
            return;
            }
        if (requestCode == 8741) {
            vpnRequestPending = false;
            String link = pendingVpnLink;
            pendingVpnLink = null;
            if (resultCode == RESULT_OK && link != null) beginVpn(link);
            else {
                new File(getCacheDir(), "vpn-config.json").delete();
                Toast.makeText(this, "Разрешение VPN не получено", Toast.LENGTH_LONG).show();
                }
            }
        }
    void beginVpn(String link) {
        if (running || speedRunning || VpnTunnelService.active) {
            Toast.makeText(this, "Сначала остановите текущую проверку или VPN", Toast.LENGTH_LONG).show();
            return;
            }
        try {
            Parsed p = parse(link);
            JSONObject socks = new JSONObject().put("tag", "tun-socks").put("listen", "127.0.0.1").put("port", 19991).put("protocol", "socks").put("settings", new JSONObject().put("auth", "noauth").put("udp", true));
            JSONObject http = new JSONObject().put("listen", "127.0.0.1").put("port", 19992).put("protocol", "http");
            p.config.put("inbounds", new JSONArray().put(socks).put(http));
            boolean xrayDns = prefs.getBoolean("vpn_dns_xray", true);
            if (xrayDns) {
                p.config.put("dns", new JSONObject().put("servers", new JSONArray().put("https://1.1.1.1/dns-query").put("https://8.8.8.8/dns-query")));
                p.config.getJSONArray("outbounds").put(new JSONObject().put("tag", "dns-out").put("protocol", "dns"));
                JSONObject dnsRule = new JSONObject().put("type", "field").put("inboundTag", new JSONArray().put("tun-socks")).put("port", "53").put("network", "tcp,udp").put("outboundTag", "dns-out");
                p.config.put("routing", new JSONObject().put("rules", new JSONArray().put(dnsRule)));
                }
            File f = new File(getCacheDir(), "vpn-config.json");
            try(FileOutputStream out = new FileOutputStream(f)) {
                out.write(p.config.toString().getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
                }
            VpnTunnelService.selectedKey = historyKey(link);
            VpnTunnelService.state = "Подключение…";
            VpnTunnelService.detail = "Проверка сервера";
            vpnRequestPending = true;
            startForegroundService(new Intent(this, VpnTunnelService.class).setAction(VpnTunnelService.START).putExtra("dns_xray", xrayDns));
            ui.postDelayed(() -> {
                vpnRequestPending = false; if (!VpnTunnelService.active && VpnTunnelService.state.equals("Подключение…")) {
                    VpnTunnelService.state = "Ошибка VPN"; VpnTunnelService.selectedKey = ""; VpnTunnelService.detail = "Сервис не запустился"; new File(getCacheDir(), "vpn-config.json").delete(); }
                }, 3000);
            journal("VPN: запрошено подключение · DNS " + (xrayDns ? "Xray DoH" : "MapDNS"));
            } catch (Exception e) {
            vpnRequestPending = false;
            new File(getCacheDir(), "vpn-config.json").delete();
            VpnTunnelService.state = "Ошибка VPN";
            VpnTunnelService.selectedKey = "";
            VpnTunnelService.detail = "Не удалось подготовить профиль";
            journal("VPN: ошибка подготовки, " + safeError(e));
            Toast.makeText(this, "Не удалось подготовить профиль", Toast.LENGTH_LONG).show();
            }
        }
    void switchVpn(String link) {
        vpnRequestPending = true;
        stopOwnVpn();
        long end = android.os.SystemClock.elapsedRealtime() + 15000;
        ui.postDelayed(new Runnable() {
            public void run() {
                if (isFinishing() || isDestroyed()) {
                    vpnRequestPending = false; return; }
                if (VpnTunnelService.active) {
                    if (android.os.SystemClock.elapsedRealtime() > end) {
                        vpnRequestPending = false; Toast.makeText(MainActivity.this, "Не удалось отключить прежнее VPN", Toast.LENGTH_LONG).show(); return; }
                    ui.postDelayed(this, 250); return; }
                vpnRequestPending = false; beginVpn(link); }
            }, 400);
        }
    void stopOwnVpn() {
        emergencyGen++;
        if (!VpnTunnelService.active) return;
        VpnTunnelService.state = "Отключение…";
        try {
            startService(new Intent(this, VpnTunnelService.class).setAction(VpnTunnelService.STOP));
            journal("VPN: запрошено отключение");
            } catch (Exception e) {
            stopService(new Intent(this, VpnTunnelService.class));
            }
        }
    volatile boolean speedRunning = false, speedCancelled = false;
    void toggleBulkSpeed() {
        if (speedRunning) {
            speedCancelled = true;
            speedAll.setText("Останавливаю тест…");
            speedAll.setEnabled(false);
            return;
            }
        if (running) {
            Toast.makeText(this, "Дождитесь завершения или остановите сканирование", Toast.LENGTH_LONG).show();
            return;
            }
        if (!networkGood()) {
            Toast.makeText(this, "Отключите VPN и Wi-Fi; включите мобильную сеть", Toast.LENGTH_LONG).show();
            return;
            }
        ArrayList < DisplayRow > targets = new ArrayList < > ();
        for (DisplayRow r : rows.values()) if (included(r.link)) targets.add(r);
        if (targets.isEmpty()) {
            Toast.makeText(this, "Нет результатов после фильтров", Toast.LENGTH_SHORT).show();
            return;
            }
        speedRunning = true;
        speedCancelled = false;
        speedAll.setText("■    Остановить тест скорости");
        journal("Массовый тест скорости: профилей " + targets.size() + ", параллельно до 4");
        java.util.concurrent.atomic.AtomicInteger next = new java.util.concurrent.atomic.AtomicInteger(), done = new java.util.concurrent.atomic.AtomicInteger(), okSpeed = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.ConcurrentHashMap < String, java.util.concurrent.atomic.AtomicInteger > reasons = new java.util.concurrent.ConcurrentHashMap < > ();
        int count = Math.min(4, targets.size());
        java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(count);
        for (int slot = 0; slot < count; slot ++) {
            final int lane = slot;
            new Thread(() -> {
                try {
                    while (!speedCancelled) {
                        int idx = next.getAndIncrement(); if (idx >= targets.size()) break; DisplayRow item = targets.get(idx); ui.post(() -> setSpeedRow(item, "Скорость: проверяю…")); String result; try {
                            result = speedTest(item.link, lane); } catch (Exception e) {
                            result = "Ошибка: " + safeError(e); }
                        final String outcome = result; boolean success = outcome.startsWith("Загружено"); if (success) okSpeed.incrementAndGet(); else {
                            String reason = outcome.length() > 180 ? outcome.substring(0, 180) : outcome; reasons.computeIfAbsent(reason, k -> new java.util.concurrent.atomic.AtomicInteger()).incrementAndGet(); }
                        int finished = done.incrementAndGet(); String speedText; double parsedSpeed = - 1; if (success) {
                            int a = outcome.indexOf("Примерная скорость: "); int b = outcome.indexOf("\n", a); speedText = a >= 0 ? "Скорость: " + outcome.substring(a + "Примерная скорость: ".length(), b < 0 ? outcome.length() : b).trim() : "Скорость измерена"; try {
                                java.util.regex.Matcher m = java.util.regex.Pattern.compile("([0-9]+(?:[.,][0-9]+)?)").matcher(speedText); if (m.find()) parsedSpeed = Double.parseDouble(m.group(1).replace(',', '.')); } catch (Exception ignored) {
                                }
                            } else speedText = "Скорость: " + outcome.replace('\n', ' '); final String text = speedText; final double measured = parsedSpeed; final String speedState = success ? "ok" : ((speedCancelled || outcome.equals("остановлено")) ? "cancelled" : "error"); ui.post(() -> {
                            item.speedState = speedState; item.speedMbps = measured; setSpeedRow(item, text); if (speedRunning && !speedCancelled) speedAll.setText("■    Скорость: " + finished + " / " + targets.size()); }); }
                    } finally {
                    latch.countDown(); }
                }, "speed-" + slot).start();
            }
        new Thread(() -> {
            try {
                latch.await(); } catch (InterruptedException e) {
                Thread.currentThread().interrupt(); }
            int finished = done.get(), success = okSpeed.get(); boolean stopped = speedCancelled; journal("Массовый тест скорости: проверено " + finished + "/" + targets.size() + ", успешно " + success + ", без успешного результата " + (finished - success) + ", остановлено " + stopped); for (java.util.Map.Entry < String, java.util.concurrent.atomic.AtomicInteger > e : reasons.entrySet()) journal("Тест скорости: " + e.getKey() + " · " + e.getValue().get()); ui.post(() -> {
                speedRunning = false; speedCancelled = false; speedAll.setEnabled(true); speedAll.setText("⇣    Проверить скорость всех"); if (sortSpeed && !isFinishing() && !isDestroyed()) refreshResults(); if (!isFinishing() && !isDestroyed()) Toast.makeText(this, "Тест скорости: " + success + " из " + finished + " успешно", Toast.LENGTH_LONG).show(); }); }).start();
        }
    final Runnable speedSortRefresh = () -> {
        if (!isFinishing() && !isDestroyed() && sortSpeed) refreshResults();
        };
    void setSpeedRow(DisplayRow r, String value) {
        DisplayRow current = rows.get(r.link.split("#", 2) [ 0]);
        if (current != r) return;
        r.speed = value;
        if (r.speedView != null) r.speedView.setText(value);
        }
    String speedTest(String link, int slot) throws Exception {
        if (!networkGood()) return "Мобильная сеть изменилась или включён VPN.";
        Parsed p = parse(link);
        int port = 20150 + slot;
        File f = new File(getCacheDir(), "speed-test-" + slot + ".json"), log = new File(getCacheDir(), "speed-test-" + slot + ".log");
        p.config.getJSONArray("inbounds").getJSONObject(0).put("port", port);
        try(FileOutputStream out = new FileOutputStream(f)) {
            out.write(p.config.toString().getBytes(StandardCharsets.UTF_8));
            }
        java.lang.Process proc = null;
        try {
            try(ServerSocket check = new ServerSocket()) {
                check.bind(new InetSocketAddress("127.0.0.1", port));
                }
            File exe = new File(getApplicationInfo().nativeLibraryDir, "libxray.so");
            proc = new ProcessBuilder(exe.getAbsolutePath(), "run", "-c", f.getAbsolutePath()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(log)).start();
            long readyUntil = android.os.SystemClock.elapsedRealtime() + 4000;
            boolean ready = false;
            while (proc.isAlive() && !speedCancelled && android.os.SystemClock.elapsedRealtime() < readyUntil) {
                try(Socket sock = new Socket()) {
                    sock.connect(new InetSocketAddress("127.0.0.1", port), 150);
                    ready = true;
                    break;
                    } catch (Exception e) {
                    Thread.sleep(50);
                    }
                }
            if (speedCancelled) return "остановлено";
            if (!ready || !proc.isAlive()) return xrayFailure(proc, log, ready);
            StringBuilder errors = new StringBuilder();
            String[] endpoints = {
                "https://speed.cloudflare.com/__down?bytes=300000", "https://proof.ovh.net/files/1Mb.dat" };
            String[] names = {
                "Cloudflare", "OVH" };
            for (int endpoint = 0; endpoint < endpoints.length; endpoint ++) {
                if (speedCancelled) return "остановлено";
                if (!networkGood()) return "Мобильная сеть изменилась или включён VPN.";
                long started = android.os.SystemClock.elapsedRealtime();
                HttpURLConnection c = null;
                String reason = "";
                try {
                    c = (HttpURLConnection) new URL(endpoints[ endpoint]).openConnection(new java.net.Proxy(java.net.Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
                    c.setConnectTimeout(8000);
                    c.setReadTimeout(5000);
                    c.setInstanceFollowRedirects(false);
                    c.setRequestProperty("Cache-Control", "no-cache");
                    c.setRequestProperty("Accept-Encoding", "identity");
                    if (endpoint == 1) c.setRequestProperty("Range", "bytes=0-299999");
                    int code = c.getResponseCode();
                    if (code != 200 && code != 206) reason = "HTTP " + code;
                    else {
                        String type = c.getContentType();
                        if (type != null && type.toLowerCase(Locale.ROOT).contains("text/html")) reason = "вместо данных получена HTML-страница";
                        else {
                            long n = 0;
                            try(InputStream input = c.getInputStream()) {
                                byte[] buf = new byte[ 8192];
                                int k;
                                while (n < 300000 && (k = input.read(buf, 0, (int) Math.min(buf.length, 300000 - n))) > 0) {
                                    n += k;
                                    if (speedCancelled) return "остановлено";
                                    if (!networkGood()) return "Мобильная сеть изменилась или включён VPN.";
                                    if (android.os.SystemClock.elapsedRealtime() - started > 15000) {
                                        reason = "превышено 15 с";
                                        break;
                                        }
                                    }
                                }
                            long elapsed = Math.max(1, android.os.SystemClock.elapsedRealtime() - started);
                            if (reason.isEmpty() && n < 294000) reason = "получено только " + (n / 1000) + " КБ";
                            if (reason.isEmpty()) {
                                double mbps = n * 8.0 / elapsed / 1000.0;
                                return String.format(Locale.getDefault(), "Загружено %d КБ за %.1f с.\nПримерная скорость: %.2f Мбит/с.\nПлощадка: %s. Скорость зависит от выбранной площадки и текущей нагрузки.", n / 1000, elapsed / 1000.0, mbps, names[ endpoint]);
                                }
                            }
                        }
                    } catch (Exception e) {
                    reason = safeError(e);
                    } finally {
                    if (c != null) c.disconnect();
                    }
                if (errors.length() > 0) errors.append(" · ");
                errors.append(names[ endpoint]).append(": ").append(reason.isEmpty() ? "неизвестная ошибка" : reason);
                }
            return "Не измерено: " + errors + ". Ошибка теста не означает, что сервер не работает.";
            } finally {
            if (proc != null) {
                try {
                    ProcessTermination.stop(proc, 1000);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    } catch (Exception ignored) {
                    }
                }
            f.delete();
            log.delete();
            }
        }
    static class Parsed {
        JSONObject config;
        String name, host, security, transport, proto, exitCountry = "", exitCode = "", geoSource = "";
        boolean confirmed = false;
        int port;
        }
    String q(Uri u, String key, String fallback) {
        String v = u.getQueryParameter(key);
        return v == null || v.isEmpty() ? fallback : v;
        }
    Parsed parse(String link) throws Exception {
        Uri u = Uri.parse(link);
        Parsed p = new Parsed();
        p.proto = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        p.host = u.getHost();
        p.port = u.getPort();
        if (p.host == null || p.port < 1 || p.port > 65535) throw new Exception("нет корректного адреса или порта");
        p.name = u.getFragment();
        if (p.name == null || p.name.isEmpty()) p.name = p.host;
        p.security = q(u, "security", p.proto.equals("trojan") ? "tls" : "none").toLowerCase(Locale.ROOT);
        p.transport = q(u, "type", "tcp").toLowerCase(Locale.ROOT);
        if (p.transport.equals("splithttp")) p.transport = "xhttp";
        String auth = u.getUserInfo();
        if (auth == null || auth.isEmpty()) throw new Exception("нет данных авторизации");
        JSONObject outbound = new JSONObject().put("protocol", p.proto.equals("ss") ? "shadowsocks" : p.proto);
        JSONObject settings = new JSONObject();
        if (p.proto.equals("vless")) {
            JSONObject user = new JSONObject().put("id", auth).put("encryption", q(u, "encryption", "none"));
            String flow = q(u, "flow", "");
            if (!flow.isEmpty()) user.put("flow", flow);
            settings.put("vnext", new JSONArray().put(new JSONObject().put("address", p.host).put("port", p.port).put("users", new JSONArray().put(user))));
            } else if (p.proto.equals("trojan")) {
            settings.put("servers", new JSONArray().put(new JSONObject().put("address", p.host).put("port", p.port).put("password", auth)));
            } else if (p.proto.equals("ss")) {
            if (u.getQueryParameter("plugin") != null) throw new Exception("плагин Shadowsocks не поддерживается");
            String a = auth;
            if (!a.contains(":")) a = decode(a);
            int i = a.indexOf(':');
            if (i < 1) throw new Exception("не удалось разобрать шифр или пароль Shadowsocks");
            settings.put("servers", new JSONArray().put(new JSONObject().put("address", p.host).put("port", p.port).put("method", a.substring(0, i)).put("password", a.substring(i + 1))));
            } else throw new Exception("неподдерживаемый протокол");
        outbound.put("settings", settings);
        JSONObject stream = new JSONObject().put("network", p.transport.equals("raw") ? "tcp" : p.transport).put("security", p.security);
        String sni = q(u, "sni", p.host), fp = q(u, "fp", "chrome");
        if (p.security.equals("tls")) {
            JSONObject t = new JSONObject().put("serverName", sni).put("fingerprint", fp).put("allowInsecure", false);
            String alpn = q(u, "alpn", "");
            if (!alpn.isEmpty()) t.put("alpn", new JSONArray(Arrays.asList(alpn.split(","))));
            stream.put("tlsSettings", t);
            } else if (p.security.equals("reality")) {
            stream.put("realitySettings", new JSONObject().put("serverName", sni).put("fingerprint", fp).put("publicKey", q(u, "pbk", "")).put("shortId", q(u, "sid", "")).put("spiderX", q(u, "spx", "/")));
            } else if (!p.security.equals("none")) throw new Exception("неподдерживаемый тип защиты");
        String host = q(u, "host", p.host), path = q(u, "path", "/");
        if (p.transport.equals("ws")) stream.put("wsSettings", new JSONObject().put("path", path).put("headers", new JSONObject().put("Host", host)));
        else if (p.transport.equals("grpc")) stream.put("grpcSettings", new JSONObject().put("serviceName", q(u, "serviceName", "")).put("multiMode", q(u, "mode", "").equals("multi")));
        else if (p.transport.equals("httpupgrade")) stream.put("httpupgradeSettings", new JSONObject().put("path", path).put("host", host));
        else if (p.transport.equals("xhttp")) stream.put("xhttpSettings", new JSONObject().put("path", path).put("host", host).put("mode", q(u, "mode", "auto")));
        else if (!p.transport.equals("tcp") && !p.transport.equals("raw")) throw new Exception("неподдерживаемый транспорт");
        outbound.put("streamSettings", stream);
        p.config = new JSONObject().put("log", new JSONObject().put("loglevel", "warning")).put("inbounds", new JSONArray().put(new JSONObject().put("listen", "127.0.0.1").put("port", 19876).put("protocol", "http"))).put("outbounds", new JSONArray().put(outbound));
        return p;
        }
    final ConcurrentHashMap < String, String > geoCache = new ConcurrentHashMap < > ();
    String tagFlag(String tag) {
        if (tag == null) return "";
        LinkedHashSet < String > codes = new LinkedHashSet < > ();
        for (int i = 0; i < tag.length();) {
            int c = tag.codePointAt(i);
            i += Character.charCount(c);
            if (c >= 0x1f1e6 && c <= 0x1f1ff && i < tag.length()) {
                int d = tag.codePointAt(i);
                if (d >= 0x1f1e6 && d <= 0x1f1ff) {
                    i += Character.charCount(d);
                    String code = "" + (char) ('A' + c - 0x1f1e6) + (char) ('A' + d - 0x1f1e6);
                    if (Arrays.asList(Locale.getISOCountries()).contains(code)) codes.add(code);
                    }
                }
            }
        return codes.size() == 1 ? codes.iterator().next() : "";
        }
    String inputGeo(String host, int ms) {
        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            InetAddress selected = null;
            for (InetAddress a : addresses) if (a.getAddress().length == 4 && !a.isAnyLocalAddress() && !a.isLoopbackAddress() && !a.isLinkLocalAddress() && !a.isSiteLocalAddress() && !a.isMulticastAddress()) {
                selected = a;
                break;
                }
            if (selected == null) return "";
            String ip = selected.getHostAddress();
            String cached = geoCache.get(ip);
            if (cached != null) return cached;
            HttpURLConnection c = (HttpURLConnection) new URL("https://ipwho.is/" + ip).openConnection(java.net.Proxy.NO_PROXY);
            try {
                c.setConnectTimeout(Math.min(ms, 2500));
                c.setReadTimeout(Math.min(ms, 2500));
                if (c.getResponseCode() != 200) return "";
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                try(InputStream in = c.getInputStream()) {
                    byte[] buf = new byte[ 1024];
                    int n;
                    while ((n = in.read(buf)) > 0 && out.size() < 32768) out.write(buf, 0, n);
                    }
                JSONObject j = new JSONObject(out.toString("UTF-8"));
                String code = j.optBoolean("success") ? j.optString("country_code", "").toUpperCase(Locale.ROOT) : "";
                if (!code.matches("[A-Z]{2}") || !Arrays.asList(Locale.getISOCountries()).contains(code)) return "";
                geoCache.put(ip, code);
                return code;
                } finally {
                c.disconnect();
                }
            } catch (Exception e) {
            return "";
            }
        }
    void resolveCountry(Parsed p, boolean white, int ms) {
        if (p.exitCode != null && p.exitCode.matches("[A-Z]{2}") && Arrays.asList(Locale.getISOCountries()).contains(p.exitCode)) {
            p.geoSource = "выходной IP";
            return;
            }
        p.exitCode = "";
        String tag = tagFlag(p.name);
        if (white && !tag.isEmpty()) {
            p.exitCode = tag;
            p.geoSource = "по названию, приблизительно";
            return;
            }
        String input = inputGeo(p.host, ms);
        if (!input.isEmpty()) {
            p.exitCode = input;
            p.geoSource = "IP входного сервера";
            return;
            }
        if (!tag.isEmpty()) {
            p.exitCode = tag;
            p.geoSource = "по названию, приблизительно";
            }
        }
    String countryLabel(Parsed p) {
        if (p.exitCode == null || !p.exitCode.matches("[A-Z]{2}")) return "Страна не определена";
        String flag = new String(Character.toChars(0x1f1e6 + p.exitCode.charAt(0) - 'A')) + new String(Character.toChars(0x1f1e6 + p.exitCode.charAt(1) - 'A'));
        String en = new Locale("en", p.exitCode).getDisplayCountry(Locale.ENGLISH);
        return flag + " " + en;
        }
    void migrateBaseNames() {
        try {
            ArrayList < String > list = loadBase();
            if (list.isEmpty()) return;
            seedGroupCounts();
            ArrayList < String > out = new ArrayList < > ();
            boolean changed = false;
            for (String link : list) {
                String result = link;
                try {
                    Parsed p = parse(link);
                    String name = p.name == null ? "" : p.name;
                    boolean modern = (name.startsWith("🔑") || name.startsWith("🔒") || name.startsWith("⚠")) && name.matches("(?s).*#[0-9]+$") && !name.contains("выходной IP") && !name.contains("приблизительно") && !name.contains("входного сервера");
                    if (!modern) {
                        p.exitCode = tagFlag(name);
                        boolean ip = name.contains("Белые списки (IP)");
                        result = renameLink(link, p, ip);
                        changed = true;
                        }
                    } catch (Exception ignored) {
                    }
                out.add(result);
                }
            if (changed) saveBase(out);
            } catch (Exception ignored) {
            }
        }
    final HashMap < String, Integer > groupCounts = new HashMap < > ();
    void seedGroupCounts() {
        groupCounts.clear();
        for (String link : loadBase()) {
            try {
                String name = Uri.parse(link).getFragment();
                if (name == null) continue;
                String code = tagFlag(name);
                if (code.isEmpty()) continue;
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("#([0-9]+)$").matcher(name);
                if (!m.find()) continue;
                String group = (name.contains("Белые списки (IP)") ? "ip|" : "") + code;
                int n = Integer.parseInt(m.group(1));
                groupCounts.put(group, Math.max(groupCounts.containsKey(group) ? groupCounts.get(group) : 0, n));
                } catch (Exception ignored) {
                }
            }
        }
    synchronized String renameLink(String link, Parsed p, boolean white) {
        String country = countryLabel(p);
        if (country.equals("Страна не определена")) country = "🌐 Unknown";
        String flag = country.substring(0, country.offsetByCodePoints(0, country.startsWith("🌐") ? 1 : 2));
        String rest = country.substring(flag.length()).trim();
        String group = (white ? "ip|" : "") + p.exitCode;
        int n = groupCounts.containsKey(group) ? groupCounts.get(group) + 1 : 1;
        groupCounts.put(group, n);
        String level = securityLevel(link);
        String icon = level.equals("reality") ? "🔑" : level.equals("secure") ? "🔒" : "⚠️";
        String name = icon + " " + flag + " " + (white ? "Белые списки (IP) | " : "") + rest + " #" + n;
        return link.split("#", 2) [ 0] + "#" + Uri.encode(name);
        }
    String xrayFailure(java.lang.Process process, File log, boolean ready) {
        StringBuilder b = new StringBuilder();
        try(BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(log), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null && b.length() < 32768) b.append(line.toLowerCase(Locale.ROOT)).append(' ');
            } catch (Exception ignored) {
            }
        String raw = b.toString();
        String reason = !process.isAlive() ? "Xray завершился до старта" : "Xray не открыл порт за 3 сек.";
        String cause = "неизвестная причина (сырой журнал не сохраняется)";
        if (raw.contains("address already in use")) cause = "локальный порт занят";
        else if (raw.contains("unknown cipher") || raw.contains("unsupported cipher") || raw.contains("unknown method")) cause = "неподдерживаемый шифр Shadowsocks";
        else if (raw.contains("invalid uuid") || raw.contains("invalid user id") || raw.contains("invalid id")) cause = "неверный идентификатор пользователя";
        else if (raw.contains("reality") && (raw.contains("empty \"password\"") || raw.contains("empty password") || raw.contains("invalid public key") || raw.contains("invalid key") || raw.contains("invalid short id") || raw.contains("invalid password"))) cause = "Reality: отсутствует или некорректен ключ/параметр";
        else if (raw.contains("unknown protocol") || raw.contains("unknown outbound")) cause = "неподдерживаемый протокол";
        else if (raw.contains("unknown transport") || raw.contains("unsupported transport")) cause = "неподдерживаемый транспорт";
        else if (raw.contains("failed to build reality")) cause = "не удалось создать настройки Reality";
        else if (raw.contains("failed to build stream settings")) cause = "ошибка настроек транспорта или защиты";
        else if (raw.contains("failed to build outbound handler")) cause = "ошибка параметров протокола";
        else if (raw.contains("failed to build outbound")) cause = "ошибка параметров исходящего подключения";
        else if (raw.contains("failed to load config") || raw.contains("failed to load configuration")) cause = "не удалось загрузить конфигурацию";
        return reason + " · " + cause;
        }
    ProbeResult probe(JSONObject cfg, int ms, int repeat, int slot) throws Exception {
        ProbeResult result = new ProbeResult();
        int port = 20000 + slot;
        cfg.getJSONArray("inbounds").getJSONObject(0).put("port", port);
        File f = new File(getCacheDir(), "probe-" + slot + ".json"), log = new File(getCacheDir(), "xray-" + slot + ".log");
        try(FileOutputStream out = new FileOutputStream(f)) {
            out.write(cfg.toString().getBytes(StandardCharsets.UTF_8));
            }
        File exe = new File(getApplicationInfo().nativeLibraryDir, "libxray.so");
        java.lang.Process p = null;
        try {
            try(ServerSocket check = new ServerSocket()) {
                check.bind(new InetSocketAddress("127.0.0.1", port));
                }
            p = new ProcessBuilder(exe.getAbsolutePath(), "run", "-c", f.getAbsolutePath()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.to(log)).start();
            long until = android.os.SystemClock.elapsedRealtime() + 3000;
            boolean ready = false;
            while (android.os.SystemClock.elapsedRealtime() < until && p.isAlive() && !cancelled && !Thread.currentThread().isInterrupted()) {
                try(Socket sock = new Socket()) {
                    sock.connect(new InetSocketAddress("127.0.0.1", port), 150);
                    ready = true;
                    break;
                    } catch (Exception e) {
                    Thread.sleep(50);
                    }
                }
            if (!ready || !p.isAlive()) {
                result.reason = xrayFailure(p, log, ready);
                return result;
                }
            for (int i = 0; i < repeat; i ++) {
                if (cancelled || !networkGood() || Thread.currentThread().isInterrupted()) return result;
                boolean passedTarget = false;
                StringBuilder targetErrors = new StringBuilder();
                int targetIndex = 0;
                for (String target : new String[] {
                    "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204" }) {
                    if (cancelled || Thread.currentThread().isInterrupted()) return result;
                    String targetName = targetIndex ++ == 0 ? "Google" : "Cloudflare";
                    String failure = "неизвестная ошибка";
                    try {
                        long t0 = android.os.SystemClock.elapsedRealtime();
                        HttpURLConnection c = (HttpURLConnection) new URL(target).openConnection(new java.net.Proxy(java.net.Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
                        try {
                            c.setConnectTimeout(ms);
                            c.setReadTimeout(ms);
                            c.setInstanceFollowRedirects(false);
                            int code = c.getResponseCode();
                            if (code == 204) {
                                result.delay = (int) (android.os.SystemClock.elapsedRealtime() - t0);
                                passedTarget = true;
                                break;
                                }
                            failure = "HTTP " + code;
                            } finally {
                            c.disconnect();
                            }
                        } catch (Exception e) {
                        failure = safeError(e);
                        }
                    if (targetErrors.length() > 0) targetErrors.append(" · ");
                    targetErrors.append(targetName).append(": ").append(failure);
                    }
                if (!passedTarget) {
                    result.confirmFailure = true;
                    result.reason = "HTTPS: " + targetErrors;
                    return result;
                    }
                }
            result.valid = true;
            result.reason = "успех";
            try {
                if (cancelled || Thread.currentThread().isInterrupted()) return result;
                HttpURLConnection g = (HttpURLConnection) new URL("https://ipwho.is/").openConnection(new java.net.Proxy(java.net.Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
                try {
                    g.setConnectTimeout(ms);
                    g.setReadTimeout(ms);
                    if (g.getResponseCode() == 200) {
                        ByteArrayOutputStream out = new ByteArrayOutputStream();
                        try(InputStream in = g.getInputStream()) {
                            byte[] b = new byte[ 2048];
                            int n;
                            while ((n = in.read(b)) > 0 && out.size() < 65536) out.write(b, 0, n);
                            }
                        JSONObject j = new JSONObject(out.toString("UTF-8"));
                        if (j.optBoolean("success")) {
                            result.code = j.optString("country_code", "").toUpperCase(Locale.ROOT);
                            result.country = j.optString("country", "");
                            }
                        }
                    } finally {
                    g.disconnect();
                    }
                } catch (Exception ignored) {
                }
            return result;
            } finally {
            if (p != null) {
                try {
                    ProcessTermination.stop(p, 1000);
                    } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    } catch (Exception ignored) {
                    }
                }
            f.delete();
            log.delete();
            }
        }
    }
