package org.telegram.messenger;

import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONObject;
import org.telegram.tgnet.TLRPC;
import org.telegram.ui.ActionBar.Theme;
import org.telegram.ui.Components.AvatarDrawable;
import org.telegram.ui.Components.BackupImageView;
import org.telegram.ui.Components.LayoutHelper;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Online «تبلیغات» rows, controlled from the OwpenGram panel.
 * Placement "list" = top of chat list, "bottom" = bottom of
 * channel/group conversations. Config is fetched over HTTPS and
 * cached for offline use; disabling in the panel removes the row
 * without a new APK.
 */
public final class HamGapAds {
    private static final String CONFIG_URL = "https://194-32-214-17.sslip.io/hamgap-ads/config";
    private static final String PREFS = "hamgap_ads";
    private static JSONObject cachedConfig;
    private static long lastFetch;

    public interface ClickListener {
        void onAdClick(long channelId, String username);
    }

    private HamGapAds() {
    }

    public static View createRow(Context context, int account, String placement,
                                 long currentDialogId, ClickListener listener) {
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(AndroidUtilities.dp(12), AndroidUtilities.dp(6),
                AndroidUtilities.dp(12), AndroidUtilities.dp(6));
        row.setBackgroundColor(Theme.getColor(Theme.key_windowBackgroundWhite));
        BackupImageView avatar = new BackupImageView(context);
        avatar.setRoundRadius(AndroidUtilities.dp(23));
        row.addView(avatar, LayoutHelper.createLinear(46, 46));
        LinearLayout texts = new LinearLayout(context);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(context);
        title.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 16);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Theme.getColor(Theme.key_windowBackgroundWhiteBlackText));
        title.setSingleLine(true);
        TextView label = new TextView(context);
        label.setText("تبلیغات");
        label.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 13);
        label.setTextColor(Theme.getColor(Theme.key_windowBackgroundWhiteGrayText));
        texts.addView(title);
        texts.addView(label);
        row.addView(texts, LayoutHelper.createLinear(LayoutHelper.WRAP_CONTENT,
                LayoutHelper.WRAP_CONTENT, 12, 0, 0, 0));
        row.setVisibility(View.GONE);

        applyConfig(row, avatar, title, account, placement, currentDialogId, listener, loadCached(context));
        fetch(context, config -> AndroidUtilities.runOnUIThread(() ->
                applyConfig(row, avatar, title, account, placement, currentDialogId, listener, config)));
        return row;
    }

    private static void applyConfig(View row, BackupImageView avatar, TextView title,
                                    int account, String placement, long currentDialogId,
                                    ClickListener listener, JSONObject config) {
        try {
            if (config == null) {
                return;
            }
            JSONObject place = config.optJSONObject(placement);
            if (place == null && "list".equals(placement)) {
                place = config;
            }
            if (place == null || !place.optBoolean("enabled", false)) {
                row.setVisibility(View.GONE);
                return;
            }
            long channelId = place.optLong("channel_id", 0);
            if (channelId <= 0 || currentDialogId == -channelId) {
                row.setVisibility(View.GONE);
                return;
            }
            String name = place.optString("title", "");
            String username = place.optString("username", "");
            title.setText(name);
            TLRPC.Chat chat = MessagesController.getInstance(account).getChat(channelId);
            AvatarDrawable drawable = new AvatarDrawable();
            if (chat != null) {
                avatar.setForUserOrChat(chat, drawable);
            } else {
                drawable.setInfo(channelId, name, null);
                avatar.setImageDrawable(drawable);
            }
            row.setOnClickListener(v -> listener.onAdClick(channelId, username));
            row.setVisibility(View.VISIBLE);
        } catch (Exception e) {
            FileLog.e(e);
        }
    }

    private interface Callback {
        void onConfig(JSONObject config);
    }

    private static JSONObject loadCached(Context context) {
        if (cachedConfig != null) {
            return cachedConfig;
        }
        try {
            SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            String raw = prefs.getString("config", null);
            if (raw != null) {
                cachedConfig = new JSONObject(raw);
                return cachedConfig;
            }
        } catch (Exception ignore) {
        }
        return null;
    }

    private static void fetch(Context context, Callback callback) {
        long now = System.currentTimeMillis();
        if (cachedConfig != null && now - lastFetch < 60_000) {
            callback.onConfig(cachedConfig);
            return;
        }
        lastFetch = now;
        new Thread(() -> {
            try {
                HttpURLConnection conn = (HttpURLConnection) new URL(CONFIG_URL).openConnection();
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                StringBuilder sb = new StringBuilder();
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                        conn.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        sb.append(line);
                    }
                }
                JSONObject config = new JSONObject(sb.toString());
                cachedConfig = config;
                context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                        .edit().putString("config", sb.toString()).apply();
                callback.onConfig(config);
            } catch (Exception e) {
                FileLog.d("HamGapAds config fetch failed: " + e);
            }
        }, "hamgap-ads-fetch").start();
    }
}
