import pathlib, re, sys, os
root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TELEGRAM_SRC", "Telegram")).resolve()
HOST, PORT, DC = "194.32.214.17", 443, 2  # mahdi's own WebDade Iran server; 443 primary (ISP port filtering on 2398, 2026-12-31), fallbacks 80/5222/8443/2398 redirected server-side
KEY_LINES = [
 "MIIBCgKCAQEAyBJh1K4L7RqLPeASPQPTRL06wbhlDA4ECmMxaH8G159v2FuP/bb5",
 "60bhQstvMd/HDjwlMJBjLp4/sDftXbpS0KTrf/UuWqG1e3ebWMrslnPX4D7T3glf",
 "WSpzECXtuyfH3VA54jyHY/MySNfgdhOkzi/Gc3C22XDj5smt5cVdeEd58GJuXscZ",
 "k5FgXVuCrYycP93Wj8z1qd/HPRmrseMzch6/9xpLYN7o+7IcBFdsuGabVnGGSPUV",
 "9WH/ylbpqJ6DCTspjofQdmqSivynPePJYOs1rBAURAN7qeiryxGyicAMESne55iS",
 "N8idWVQCvdziv8IIqkqEuz+jVkDOKdDViQIDAQAB",
]
FINGERPRINT = "0x28efbb84cadc5375"

def cpp_key(indent):
    lines = [f'{indent}"-----BEGIN RSA PUBLIC KEY-----\\n"']
    lines += [f'{indent} "{l}\\n"' for l in KEY_LINES]
    lines += [f'{indent} "-----END RSA PUBLIC KEY-----"']
    return "\n".join(lines)

# 1. ConnectionsManager.cpp: initDatacenters, switchBackend, applyDnsConfig
p = root/"TMessagesProj/jni/tgnet/ConnectionsManager.cpp"
s = p.read_text()
new_init = f'''void ConnectionsManager::initDatacenters() {{
    // HamGap: single custom MTProto server (mahdi's own server).
    // Force-migrate persisted config: an update install keeps tgnet.dat
    // with the previous server's DC2 address + auth key, and the old
    // init only added DC2 when absent, so the app kept dialing the old
    // public test server and login spun forever (2026-12-31).
    for (auto it = datacenters.begin(); it != datacenters.end();) {{
        if (it->first != {DC}) {{
            it = datacenters.erase(it);
        }} else {{
            ++it;
        }}
    }}
    auto existing = datacenters.find({DC});
    if (existing == datacenters.end()) {{
        Datacenter *datacenter = new Datacenter(instanceNum, {DC});
        datacenter->addAddressAndPort("{HOST}", {PORT}, 0, "");
        datacenter->addAddressAndPort("{HOST}", 80, 0, "");
        datacenter->addAddressAndPort("{HOST}", 5222, 0, "");
        datacenter->addAddressAndPort("{HOST}", 8443, 0, "");
        datacenter->addAddressAndPort("{HOST}", 2398, 0, "");
        datacenters[{DC}] = datacenter;
    }} else {{
        Datacenter *datacenter = existing->second;
        TcpAddress *current = datacenter->getCurrentAddress(0);
        if (current == nullptr || current->address != "{HOST}" || current->port != {PORT}) {{
            if (current == nullptr || current->address != "{HOST}") {{
                datacenter->clearAuthKey(HandshakeTypeAll);
            }}
            std::vector<TcpAddress> addresses;
            addresses.emplace_back("{HOST}", {PORT}, 0, "");
            addresses.emplace_back("{HOST}", 80, 0, "");
            addresses.emplace_back("{HOST}", 5222, 0, "");
            addresses.emplace_back("{HOST}", 8443, 0, "");
            addresses.emplace_back("{HOST}", 2398, 0, "");
            datacenter->replaceAddresses(addresses, 0);
            datacenter->replaceAddresses(addresses, TcpAddressFlagTemp);
            std::vector<TcpAddress> empty;
            datacenter->replaceAddresses(empty, TcpAddressFlagIpv6);
            datacenter->replaceAddresses(empty, TcpAddressFlagDownload);
            datacenter->replaceAddresses(empty, TcpAddressFlagDownload | TcpAddressFlagIpv6);
            datacenter->resetAddressAndPortNum();
        }}
    }}
    currentDatacenterId = {DC};
}}'''
s2, n = re.subn(r'void ConnectionsManager::initDatacenters\(\) \{.*?\n\}\n', new_init+"\n", s, count=1, flags=re.S)
assert n == 1, "initDatacenters not replaced"
s = s2
# home DC default already 2; assert
assert "currentDatacenterId = 2;" in s
# disable backend switch
s2, n = re.subn(r'(void ConnectionsManager::switchBackend\(bool restart\) \{)',
                r'\1\n    // TEST BUILD: backend switch disabled (single custom server).\n    return;', s, count=1)
assert n == 1; s = s2
# disable DNS backup config injection
s2, n = re.subn(r'(void ConnectionsManager::applyDnsConfig\(NativeByteBuffer \*buffer, std::string phone, int32_t date\) \{)',
                r'\1\n    // TEST BUILD: DNS backup config disabled so Telegram DCs cannot be injected.\n    if (buffer != nullptr) { buffer->reuse(); }\n    return;', s, count=1)
assert n == 1; s = s2
p.write_text(s); print("ConnectionsManager.cpp patched")

# 2. Handshake.cpp: both keys + fingerprints
p = root/"TMessagesProj/jni/tgnet/Handshake.cpp"
s = p.read_text()
pat = re.compile(r'serverPublicKeys\.emplace_back\("-----BEGIN RSA PUBLIC KEY-----\\n"(?:\s*"[A-Za-z0-9+/=]+\\n")+\s*"-----END RSA PUBLIC KEY-----"\);')
# Lambda replacement: a plain string replacement would let re interpret
# the literal \n escapes in the C++ key as real newlines and break the build.
s2, n = pat.subn(lambda m: 'serverPublicKeys.emplace_back(\n'+cpp_key("                                                  ")+');', s)
assert n == 2, f"Handshake keys replaced: {n}"
s = s2
for old in ("0xb25898df208d2603", "0xd09d1d85de64fd85"):
    assert old in s; s = s.replace(old, FINGERPRINT)
p.write_text(s); print("Handshake.cpp patched")

# 3. ConnectionsManagerEngine.cpp: both engine keys
p = root/"TMessagesProj/jni/tgnet/ConnectionsManagerEngine.cpp"
s = p.read_text()
for name in ("ENGINE_PRODUCTION_KEY", "ENGINE_TEST_KEY"):
    pat = re.compile(r'(static const char \*const '+name+r' = )"-----BEGIN RSA PUBLIC KEY-----\\n"(?:\s*"[A-Za-z0-9+/=]+\\n")+\s*"-----END RSA PUBLIC KEY-----";')
    s2, n = pat.subn(lambda m: m.group(1)+"\n"+cpp_key("                                                 ")+";", s, count=1)
    assert n == 1, name
    s = s2
p.write_text(s); print("ConnectionsManagerEngine.cpp patched")

# 4. gradle.properties: low memory / few workers
p = root/"gradle.properties"; s = p.read_text()
s = s.replace("org.gradle.jvmargs=-Xmx8g -XX:MaxMetaspaceSize=1g",
              "org.gradle.jvmargs=-Xmx6g -XX:MaxMetaspaceSize=512m -Dfile.encoding=UTF-8")
s = s.replace("org.gradle.parallel=true", "org.gradle.parallel=true")
if "org.gradle.workers.max" not in s:
    s += "\norg.gradle.workers.max=4\nkotlin.incremental=false\n"
p.write_text(s); print("gradle.properties patched")

# 5. Standalone: arm64 only + own package id so it installs beside Telegram
p = root/"TMessagesProj_AppStandalone/build.gradle"; s = p.read_text()
assert 'abiFilters "armeabi-v7a", "arm64-v8a", "x86", "x86_64"' in s
# Phone build: arm64-v8a only. The arm64+x86_64 diagnostic APK would not
# install on mahdi's Galaxy A25 (2026-12-27), while the arm64-only public
# build installed; crash fix already proven on emulator, so smoke is moot.
s = s.replace('abiFilters "armeabi-v7a", "arm64-v8a", "x86", "x86_64"', 'abiFilters "arm64-v8a"')
assert s.count('applicationIdSuffix ".web"') == 2
s = s.replace('applicationIdSuffix ".web"', 'applicationIdSuffix ""')
p.write_text(s); print("standalone abiFilters + suffix patched")
p = root/"gradle.properties"; s = p.read_text()
assert "APP_PACKAGE=org.telegram.messenger" in s
s = s.replace("APP_PACKAGE=org.telegram.messenger", "APP_PACKAGE=ir.hamgap.messenger")
p.write_text(s); print("APP_PACKAGE patched to ir.hamgap.messenger")
# App name: هم‌گپ
for rel in ("TMessagesProj/src/main/res/values/strings.xml",):
    p = root/rel; s = p.read_text()
    s2, n = re.subn(r'(<string name="AppName">)[^<]*(</string>)', r'\g<1>هم‌گپ\g<2>', s, count=1)
    assert n == 1, rel
    p.write_text(s2); print(f"AppName patched in {rel}")

# 5b. google-services.json: the google-services Gradle plugin fails the build
# ("No matching client found for package name") unless a client entry matches
# the new applicationId ir.hamgap.messenger. Clone the .web client entry.
import json, copy
for rel in ("TMessagesProj_AppStandalone/google-services.json",
            "TMessagesProj/google-services.json"):
    p = root/rel
    if not p.exists():
        continue
    data = json.loads(p.read_text())
    clients = data.get("client", [])
    if any(c.get("client_info", {}).get("android_client_info", {}).get("package_name") == "ir.hamgap.messenger" for c in clients):
        continue
    src_client = next(c for c in clients
                      if c.get("client_info", {}).get("android_client_info", {}).get("package_name") == "org.telegram.messenger.web")
    new_client = copy.deepcopy(src_client)
    new_client["client_info"]["android_client_info"]["package_name"] = "ir.hamgap.messenger"
    clients.append(new_client)
    p.write_text(json.dumps(data, indent=2))
    print(f"google-services client added for ir.hamgap.messenger in {rel}")

# 5c. HamGap branding: the violet H logo mahdi chose (2026-12-20) replaces
# Telegram's launcher icon everywhere (default + alternate icons, adaptive
# foreground, round, standalone variants, notification/person icon and the
# terms logo), and the intro/dialogs wordmark becomes the text «هم‌گپ».
# Pre-rendered PNGs ship base64-packed in branding/hamgap-icons.json so CI
# needs no image library.
import base64 as _b64
_icons = json.loads((pathlib.Path(__file__).resolve().parent
                     / "branding" / "hamgap-icons.json").read_text())
def _icon(key):
    return _b64.b64decode(_icons[key])
_densities = {"mdpi": (48, 108), "hdpi": (72, 162), "xhdpi": (96, 216),
              "xxhdpi": (144, 324), "xxxhdpi": (192, 432)}
_res = root / "TMessagesProj/src/main/res"
_sa_res = root / "TMessagesProj_AppStandalone/src/main/res"
_written = 0
for _d, (_legacy, _fg) in _densities.items():
    for _name in ("ic_launcher", "icon_2_launcher", "icon_3_launcher",
                  "icon_4_launcher", "icon_5_launcher", "icon_6_launcher"):
        (_res / f"mipmap-{_d}" / f"{_name}.png").write_bytes(_icon(f"legacy_{_legacy}"))
        (_res / f"mipmap-{_d}" / f"{_name}_round.png").write_bytes(_icon(f"round_{_legacy}"))
        _written += 2
        _sa = _sa_res / f"mipmap-{_d}" / f"{_name}_sa.png"
        if _sa.exists():
            _sa.write_bytes(_icon(f"legacy_{_legacy}")); _written += 1
    for _name in ("icon_foreground", "icon_foreground_round", "icon_foreground_sa"):
        (_res / f"mipmap-{_d}" / f"{_name}.png").write_bytes(_icon(f"foreground_{_fg}"))
        _written += 1
    # notification / person / VoIP icon (was ic_launcher_dr.webp)
    (_res / f"drawable-{_d}" / "ic_launcher_dr.webp").unlink(missing_ok=True)
    (_res / f"drawable-{_d}" / "ic_launcher_dr.png").write_bytes(_icon(f"legacy_{_legacy}"))
    _written += 1
for _d, _size in (("mdpi", 68), ("hdpi", 102), ("xhdpi", 136), ("xxhdpi", 204)):
    (_res / f"drawable-{_d}" / "logo_middle.webp").unlink(missing_ok=True)
    (_res / f"drawable-{_d}" / "logo_middle.png").write_bytes(_icon(f"legacy_{_size}"))
    _written += 1
# Adaptive icons: HamGap foreground on a dark-purple background.
for _base, _fg_name in ((_res, "icon_foreground"), (_sa_res, "icon_foreground_sa")):
    for _xml in sorted((_base / "mipmap-anydpi-v26").glob("*launcher*.xml")):
        _fg = "icon_foreground_round" if _xml.name.endswith("_round.xml") else _fg_name
        _xml.write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
            '    <background android:drawable="@drawable/icon_background_sa" />\n'
            f'    <foreground android:drawable="@mipmap/{_fg}" />\n'
            '</adaptive-icon>\n')
        _written += 1
(_res / "drawable/icon_background_sa.xml").write_text(
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<shape xmlns:android="http://schemas.android.com/apk/res/android">\n'
    '    <gradient android:type="linear" android:angle="90"\n'
    '        android:startColor="#2A1F45" android:endColor="#171126" />\n'
    '</shape>\n')
# Themed (monochrome) icon: a simple H instead of the Telegram plane.
(_res / "drawable/icon_plane.xml").write_text(
    '<vector xmlns:android="http://schemas.android.com/apk/res/android"\n'
    '    android:width="108dp" android:height="108dp"\n'
    '    android:viewportWidth="108" android:viewportHeight="108">\n'
    '  <path android:fillColor="#FFFFFF" android:pathData="'
    'M28,38 a8,8 0 0 1 16,0 v32 a8,8 0 0 1 -16,0 z '
    'M64,38 a8,8 0 0 1 16,0 v32 a8,8 0 0 1 -16,0 z '
    'M44,48 h20 v12 h-20 z"/>\n'
    '</vector>\n')
# Intro title: «هم‌گپ» text instead of the Telegram wordmark image.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/IntroActivity.java"
s = p.read_text()
_old = """        logoDrawable = context.getResources().getDrawable(R.drawable.telegram_logo).mutate();
        logoDrawable.setBounds(0, dp(8.666f), dp(115), dp(35));
        SpannableStringBuilder ssb = new SpannableStringBuilder(LocaleController.getString(R.string.Page1Title));
        ssb.setSpan(new ImageSpan(logoDrawable), 0, ssb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        titles[0] = ssb;"""
assert _old in s, "IntroActivity wordmark block not found"
# Keep logoDrawable assigned: updateColors() dereferences it at the end of
# createView, so removing the assignment caused the startup NPE (crash log
# 2026-12-27, IntroActivity.updateColors via createView).
p.write_text(s.replace(_old, '        logoDrawable = context.getResources().getDrawable(R.drawable.telegram_logo).mutate();\n        titles[0] = "هم‌گپ";'))
# Dialogs title: AppName text («هم‌گپ») instead of the Telegram wordmark.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/DialogsActivity.java"
s = p.read_text()
_old = """                logoDrawable = context.getResources().getDrawable(R.drawable.telegram_logo_2).mutate();
                logoDrawable.setBounds(0, dp(2), logoDrawable.getIntrinsicWidth(), dp(2) + logoDrawable.getIntrinsicHeight());
                // a new drawable (also when the view is recreated after a theme switch made elsewhere): remember its tint, the
                // theme hook only recolors when the color differs from the last one applied
                logoDrawable.setColorFilter(lastLogoDrawableColor = getThemedColor(Theme.key_telegram_color_dialogsLogo), PorterDuff.Mode.MULTIPLY);
                SpannableStringBuilder ssb = new SpannableStringBuilder(getString(R.string.AppName));
                ssb.setSpan(new ImageSpan(logoDrawable), 0, ssb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                actionBar.setTitle(ssb, statusDrawable);"""
assert _old in s, "DialogsActivity wordmark block not found"
p.write_text(s.replace(_old,
    "                actionBar.setTitle(getString(R.string.AppName), statusDrawable);"))
# Intro screen: static HamGap logo instead of the native Telegram plane
# animation (OpenGL TextureView), per mahdi's 2026-12-22 screenshot.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/IntroActivity.java"
s = p.read_text()
assert "import android.widget.ImageView;" not in s
s = s.replace("import android.widget.FrameLayout;",
              "import android.widget.FrameLayout;\nimport android.widget.ImageView;", 1)
# Remove the TextureView and its listener entirely: merely hiding it left
# the native EGL intro thread starting/stopping on surface destroy, which
# crashed the app on open (mahdi's phone, 2026-12-22, runs 13 and 14).
s, _n = re.subn(
    r"        TextureView textureView = new TextureView\(context\);\n"
    r"        frameLayout2\.addView\(textureView, LayoutHelper\.createFrame\(ICON_WIDTH_DP, ICON_HEIGHT_DP, Gravity\.CENTER\)\);\n"
    r"        textureView\.setSurfaceTextureListener\(new TextureView\.SurfaceTextureListener\(\) \{.*?\n        \}\);\n",
    """        ImageView hamgapLogoView = new ImageView(context);
        hamgapLogoView.setImageResource(R.drawable.hamgap_logo);
        hamgapLogoView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        frameLayout2.addView(hamgapLogoView, LayoutHelper.createFrame(150, 150, Gravity.CENTER));
""", s, count=1, flags=re.S)
assert _n == 1, "IntroActivity textureView listener block not removed"
p.write_text(s)
(_res / "drawable-nodpi").mkdir(exist_ok=True)
(_res / "drawable-nodpi" / "hamgap_logo.png").write_bytes(_icon("legacy_192"))
print("Intro HamGap logo applied")

# Persian by default: register fa as a built-in RTL language (values-fa
# strings written below; the full official fa langpack is served by
# Telegram's servers, which this client does not use, so core/intro/login
# strings are bundled and the rest falls back to English until the own
# server serves a full Persian langpack). First run of this build forces
# fa once; a later language choice in settings is respected.
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = """        localeInfo = new LocaleInfo();
        localeInfo.name = "Português (Brasil)";"""
assert _old in s, "LocaleController language list anchor not found"
s = s.replace(_old, """        localeInfo = new LocaleInfo();
        localeInfo.name = "فارسی";
        localeInfo.nameEnglish = "Persian";
        localeInfo.shortName = localeInfo.pluralLangCode = "fa";
        localeInfo.pathToFile = null;
        localeInfo.builtIn = true;
        localeInfo.isRtl = true;
        languages.add(localeInfo);
        languagesDict.put(localeInfo.shortName, localeInfo);

""" + _old, 1)
_old = """            SharedPreferences preferences = MessagesController.getGlobalMainSettings();
            String lang = preferences.getString("language", null);"""
assert _old in s, "LocaleController default-language anchor not found"
s = s.replace(_old, _old + """
            if (!preferences.getBoolean("hamgap_persian_default", false)) {
                preferences.edit().putBoolean("hamgap_persian_default", true).commit();
                lang = "fa";
            }""", 1)
# Keep built-in fa from being overwritten by the remote/unofficial
# language merge (a saved remote fa entry would set pathToFile="remote"
# and send startup into the remote langpack reload path).
_old = """            LocaleInfo existingLocale = getLanguageFromDict(locale.getKey());"""
assert s.count(_old) == 2, "LocaleController merge anchors not found"
s = s.replace(_old, """            if ("fa".equals(locale.shortName)) {
                continue;
            }
""" + _old)
p.write_text(s)
# Splash screen: plain HamGap PNG instead of the Telegram plane vector.
# (A custom splash vector is a fresh-install parse suspect on mahdi's
# phone, 2026-12-23; the PNG logo drawable already ships for the intro.)
for _rel in ("values-v31/styles.xml", "values-night/styles.xml"):
    _p = _res / _rel
    _s = _p.read_text()
    assert "@drawable/tg_splash_320" in _s, f"splash icon anchor not found in {_rel}"
    _p.write_text(_s.replace("@drawable/tg_splash_320", "@drawable/hamgap_logo"))
print("HamGap splash applied")
print("Persian default language applied")

_fa = {
    "AppName": "هم‌گپ", "AppNameBeta": "هم‌گپ",
    "LanguageName": "فارسی", "LanguageNameInEnglish": "Persian",
    "LanguageCode": "fa", "ContinueOnThisLanguage": "ادامه به فارسی",
    "YourPhone": "شمارهٔ تلفن شما",
    "StartText": "لطفاً کد کشور را تأیید کنید و شمارهٔ تلفن خود را وارد کنید.",
    "Country": "کشور", "YourNumber": "شمارهٔ تلفن شما",
    "PhoneNumber": "شمارهٔ تلفن", "ChooseCountry": "کشور را انتخاب کنید",
    "WrongCountry": "کد کشور نامعتبر است",
    "SyncContacts": "همگام‌سازی مخاطبان",
    "ConfirmCorrectNumber": "آیا این شماره درست است؟",
    "CheckPhoneNumberYes": "بله", "Yes": "بله", "Edit": "ویرایش",
    "Close": "بستن",
    "WrongNumberFormat": "قالب شماره اشتباه است",
    "EditNumber": "ویرایش شماره",
    "YourCode": "تأیید شمارهٔ تلفن",
    "SentSmsCode": "یک پیامک حاوی کد فعال‌سازی به شمارهٔ **%1$s** ارسال کردیم.",
    "SentSmsCodeTitle": "کد را وارد کنید",
    "Code": "کد", "WrongNumber": "شماره اشتباه است؟",
    "WrongCode": "کد را اشتباه وارد کردید. لطفاً دوباره تلاش کنید.",
    "DidNotGetTheCode": "کد را دریافت نکردید؟",
    "DidNotGetTheCodeSms": "ارسال کد با پیامک",
    "SmsText": "ارسال پیامک تا %1$d:%2$02d دیگر",
    "SendingSms": "در حال ارسال پیامک...",
    "RequestSmsButton": "دریافت کد با پیامک",
    "YourName": "نام شما",
    "RegisterText2": "نام خود را وارد کنید و یک عکس پروفایل اضافه کنید.",
    "FirstName": "نام (الزامی)", "FirstNameSmall": "نام",
    "LastName": "نام خانوادگی (اختیاری)", "LastNameSmall": "نام خانوادگی",
    "Settings": "تنظیمات", "Contacts": "مخاطبان", "Calls": "تماس‌ها",
    "Chats": "گفتگوها", "Search": "جستجو",
    "NewGroup": "گروه جدید", "NewChannel": "کانال جدید",
    "SavedMessages": "پیام‌های ذخیره‌شده",
    "InviteFriends": "دعوت از دوستان",
    "Done": "انجام شد", "Cancel": "لغو", "OK": "تأیید",
    "Continue": "ادامه", "Back": "بازگشت", "Next": "بعدی",
    "Page1Title": "هم‌گپ", "Page2Title": "سریع", "Page3Title": "رایگان",
    "Page4Title": "امن", "Page5Title": "قدرتمند", "Page6Title": "ابری",
    "Page1Message": "**سریع‌ترین** پیام‌رسان جهان.\\n**رایگان** و **امن** است.",
    "Page2Message": "**هم‌گپ** پیام‌ها را سریع‌تر از\\nهر برنامهٔ دیگری می‌رساند.",
    "Page3Message": "**هم‌گپ** فضای ابری نامحدود و رایگان برای گفتگوها و رسانه‌ها دارد.",
    "Page4Message": "**هم‌گپ** پیام‌های شما را\\nاز حملهٔ هکرها حفظ می‌کند.",
    "Page5Message": "**هم‌گپ** برای حجم رسانه‌ها و گفتگوهای شما محدودیتی ندارد.",
    "Page6Message": "**هم‌گپ** به شما اجازه می‌دهد از چند دستگاه به پیام‌هایتان دسترسی داشته باشید.",
    "StartMessaging": "شروع گفتگو",
}
import xml.sax.saxutils as _xml
_fa_dir = _res / "values-fa"
_fa_dir.mkdir(exist_ok=True)
_lines = ['<?xml version="1.0" encoding="utf-8"?>', '<resources>']
_lines += [f'    <string name="{k}">{_xml.escape(v)}</string>' for k, v in _fa.items()]
_lines.append('</resources>')
(_fa_dir / "strings.xml").write_text(chr(10).join(_lines) + chr(10))
print(f"values-fa strings written ({len(_fa)})")

# Country list: only Iran (+98) and Anonymous Numbers (+888), per mahdi's
# 2026-12-22 request; Iran preselected on the login screen.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/CountrySelectActivity.java"
s = p.read_text()
_old = """                for (int i = 0; i < exisitingCountries.size(); i++) {
                    Country c = exisitingCountries.get(i);"""
assert _old in s, "CountrySelectActivity existing-list anchor not found"
s = s.replace(_old, _old + """
                    if (!"98".equals(c.code) && !"888".equals(c.code)) {
                        continue;
                    }""", 1)
_old = """                        if (c.shortname.equals("FT") && disableAnonymousNumbers) {
                            continue;
                        }"""
assert _old in s, "CountrySelectActivity file-list anchor not found"
s = s.replace(_old, _old + """
                        if (!"98".equals(c.code) && !"888".equals(c.code)) {
                            continue;
                        }""", 1)
p.write_text(s)
p = root / "TMessagesProj/src/main/java/org/telegram/ui/LoginActivity.java"
s = p.read_text()
_old = "                    countriesArray.add(0, countryWithCode);"
assert _old in s, "LoginActivity countries.txt anchor not found"
s = s.replace(_old, """                    if ("98".equals(countryWithCode.code) || "888".equals(countryWithCode.code)) {
                        countriesArray.add(0, countryWithCode);
                    }""", 1)
_old = "                                    countriesArray.add(countryWithCode);"
assert _old in s, "LoginActivity server countries anchor not found"
s = s.replace(_old, """                                    if ("98".equals(countryWithCode.code) || "888".equals(countryWithCode.code)) {
                                        countriesArray.add(countryWithCode);
                                    }""", 1)
_old = """            if (country != null) {
                setCountry(languageMap, country.toUpperCase());
            } else {
                TLRPC.TL_help_getNearestDc req = new TLRPC.TL_help_getNearestDc();
                getAccountInstance().getConnectionsManager().sendRequest(req, (response, error) -> AndroidUtilities.runOnUIThread(() -> {
                    if (response == null) {
                        return;
                    }
                    TLRPC.TL_nearestDc res = (TLRPC.TL_nearestDc) response;
                    if (codeField.length() == 0) {
                        setCountry(languageMap, res.country.toUpperCase());
                    }
                }), ConnectionsManager.RequestFlagWithoutLogin | ConnectionsManager.RequestFlagFailOnServerErrors);
            }"""
assert _old in s, "LoginActivity nearest-dc anchor not found"
s = s.replace(_old, """            if (codeField.length() == 0) {
                // HamGap: Iran (+98) preselected by default.
                codeField.setText("98");
            }""", 1)
p.write_text(s)
print("Country list limited to +98 and +888, Iran preselected")

# 2026-12-28, mahdi: +888 label in Persian, and no Help button on the
# invalid-number dialog.
p = root / "TMessagesProj/src/main/assets/countries.txt"
s = p.read_text()
assert "888;FT;Anonymous Numbers;" in s, "countries.txt 888 anchor not found"
p.write_text(s.replace("888;FT;Anonymous Numbers;", "888;FT;شماره‌های ناشناس;", 1))
p = root / "TMessagesProj/src/main/java/org/telegram/ui/LoginActivity.java"
s = p.read_text()
import re as _re
s2, _n = _re.subn(
    r'        builder\.setNeutralButton\(getString\("BotHelp".*?\n        \}\);\n',
    "", s, count=1, flags=_re.S)
assert _n == 1, "BotHelp neutral button not found"
p.write_text(s2)
print("888 label Persian, Help button removed")

# 2026-12-28, mahdi: tapping the country-code part must do nothing, so
# nobody can type an arbitrary country code; code changes only via the
# country list (+98 / +888).
_old = "            codeField.setContentDescription(getString(R.string.LoginAccessibilityCountryCode));"
assert _old in s2, "codeField content-description anchor not found"
s2 = s2.replace(_old, _old + """
            codeField.setFocusable(false);
            codeField.setFocusableInTouchMode(false);
            codeField.setClickable(false);
            codeField.setLongClickable(false);""", 1)
p.write_text(s2)
print("Country code field locked")

# Bump versionCode so this build updates the installed run-9 build in place.
p = root / "gradle.properties"; s = p.read_text()
assert "APP_VERSION_CODE=7421" in s
p.write_text(s.replace("APP_VERSION_CODE=7421", "APP_VERSION_CODE=7466"))
print(f"HamGap logo applied ({_written} icon files), versionCode 7437")

# 6. local.properties: only point at an SDK that actually exists on this machine.
# On GitHub Actions the runner sets ANDROID_HOME; a stale sdk.dir from another
# machine makes Gradle fail with "SDK location not found".
sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
if sdk and pathlib.Path(sdk).is_dir():
    (root/"local.properties").write_text(f"sdk.dir={sdk}\n")
    print(f"local.properties written for {sdk}")
else:
    (root/"local.properties").unlink(missing_ok=True)
    print("no local Android SDK found; leaving local.properties unset")

# rebuild 2026-12-29: run10 fresh install failed on A25, same config

# 2026-12-29, mahdi: +888 row must read «ناشناس». The countries.txt label
# was overridden by localized/server country names, so force it at display.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/CountrySelectActivity.java"
s = p.read_text()
_old = "        sb.append(c.name);"
assert _old in s, "country name display anchor not found"
s = s.replace(_old, '        sb.append("FT".equals(c.shortname) ? "ناشناس" : "IR".equals(c.shortname) ? "ایران" : c.name);', 1)
p.write_text(s)
print("888 display name forced to ناشناس")

# rebuild 2026-12-29 evening: superseded build overwrote latest release

# 2026-12-29, mahdi: no proxy shield on login screen at all.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/LoginActivity.java"
s = p.read_text()
_old = "    private void updateProxyButton(boolean animated, boolean force) {"
assert _old in s, "updateProxyButton anchor not found"
s = s.replace(_old, _old + """
        if (proxyButtonView != null) {
            proxyButtonView.setVisibility(View.GONE);
            proxyButtonView.setOnClickListener(null);
        }
        if (true) {
            return;
        }""", 1)
p.write_text(s)
print("Proxy button removed from login")

# 2026-12-29: selected-country field also forced «ناشناس»/«ایران»
# (server langpack showed Fragment for +888 on his phone).
p = root / "TMessagesProj/src/main/java/org/telegram/ui/LoginActivity.java"
s = p.read_text()
_old = "            sb.append(country.name);"
assert _old in s, "selected country name anchor not found"
s = s.replace(_old, '            sb.append("FT".equals(country.shortname) ? "ناشناس" : "IR".equals(country.shortname) ? "ایران" : country.name);', 1)
p.write_text(s)
print("Selected country name forced")

# 2026-12-29, mahdi: never show Telegram/OwpenGram names; permission
# text in Persian with «هم‌گپ» (server langpack overrides bundled fa).
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = """    public static String getString(String key, @StringRes int res) {
        return getInstance().getStringInternal(key, res);
    }"""
assert _old in s, "LocaleController.getString anchor not found"
s = s.replace(_old, """    public static String getString(String key, @StringRes int res) {
        if ("AllowReadCallLog".equals(key)) {
            return "لطفاً اجازه دهید هم‌گپ سابقهٔ تماس‌ها را بخواند تا کد را به‌صورت خودکار برای شما وارد کنیم.";
        }
        if ("AllowReadCallAndLog".equals(key)) {
            return "لطفاً اجازه دهید هم‌گپ تماس‌ها را دریافت کند و سابقهٔ تماس‌ها را بخواند تا کد را به‌صورت خودکار برای شما وارد کنیم.";
        }
        String value = getInstance().getStringInternal(key, res);
        if (value != null) {
            value = value.replace("OwpenGram", "هم‌گپ").replace("Telegram", "هم‌گپ");
        }
        return value;
    }""", 1)
p.write_text(s)
print("Brand names forced to هم‌گپ, permission text Persian")

# 2026-12-30: force at display layer too (mahdi still saw OwpenGram /
# Anonymous Numbers / Iran on phone).
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = """    private String getStringInternal(String key, String fallback, int res) {
        final String value = getStringV2(key, res, fallback);"""
assert _old in s, "getStringInternal anchor not found"
s = s.replace(_old, """    private String getStringInternal(String key, String fallback, int res) {
        if ("AllowReadCallLog".equals(key)) {
            return "لطفاً اجازه دهید هم‌گپ سابقهٔ تماس‌ها را بخواند تا کد را به‌صورت خودکار برای شما وارد کنیم.";
        }
        if ("AllowReadCallAndLog".equals(key)) {
            return "لطفاً اجازه دهید هم‌گپ تماس‌ها را دریافت کند و سابقهٔ تماس‌ها را بخواند تا کد را به‌صورت خودکار برای شما وارد کنیم.";
        }
        String value = getStringV2(key, res, fallback);
        if (value != null) {
            value = value.replace("OwpenGram", "هم‌گپ").replace("Telegram", "هم‌گپ");
        }""", 1)
p.write_text(s)
p = root / "TMessagesProj/src/main/java/org/telegram/ui/LoginActivity.java"
s = p.read_text()
_old = "        private void setCountryButtonText(CharSequence cs) {"
assert _old in s, "setCountryButtonText anchor not found"
s = s.replace(_old, _old + """
            if (cs != null) {
                cs = cs.toString().replace("Anonymous Numbers", "ناشناس").replace("Fragment", "ناشناس").replace("Iran", "ایران");
            }""", 1)
p.write_text(s)
print("Display-layer brand/country forcing applied")

# 2026-12-30: third permission key AllowReadCall also Persian.
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = '        if ("AllowReadCallLog".equals(key)) {'
assert s.count(_old) == 2
s = s.replace(_old, '''        if ("AllowReadCall".equals(key)) {
            return "لطفاً اجازه دهید هم‌گپ تماس‌ها را دریافت کند تا کد را به‌صورت خودکار برای شما وارد کنیم.";
        }
''' + _old)
p.write_text(s)
print("AllowReadCall Persian")

# 2026-12-30: AllowFillNumber permission text Persian (mahdi screenshot).
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = '        if ("AllowReadCall".equals(key)) {'
assert s.count(_old) == 2
s = s.replace(_old, '''        if ("AllowFillNumber".equals(key)) {
            return "لطفاً اجازه دهید هم‌گپ تماس‌ها را دریافت کند تا شماره تلفن شما را به‌صورت خودکار تأیید کنیم.";
        }
''' + _old)
p.write_text(s)
print("AllowFillNumber Persian")

# 2026-12-30: accent colors match violet-magenta logo (mahdi).
p = root / "TMessagesProj/src/main/java/org/telegram/ui/IntroActivity.java"
s = p.read_text()
s = s.replace("startMessagingButtonBackground.setColors(new int[]{getThemedColor(Theme.key_featuredStickers_addButton), getThemedColor(Theme.key_featuredStickers_addButton2)});",
              "startMessagingButtonBackground.setColors(new int[]{0xFF7C3AED, 0xFFD946EF});")
s = s.replace("final int buttonColor1 = getThemedColor(Theme.key_featuredStickers_addButton);",
              "final int buttonColor1 = 0xFF7C3AED;")
s = s.replace("final int buttonColor2 = getThemedColor(Theme.key_featuredStickers_addButton2);",
              "final int buttonColor2 = 0xFFD946EF;")
s = s.replace("darkThemeDrawable.setColorFilter(new PorterDuffColorFilter(Theme.getColor(Theme.key_featuredStickers_addButton), PorterDuff.Mode.SRC_IN));",
              "darkThemeDrawable.setColorFilter(new PorterDuffColorFilter(0xFFA855F7, PorterDuff.Mode.SRC_IN));")
s = s.replace("final int darkThemeColor = Theme.getColor(Theme.key_featuredStickers_addButton);",
              "final int darkThemeColor = 0xFFA855F7;")
p.write_text(s)
p = root / "TMessagesProj/src/main/java/org/telegram/ui/Components/BottomPagesView.java"
s = p.read_text()
assert "ThemeColors.TELEGRAM_COLOR" in s
s = s.replace("paint.setColor(ThemeColors.TELEGRAM_COLOR);", "paint.setColor(0xFFD946EF);")
p.write_text(s)
print("Accent colors violet-magenta")

# 2026-12-30: Yes/Edit Persian + global accent violet (mahdi screenshots).
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = '        if ("AllowFillNumber".equals(key)) {'
assert s.count(_old) == 2
s = s.replace(_old, '''        if ("Yes".equals(key)) {
            return "بله";
        }
        if ("Edit".equals(key)) {
            return "ویرایش";
        }
        if ("AllowFillNumber".equals(key)) {''')
p.write_text(s)
p = root / "TMessagesProj/src/main/java/org/telegram/ui/ActionBar/ThemeColors.java"
s = p.read_text()
assert "0xFF229AF0" in s and "0xFF298ACF" in s
s = s.replace("0xFF229AF0", "0xFF9333EA").replace("0xFF298ACF", "0xFFA855F7")
p.write_text(s)
import re as _re
for _f in (root / "TMessagesProj/src/main/assets").glob("*.attheme"):
    _s = _f.read_text()
    for _k in ("featuredStickers_addButton", "featuredStickers_addButton2", "dialogFloatingButton",
               "windowBackgroundWhiteInputFieldActivated", "dialogInputFieldActivated", "dialogButton",
               "chats_actionBackground", "telegram_color", "telegram_color_text"):
        _s = _re.sub(rf"(?m)^{_k}=-?\d+$", f"{_k}=-7130134", _s)
    _f.write_text(_s)
print("Yes/Edit Persian + violet accent")

# 2026-12-30: pressed state violet too (mahdi: button turns blue on tap).
p = root / "TMessagesProj/src/main/java/org/telegram/ui/IntroActivity.java"
s = p.read_text()
s = s.replace("Theme.createSimpleSelectorRoundRectDrawable(dp(24), Color.TRANSPARENT, Theme.getColor(Theme.key_featuredStickers_addButtonPressed))",
              "Theme.createSimpleSelectorRoundRectDrawable(dp(24), Color.TRANSPARENT, 0xFF6D28D9)")
s = s.replace("Theme.setSelectorDrawableColor(startMessagingButton.getBackground(), Theme.getColor(Theme.key_featuredStickers_addButtonPressed), true);",
              "Theme.setSelectorDrawableColor(startMessagingButton.getBackground(), 0xFF6D28D9, true);")
p.write_text(s)
import re as _re2
for _f in (root / "TMessagesProj/src/main/assets").glob("*.attheme"):
    _s = _f.read_text()
    for _k in ("featuredStickers_addButtonPressed", "chats_actionPressedBackground", "dialogFloatingButtonPressed"):
        _s = _re2.sub(rf"(?m)^{_k}=-?\d+$", f"{_k}=-9697255", _s)
    _f.write_text(_s)
print("Pressed violet")

# 2026-12-31: phone label + FAB pressed violet (mahdi screenshots).
import re as _re3
for _f in (root / "TMessagesProj/src/main/assets").glob("*.attheme"):
    _s = _f.read_text()
    for _k in ("windowBackgroundWhiteValueText", "windowBackgroundWhiteBlueText", "windowBackgroundWhiteBlueText2",
               "windowBackgroundWhiteBlueText3", "windowBackgroundWhiteBlueText4", "windowBackgroundWhiteBlueText5",
               "windowBackgroundWhiteBlueText6", "windowBackgroundWhiteBlueText7", "featuredStickers_addButtonPressed"):
        _s = _re3.sub(rf"(?m)^{_k}=-?\d+$", f"{_k}=-5745161", _s)
    _f.write_text(_s)
print("Label/FAB pressed violet")

# 2026-12-31: confirm-number popup buttons hard Persian. They call
# getString(R.string.Edit/CheckPhoneNumberYes) -> key=null, so the
# key-based Yes/Edit forcing never hits; own server langpack is English.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/LoginActivity.java"
s = p.read_text()
assert 'editTextView.setText(getString(R.string.Edit));' in s
s = s.replace('editTextView.setText(getString(R.string.Edit));', 'editTextView.setText("ویرایش");', 1)
assert 'confirmTextView.setText(getString(R.string.CheckPhoneNumberYes));' in s
s = s.replace('confirmTextView.setText(getString(R.string.CheckPhoneNumberYes));', 'confirmTextView.setText("بله");', 1)
assert 'confirmMessageView.setText(getString(R.string.ConfirmCorrectNumber));' in s
s = s.replace('confirmMessageView.setText(getString(R.string.ConfirmCorrectNumber));', 'confirmMessageView.setText("آیا این شماره درست است؟");', 1)
p.write_text(s)
print("Confirm popup buttons Persian")

# 2026-12-31: code-sent text said OwpenGram. It goes through
# formatString/formatSpannable (getStringV2 directly), bypassing the
# getString brand forcing; server fa langpack carries ⟦name⟧/OwpenGram.
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = """    private static String formatString(String key, String fallback, int res, Object... args) {
        try {
            final String value = getInstance().getStringV2(key, res, fallback);"""
assert _old in s, "formatString anchor not found"
s = s.replace(_old, """    private static String formatString(String key, String fallback, int res, Object... args) {
        try {
            String value = getInstance().getStringV2(key, res, fallback);
            if (value != null) {
                value = value.replace("OwpenGram", "هم‌گپ").replace("Telegram", "هم‌گپ").replace("⟦name⟧", "هم‌گپ");
            }""", 1)
_old = """    private static CharSequence formatSpannable(String key, String fallback, int res, Object... args) {
        try {
            final String value = getInstance().getStringV2(key, res, fallback);"""
assert _old in s, "formatSpannable anchor not found"
s = s.replace(_old, """    private static CharSequence formatSpannable(String key, String fallback, int res, Object... args) {
        try {
            String value = getInstance().getStringV2(key, res, fallback);
            if (value != null) {
                value = value.replace("OwpenGram", "هم‌گپ").replace("Telegram", "هم‌گپ").replace("⟦name⟧", "هم‌گپ");
            }""", 1)
p.write_text(s)
print("formatString brand forcing applied")

# 2026-12-31: bottom nav violet + Persian persists (mahdi screenshot).
# Bottom nav selected color = glass_tabSelected/glass_tabSelectedText
# (ThemeColors defaults blue 0xFF1a91e6/0xFF0d7fcf; atthemes lack keys).
p = root / "TMessagesProj/src/main/java/org/telegram/ui/ActionBar/ThemeColors.java"
s = p.read_text()
assert "0xFF1a91e6" in s and "0xFF0d7fcf" in s
s = s.replace("defaultColors[key_glass_tabSelected] = 0xFF1a91e6;",
              "defaultColors[key_glass_tabSelected] = 0xFF9333EA;")
s = s.replace("defaultColors[key_glass_tabSelectedText] = 0xFF0d7fcf;",
              "defaultColors[key_glass_tabSelectedText] = 0xFFA855F7;")
s = s.replace("defaultColors[key_chats_tabUnreadActiveBackground] = 0xFF66ade1;",
              "defaultColors[key_chats_tabUnreadActiveBackground] = 0xFF9333EA;")
s = s.replace("defaultColors[key_profile_tabSelectedText] = 0xff3a95d5;",
              "defaultColors[key_profile_tabSelectedText] = 0xFFA855F7;")
s = s.replace("defaultColors[key_profile_tabSelectedLine] = 0xff4fa6e9;",
              "defaultColors[key_profile_tabSelectedLine] = 0xFF9333EA;")
p.write_text(s)
import re as _re4
for _f in (root / "TMessagesProj/src/main/assets").glob("*.attheme"):
    _s = _f.read_text()
    for _k, _v in (("glass_tabSelected", -7130134), ("glass_tabSelectedText", -5745161),
                   ("chats_tabUnreadActiveBackground", -7130134),
                   ("profile_tabSelectedText", -5745161), ("profile_tabSelectedLine", -7130134)):
        if _re4.search(rf"(?m)^{_k}=-?\d+$", _s):
            _s = _re4.sub(rf"(?m)^{_k}=-?\d+$", f"{_k}={_v}", _s)
        else:
            _s = _s.rstrip("\n") + f"\n{_k}={_v}\n"
    _f.write_text(_s)
print("Bottom nav violet")

# Language reset: built-in fa (62 bundled strings) shadowed the saved
# remote fa langpack at startup (merge skip above), so after restart
# most strings fell back to English. Make fa remote-backed so startup
# loads cached remote_fa.xml, and allow the saved remote fa to merge.
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = """        localeInfo.name = "فارسی";
        localeInfo.nameEnglish = "Persian";
        localeInfo.shortName = localeInfo.pluralLangCode = "fa";
        localeInfo.pathToFile = null;"""
assert _old in s, "fa registration anchor not found"
s = s.replace(_old, _old.replace("localeInfo.pathToFile = null;",
                                 'localeInfo.pathToFile = "remote";'), 1)
_skip = """            if ("fa".equals(locale.shortName)) {
                continue;
            }
"""
assert s.count(_skip) == 2, "fa merge skip anchors not found"
s = s.replace(_skip, "")
# Default to fa whenever no explicit non-fa choice is saved, and save it.
_old = """            if (!preferences.getBoolean("hamgap_persian_default", false)) {
                preferences.edit().putBoolean("hamgap_persian_default", true).commit();
                lang = "fa";
            }"""
assert _old in s, "persian default anchor not found"
s = s.replace(_old, """            if (lang == null || "fa".equals(lang)) {
                preferences.edit().putBoolean("hamgap_persian_default", true)
                        .putString("language", "fa").commit();
                lang = "fa";
            }""", 1)
p.write_text(s)
print("Persian persistence fixed")

# 2026-12-31, mahdi: tapping «در حال اتصال...» title must do nothing
# (it opened proxy settings). Remove the title-overlay click action
# in LaunchActivity that presented ProxyListActivity while connecting.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/LaunchActivity.java"
s = p.read_text()
_old = """        if (currentConnectionState == ConnectionsManager.ConnectionStateConnecting || currentConnectionState == ConnectionsManager.ConnectionStateConnectingToProxy) {
            action = () -> {"""
assert _old in s, "connecting title action anchor not found"
s = s.replace(_old, """        if (false) {
            action = () -> {""", 1)
p.write_text(s)
print("Connecting title tap disabled")

# 2026-12-31, mahdi: file-picker folder «Telegram» -> «Hamgap»;
# blue section headers + toggles/slider -> violet.
for _rel in ("TMessagesProj/src/main/java/org/telegram/ui/Components/ChatAttachAlertDocumentLayout.java",
             "TMessagesProj/src/main/java/org/telegram/messenger/AndroidUtilities.java",
             "TMessagesProj/src/main/java/org/telegram/messenger/ImageLoader.java"):
    p = root / _rel
    s = p.read_text()
    s = s.replace('"Telegram"', '"Hamgap"')
    p.write_text(s)
print("Hamgap folder name")
import re as _re5
for _f in (root / "TMessagesProj/src/main/assets").glob("*.attheme"):
    _s = _f.read_text()
    for _k, _v in (("windowBackgroundWhiteBlueHeader", -5745161),
                   ("switchTrackChecked", -7130134),
                   ("switchTrackBlueChecked", -7130134),
                   ("switchTrackBlueSelectorChecked", -7130134),
                   ("windowBackgroundWhiteBlueText", -5745161),
                   ("windowBackgroundWhiteBlueText2", -5745161),
                   ("windowBackgroundWhiteBlueText3", -5745161),
                   ("windowBackgroundWhiteBlueText4", -5745161),
                   ("windowBackgroundWhiteBlueText5", -5745161),
                   ("windowBackgroundWhiteBlueText6", -5745161),
                   ("windowBackgroundWhiteBlueText7", -5745161),
                   ("featuredStickers_addButton", -7130134),
                   ("featuredStickers_addButtonPressed", -5745161),
                   ("dialogFloatingButton", -7130134),
                   ("dialogFloatingButtonPressed", -5745161),
                   ("chats_actionBackground", -7130134),
                   ("telegram_color", -7130134),
                   ("telegram_color_text", -5745161)):
        if _re5.search(rf"(?m)^{_k}=-?\d+$", _s):
            _s = _re5.sub(rf"(?m)^{_k}=-?\d+$", f"{_k}={_v}", _s)
        else:
            _s = _s.rstrip("\n") + f"\n{_k}={_v}\n"
    _f.write_text(_s)
p = root / "TMessagesProj/src/main/java/org/telegram/ui/ActionBar/ThemeColors.java"
s = p.read_text()
s = s.replace("defaultColors[key_switchTrackBlueChecked] = 0xff1079C4;",
              "defaultColors[key_switchTrackBlueChecked] = 0xFF9333EA;")
p.write_text(s)
print("Blue headers/toggles violet")

# 2027-01-01 mahdi: folders fa, sliders violet, Hamgap folders, no proxy row
p = root / "TMessagesProj/src/main/java/org/telegram/ui/FiltersSetupActivity.java"
s = p.read_text()
_old = """            textView.setText(filter.filter.title.text);
            valueTextView.setText(filter.description);"""
assert _old in s
s = s.replace(_old, """            String _t = filter.filter.title.text;
            String _d = filter.description;
            if (_t != null) {
                switch (_t) {
                    case "Unread": _t = "خوانده‌نشده"; break;
                    case "Personal": _t = "شخصی"; break;
                    case "Unmuted": _t = "بی‌صدا نشده"; break;
                    case "Groups": _t = "گروه‌ها"; break;
                    case "Channels": _t = "کانال‌ها"; break;
                    case "Bots": _t = "ربات‌ها"; break;
                }
            }
            if (_d != null) {
                _d = _d.replace("New messages", "پیام‌های جدید")
                        .replace("Personal chats", "گفتگوهای شخصی")
                        .replace("Unmuted chats", "گفتگوهای بی‌صدا نشده")
                        .replace("Group chats", "گفتگوهای گروهی")
                        .replace("Channels only", "فقط کانال‌ها")
                        .replace("Bot chats", "گفتگوهای ربات");
            }
            textView.setText(_t);
            valueTextView.setText(_d);""", 1)
p.write_text(s)
print("Suggested folders Persian")

import re as _re6
for _f in (root / "TMessagesProj/src/main/assets").glob("*.attheme"):
    _s = _f.read_text()
    for _k, _v in (("player_progress", -7130134),
                   ("windowBackgroundWhiteInputFieldActivated", -7130134),
                   ("dialogInputFieldActivated", -7130134),
                   ("chat_messagePanelIcons", -5745161),
                   ("windowBackgroundWhiteValueText", -5745161)):
        if _re6.search(rf"(?m)^{_k}=-?\d+$", _s):
            _s = _re6.sub(rf"(?m)^{_k}=-?\d+$", f"{_k}={_v}", _s)
        else:
            _s = _s.rstrip("\n") + f"\n{_k}={_v}\n"
    _f.write_text(_s)
p = root / "TMessagesProj/src/main/java/org/telegram/ui/ActionBar/ThemeColors.java"
s = p.read_text()
s = _re6.sub(r"defaultColors\[key_player_progress\] = 0x[0-9a-fA-F]+;",
             "defaultColors[key_player_progress] = 0xFF9333EA;", s)
p.write_text(s)
print("Sliders violet")

for _rel in ("TMessagesProj/src/main/java/org/telegram/messenger/ImageLoader.java",
             "TMessagesProj/src/main/java/org/telegram/messenger/SharedConfig.java",
             "TMessagesProj/src/main/java/org/telegram/messenger/AndroidUtilities.java",
             "TMessagesProj/src/main/java/org/telegram/ui/Components/ChatAttachAlertDocumentLayout.java"):
    p = root / _rel
    s = p.read_text()
    for _n in ("Audio", "Documents", "Files", "Images", "Video", "Stories"):
        s = s.replace(f'"Telegram {_n}"', f'"Hamgap {_n}"')
    p.write_text(s)
print("Hamgap media folders")

p = root / "TMessagesProj/src/main/java/org/telegram/ui/DataSettingsActivity.java"
s = p.read_text()
_old = """        proxySectionRow = rowCount++;
        proxyRow = rowCount++;
        proxySection2Row = rowCount++;"""
assert _old in s
s = s.replace(_old, """        proxySectionRow = -1;
        proxyRow = -1;
        proxySection2Row = -1;""", 1)
p.write_text(s)
print("Proxy settings row removed")

# 2027-01-01 mahdi build 7454: premium gift, hide Telegram folders, proxy links external
p = root / "TMessagesProj/src/main/java/org/telegram/ui/Gifts/GiftSheet.java"
s = p.read_text()
_old = '                if ("XTR".equalsIgnoreCase(option.currency)) continue;'
assert _old in s
s = s.replace(_old, '''                if ("XTR".equalsIgnoreCase(option.currency)) {
                    boolean _hasMoney = false;
                    for (TLRPC.TL_premiumGiftCodeOption _o : options) {
                        if (_o != option && !"XTR".equalsIgnoreCase(_o.currency) && _o.months == option.months) { _hasMoney = true; break; }
                    }
                    if (_hasMoney) continue;
                }''', 1)
p.write_text(s)
print("Premium gift tiers XTR visible")

p = root / "TMessagesProj/src/main/java/org/telegram/ui/Components/Premium/boosts/BoostRepository.java"
s = p.read_text()
_old = """                boolean isAvailableInGoogleStore = item.store_product != null;
                if (isAvailableInGoogleStore) {"""
assert _old in s
s = s.replace(_old, """                boolean isAvailableInGoogleStore = item.store_product != null;
                if (isAvailableInGoogleStore || "XTR".equalsIgnoreCase(item.currency)) {""", 1)
p.write_text(s)
print("Premium gift billing filter keeps XTR")

p = root / "TMessagesProj/src/main/java/org/telegram/ui/Components/ChatAttachAlertDocumentLayout.java"
s = p.read_text()
_old = """            if (file.getName().indexOf('.') == 0) {
                continue;
            }

            if (file.equals(storiesDir)) {"""
assert _old in s
s = s.replace(_old, """            if (file.getName().indexOf('.') == 0) {
                continue;
            }
            if (file.isDirectory() && file.getName().startsWith("Telegram")) {
                continue;
            }

            if (file.equals(storiesDir)) {""", 1)
p.write_text(s)
print("Telegram folders hidden in picker")

_proxy_code = '''
        try {
            String _u = uri.toString().toLowerCase();
            if (_u.contains("/proxy?") || _u.contains("/proxy/") || _u.startsWith("tg://proxy") || _u.startsWith("tg://socks") || _u.contains("t.me/proxy")) {
                try {
                    Intent _tg = new Intent(Intent.ACTION_VIEW, uri);
                    _tg.setPackage("org.telegram.messenger");
                    _tg.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    if (_tg.resolveActivity(context.getPackageManager()) != null) {
                        context.startActivity(_tg);
                    }
                } catch (Exception ignore) {}
                return;
            }
        } catch (Exception ignore) {}
'''
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/browser/Browser.java"
s = p.read_text()
_old = """    public static void openUrl(final Context context, Uri uri, boolean _allowCustom, boolean tryTelegraph, boolean forceNotInternalForApps, Progress inCaseLoading, String browser, boolean allowIntent, boolean allowInAppBrowser, boolean forceRequest, boolean keepWebAuthTokens) {
        if (context == null || uri == null) {
            return;
        }"""
assert _old in s
s = s.replace(_old, _old + _proxy_code, 1)
p.write_text(s)
print("Proxy links open in Telegram only")

p = root / "TMessagesProj/src/main/java/org/telegram/messenger/AndroidUtilities.java"
s = p.read_text()
_old = "                    if (invoked) showProxyAlert(activity, proxySettings);"
assert _old in s
s = s.replace(_old, """                    if (invoked) {
                        try {
                            Intent _tg = new Intent(Intent.ACTION_VIEW, data);
                            _tg.setPackage("org.telegram.messenger");
                            _tg.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                            if (_tg.resolveActivity(activity.getPackageManager()) != null) activity.startActivity(_tg);
                        } catch (Exception ignore) {}
                    }""", 1)
p.write_text(s)
print("Proxy intent external only")

# 2027-01-01 mahdi: new profile design always ON, version tap never opens debug
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/SharedConfig.java"
s = p.read_text()
s = s.replace("public static boolean profileNewDesign = false;", "public static boolean profileNewDesign = true;", 1)
s = s.replace('profileNewDesign = preferences.getBoolean("profileNewDesign", false);', 'profileNewDesign = true;', 1)
s = s.replace("profileNewDesign = !profileNewDesign;", "profileNewDesign = true;", 1)
assert "public static boolean profileNewDesign = true;" in s
p.write_text(s)
print("New profile design always on")

p = root / "TMessagesProj/src/main/java/org/telegram/ui/SettingsActivity.java"
s = p.read_text()
_old = """        versionView.setOnClickListener(v -> {
            versionViewPressCount++;
            if (versionViewPressCount < 2 && !BuildVars.DEBUG_PRIVATE_VERSION) {
                try {
                    Toast.makeText(getParentActivity(), getString(R.string.DebugMenuLongPress), Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    FileLog.e(e);
                }
                return;
            }
            presentFragment(new DebugSettingsActivity());
        });"""
assert _old in s
s = s.replace(_old, "        versionView.setOnClickListener(null);", 1)
p.write_text(s)
print("Version tap debug removed")

# 2027-01-01 mahdi: existing folder names Persian everywhere
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/MessagesController.java"
s = p.read_text()
_old = """    public ArrayList<DialogFilter> getDialogFilters() {
        if (frozenDialogFilters != null) {
            return frozenDialogFilters;
        }
        return dialogFilters;
    }"""
assert _old in s
s = s.replace(_old, """    public ArrayList<DialogFilter> getDialogFilters() {
        ArrayList<DialogFilter> _list = frozenDialogFilters != null ? frozenDialogFilters : dialogFilters;
        if (_list != null) {
            for (DialogFilter _f : _list) {
                if (_f == null || _f.name == null) continue;
                switch (_f.name) {
                    case "Unread": _f.name = "خوانده‌نشده"; break;
                    case "Personal": _f.name = "شخصی"; break;
                    case "Unmuted": _f.name = "بی‌صدا نشده"; break;
                    case "Groups": _f.name = "گروه‌ها"; break;
                    case "Channels": _f.name = "کانال‌ها"; break;
                    case "Bots": _f.name = "ربات‌ها"; break;
                    case "All": case "All Chats": _f.name = "همه"; break;
                }
            }
        }
        return _list;
    }""", 1)
p.write_text(s)
print("Existing folder names Persian")

# 2027-01-01 mahdi: support chat resolves @support directly (help.getSupport NOT_IMPLEMENTED)
p = root / "TMessagesProj/src/main/java/org/telegram/ui/Components/AlertsCreator.java"
s = p.read_text()
_old = """            TLRPC.TL_help_getSupport req = new TLRPC.TL_help_getSupport();
            ConnectionsManager.getInstance(currentAccount).sendRequest(req, (response, error) -> {
                if (error == null) {
                    final TLRPC.TL_help_support res = (TLRPC.TL_help_support) response;"""
assert _old in s
s = s.replace(_old, """            TLRPC.TL_contacts_resolveUsername req = new TLRPC.TL_contacts_resolveUsername();
            req.username = "support";
            ConnectionsManager.getInstance(currentAccount).sendRequest(req, (response, error) -> {
                if (error == null && response instanceof TLRPC.TL_contacts_resolvedPeer && !((TLRPC.TL_contacts_resolvedPeer) response).users.isEmpty()) {
                    final TLRPC.TL_help_support res = new TLRPC.TL_help_support();
                    res.user = ((TLRPC.TL_contacts_resolvedPeer) response).users.get(0);
                    for (TLRPC.User _u : ((TLRPC.TL_contacts_resolvedPeer) response).users) {
                        if (_u.id == 8888080L) { res.user = _u; break; }
                    }""", 1)
# cached support user must be ours
s = s.replace("if (supportUser != null && supportUser.id == 333000) {", "if (supportUser != null && supportUser.id != 8888080L) {", 1)
p.write_text(s)
print("Support chat direct resolve")

# 2027-01-01 mahdi: emoji status beside name, not on seen ticks
p = root / "TMessagesProj/src/main/java/org/telegram/ui/Cells/DialogCell.java"
s = p.read_text()
_old = """        if (drawPremium && emojiStatus.getDrawable() != null) {
            int w = dp(6 + 24 + 6);"""
assert _old in s
s = s.replace(_old, """        if (drawPremium && emojiStatus.getDrawable() != null) {
            int w = dp(6 + 24 + 6) + ((drawCheck2 || drawClock) ? dp(28) : 0);""", 1)
_old = "                    emojiStatusView.setTranslationX(gtx + nameMuteLeft - dp(2));"
assert _old in s
s = s.replace(_old, "                    emojiStatusView.setTranslationX(gtx + (LocaleController.isRTL ? Math.max(nameMuteLeft - dp(2), dp(78)) : nameMuteLeft - dp(2)));", 1)
p.write_text(s)
print("Emoji status beside name")

# 2027-01-01 mahdi: channel collectible backdrop persist locally (server EMOJI_STATUS_INVALID)
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/MessagesController.java"
s = p.read_text()
_old = """    public void putChat(final TLRPC.Chat chat, boolean fromCache) {
        if (chat == null) {
            return;
        }"""
assert _old in s
s = s.replace(_old, _old + """
        try {
            android.content.SharedPreferences _prefs = getMainSettings(currentAccount);
            String _key = "hamgap_channel_emoji_" + chat.id;
            if (chat.emoji_status instanceof TLRPC.TL_emojiStatusCollectible) {
                SerializedData _data = new SerializedData();
                chat.emoji_status.serializeToStream(_data);
                _prefs.edit().putString(_key, Base64.encodeToString(_data.toByteArray(), Base64.DEFAULT)).apply();
                _data.cleanup();
            } else {
                String _saved = _prefs.getString(_key, null);
                if (_saved != null) {
                    byte[] _bytes = Base64.decode(_saved, Base64.DEFAULT);
                    SerializedData _data = new SerializedData(_bytes);
                    TLRPC.EmojiStatus _status = TLRPC.EmojiStatus.TLdeserialize(_data, _data.readInt32(false), false);
                    _data.cleanup();
                    if (_status instanceof TLRPC.TL_emojiStatusCollectible) {
                        chat.emoji_status = _status;
                        chat.flags |= 512;
                    }
                }
            }
        } catch (Exception ignore) {}""", 1)
p.write_text(s)
print("Channel collectible backdrop local persist")

# 2027-01-01 mahdi: gift sell sheet Stars only, no Gram option
p = root / "TMessagesProj/src/main/java/org/telegram/ui/Stars/SellGiftEnterPriceSheet.java"
s = p.read_text()
_old = "            bodyLayout.addView(radioButtonCell, LayoutHelper.createLinear(LayoutHelper.MATCH_PARENT, LayoutHelper.WRAP_CONTENT, Gravity.TOP | Gravity.FILL_HORIZONTAL, 0, 16, 0, 16));"
assert _old in s
s = s.replace(_old, "            radioButtonCell.setVisibility(android.view.View.GONE);", 1)
s = s.replace("setAmount(AmountUtils.Amount.fromNano(startParams.asNano(), startParams.currency), !startParams.isZero(), true, false);",
              "setAmount(AmountUtils.Amount.fromNano(startParams.currency == AmountUtils.Currency.STARS ? startParams.asNano() : 0, AmountUtils.Currency.STARS), startParams.currency == AmountUtils.Currency.STARS && !startParams.isZero(), true, false);", 1)
p.write_text(s)
print("Gift sell Stars only")

# 2027-01-01 mahdi: sponsored label تبلیغات, show HamGap channel
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/LocaleController.java"
s = p.read_text()
_old = '        if ("AllowFillNumber".equals(key)) {'
assert s.count(_old) >= 1
s = s.replace(_old, '''        if ("SponsoredMessage".equals(key) || "SponsoredMessage2".equals(key) || "SponsoredMessage2Recommended".equals(key) || "SponsoredMessageAd".equals(key)) {
            return "تبلیغات";
        }
''' + _old)
p.write_text(s)
print("Sponsored label تبلیغات")

p = root / "TMessagesProj/src/main/java/org/telegram/ui/Adapters/DialogsSearchAdapter.java"
s = p.read_text()
_old = """                    if (res instanceof TLRPC.TL_contacts_sponsoredPeersEmpty) {
                        if (!sponsoredPeers.isEmpty()) {
                            sponsoredPeers.clear();
                            notifyDataSetChanged();
                        }
                    } else if (res instanceof TLRPC.TL_contacts_sponsoredPeers) {"""
assert _old in s
s = s.replace(_old, """                    if (!(res instanceof TLRPC.TL_contacts_sponsoredPeers) || ((TLRPC.TL_contacts_sponsoredPeers) res).peers.isEmpty()) {
                        sponsoredPeers.clear();
                        if (MessagesController.getInstance(currentAccount).getChat(1L) != null) {
                            TLRPC.TL_sponsoredPeer _ad = new TLRPC.TL_sponsoredPeer();
                            _ad.random_id = new byte[]{1};
                            TLRPC.TL_peerChannel _peer = new TLRPC.TL_peerChannel();
                            _peer.channel_id = 1;
                            _ad.peer = _peer;
                            _ad.sponsor_info = "تبلیغات";
                            sponsoredPeers.add(_ad);
                        }
                        notifyDataSetChanged();
                    } else if (res instanceof TLRPC.TL_contacts_sponsoredPeers) {""", 1)
p.write_text(s)
print("Sponsored HamGap channel")

# 2027-01-01 mahdi: sponsored-style ads row, first at top of chat list,
# online-controlled from the OwpenGram panel (placement list).
p = root / "TMessagesProj/src/main/java/org/telegram/ui/DialogsActivity.java"
s = p.read_text()
_old = "            topPanelLayout.addView(dialogsHintCell);"
assert _old in s
s = s.replace(_old, _old + '''
            {
                android.view.View _adRow = org.telegram.messenger.HamGapAds.createRow(context, currentAccount, "list", 0, (channelId, username) -> {
                    Bundle _args = new Bundle();
                    _args.putLong("chat_id", channelId);
                    presentFragment(new ChatActivity(_args));
                });
                topPanelLayout.addView(_adRow);
                topPanelLayout.setPriority(_adRow, 10);
                topPanelLayout.setViewVisible(_adRow, true, false);
            }''', 1)
p.write_text(s)
print("Sponsored-style ads row at top of chat list")

# 2027-01-01 mahdi: BotFather/Stickers bot texts Persian in display layer
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/MessageObject.java"
s = p.read_text()
_old = """        if (messageText == null) {
            messageText = "";
        }

        isEmbedVideoCached = null;"""
assert _old in s
s = s.replace(_old, """        if (messageText != null && messageOwner != null && !messageOwner.out) {
            String _t = messageText.toString();
            if (_t.contains("BotFather") || _t.contains("bot") || _t.contains("sticker") || _t.contains("Sticker")) {
                _t = _t.replace("I can help you create and manage Telegram bots.", "من می‌تونم بهت کمک کنم ربات هم‌گپ بسازی و مدیریتش کنی.")
                    .replace("If you're new to the Bot API, please see the manual.", "اگه تازه با Bot API آشنا شدی، راهنما رو ببین.")
                    .replace("You can control me by sending these commands:", "با این دستورها می‌تونی من رو کنترل کنی:")
                    .replace("create a new bot", "ساخت ربات جدید")
                    .replace("edit bot", "ویرایش ربات")
                    .replace("Alright, a new bot. How are we going to call it? Please choose a name for your bot.", "خب، یه ربات جدید. اسمش رو چی بذاریم؟ لطفاً یه اسم برای رباتت انتخاب کن.")
                    .replace("Good. Now let's choose a username for your bot. It must end in `bot`. Like this, for example: TetrisBot or tetris_bot.", "خوب شد. حالا یه نام کاربری برای رباتت انتخاب کن. باید به bot ختم بشه. مثلاً: TetrisBot یا tetris_bot.")
                    .replace("Done! Congratulations on your new bot.", "انجام شد! ساخت ربات جدیدت مبارک.")
                    .replace("Use this token to access the HTTP API:", "با این توکن به HTTP API دسترسی داری:")
                    .replace("Keep your token secure and store it safely, it can be used by anyone to control your bot.", "توکنت رو امن نگه دار، هر کسی با اون می‌تونه رباتت رو کنترل کنه.")
                    .replace("Sorry, this username is already taken. Please try something different.", "ببخشید، این نام کاربری قبلاً گرفته شده. یه اسم دیگه امتحان کن.")
                    .replace("Sorry, the bot name is invalid.", "ببخشید، اسم ربات معتبر نیست.")
                    .replace("Choose a bot to edit:", "رباتی که می‌خوای ویرایش کنی رو انتخاب کن:")
                    .replace("I can help you create and manage sticker sets.", "من می‌تونم بهت کمک کنم ست استیکر بسازی و مدیریتش کنی.")
                    .replace("create a new sticker set", "ساخت ست استیکر جدید")
                    .replace("add a sticker to a set", "اضافه کردن استیکر به ست")
                    .replace("delete a sticker from a set", "حذف استیکر از ست")
                    .replace("Alright! A new sticker set. How are we going to call it? Please choose a name for your set.", "خب! یه ست استیکر جدید. اسمش رو چی بذاریم؟ لطفاً یه اسم برای ستت انتخاب کن.")
                    .replace("Please send me the sticker.", "لطفاً استیکر رو برام بفرست.")
                    .replace("Thanks! Now send me an emoji that corresponds to your first sticker.", "ممنون! حالا یه ایموجی که با استیکر اولت جور باشه بفرست.")
                    .replace("Invalid command.", "دستور نامعتبره.")
                    .replace("Unknown command.", "دستور ناشناخته‌ست.");
                messageText = _t;
            }
        }
""" + _old, 1)
p.write_text(s)
print("Bot texts Persian display")

# 2027-01-01 mahdi: built-in HTTPS/WebSocket transport (national-internet
# prototype). tgnet connects to a loopback SOCKS5 listener; each stream
# rides inside WSS to our server (/apiws via Caddy), with direct TCP
# fallback inside the transport. Hidden/automatic: stored proxy settings
# are ignored and no proxy UI is shown.
import shutil as _shutil
_src = pathlib.Path(__file__).resolve().parent / "webproto" / "HamGapWebTransport.java"
_dst = root / "TMessagesProj/src/main/java/org/telegram/messenger/HamGapWebTransport.java"
_shutil.copyfile(_src, _dst)
_shutil.copyfile(pathlib.Path(__file__).resolve().parent / "webproto" / "HamGapAds.java",
                 root / "TMessagesProj/src/main/java/org/telegram/messenger/HamGapAds.java")
print("HamGapWebTransport.java + HamGapAds.java installed")

p = root / "TMessagesProj/src/main/java/org/telegram/tgnet/ConnectionsManager.java"
s = p.read_text()
_old = "import org.telegram.messenger.FileLoader;"
assert _old in s
s = s.replace(_old, _old + "\nimport org.telegram.messenger.HamGapWebTransport;", 1)
_old = """        final SharedPreferences preferences = ApplicationLoader.applicationContext.getSharedPreferences("mainconfig", Activity.MODE_PRIVATE);
        final ProxySettings proxySettings = ProxySettings.fromSharedPreferences(preferences);
        if (preferences.getBoolean("proxy_enabled", false) && proxySettings.isValid()) {
            if (proxySettings.getType() == ProxySettings.Type.WEB) {
                int localPort = WebProxyTransport.start(proxySettings.getAddress(), proxySettings.getSecret());
                native_setProxySettings(currentAccount, "127.0.0.1", localPort != 0 ? localPort : 9, "", "",
                        proxySettings.getSecret());
            } else {
                native_setProxySettings(currentAccount, proxySettings.getAddress(), proxySettings.getPort(),
                        proxySettings.getUser(), proxySettings.getPassword(), proxySettings.getSecret());
            }
        }"""
assert _old in s, "ConnectionsManager.init proxy anchor not found"
s = s.replace(_old, """        int hamGapWebPort = HamGapWebTransport.start();
        if (hamGapWebPort != 0) {
            native_setProxySettings(currentAccount, "127.0.0.1", hamGapWebPort, "", "", "");
        }""", 1)
p.write_text(s)
print("Built-in HTTPS/WebSocket transport is the automatic default")

# Any legacy proxy toggle must not disable the built-in transport.
p = root / "TMessagesProj/src/main/java/org/telegram/tgnet/ConnectionsManager.java"
s = p.read_text()
_old = """        for (int a = 0; a < UserConfig.MAX_ACCOUNT_COUNT; a++) {
            if (enabled && settings != null && settings.isValid()) {
                native_setProxySettings(a, address, port, username, password, secret);
            } else {
                native_setProxySettings(a, "", 1080, "", "", "");
            }"""
assert _old in s, "setProxySettings loop anchor not found"
s = s.replace(_old, """        int hamGapWebPort = HamGapWebTransport.start();
        for (int a = 0; a < UserConfig.MAX_ACCOUNT_COUNT; a++) {
            if (hamGapWebPort != 0) {
                native_setProxySettings(a, "127.0.0.1", hamGapWebPort, "", "", "");
            } else {
                native_setProxySettings(a, "", 1080, "", "", "");
            }""", 1)
p.write_text(s)
print("Legacy proxy toggles keep built-in transport")

# 2027-01-01 mahdi: «تبلیغات» at bottom of channel/group conversations,
# same online panel control (placement "bottom"). Not in private chats
# (currentChat == null there) and not inside the advertised channel.
p = root / "TMessagesProj/src/main/java/org/telegram/ui/ChatActivity.java"
s = p.read_text()
_old = "        chatInputBubbleContainer.addView(chatActivityEnterView, LayoutHelper.createFrame(LayoutHelper.MATCH_PARENT, LayoutHelper.WRAP_CONTENT, Gravity.LEFT | Gravity.BOTTOM, 7, 0, 7, 0));"
assert _old in s, "ChatActivity enter view anchor not found"
s = s.replace(_old, _old + """
        if (currentChat != null) {
            android.view.View _adRow = org.telegram.messenger.HamGapAds.createRow(context, currentAccount, "bottom", dialog_id, (channelId, username) -> {
                Bundle _args = new Bundle();
                _args.putLong("chat_id", channelId);
                presentFragment(new ChatActivity(_args));
            });
            chatInputBubbleContainer.addView(_adRow, LayoutHelper.createFrame(LayoutHelper.MATCH_PARENT, 58, Gravity.LEFT | Gravity.BOTTOM, 7, 0, 7, 58));
        }""", 1)
p.write_text(s)
print("Bottom ads row in channels/groups")

# 2027-01-01 mahdi: BotFather/Stickers full Persian sweep (display layer)
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/MessageObject.java"
s = p.read_text()
_old = "                messageText = _t;"
assert _old in s
s = s.replace(_old, '                _t = _t\n                    .replace("What do you want to do with the bot?", "با این ربات می\u200cخوای چیکار کنی؟")\n                    .replace("What would you like to change?", "چی رو می\u200cخوای تغییر بدی؟")\n                    .replace("Send me the new name for your bot.", "اسم جدید رباتت رو بفرست.")\n                    .replace("Send me the new description for the bot.", "توضیحات جدید رباتت رو بفرست.")\n                    .replace("Send me the new \'About\' text.", "متن «درباره»ی جدید رو بفرست.")\n                    .replace("Send me a list of commands for your bot.", "لیست دستورهای رباتت رو بفرست.")\n                    .replace("Please use this format:", "لطفاً با این قالب بفرست:")\n                    .replace("Choose a bot to edit:", "رباتی که می\u200cخوای ویرایش کنی رو انتخاب کن:")\n                    .replace("Here is your current bot list.", "این لیست ربات\u200cهای فعلی توئه.")\n                    .replace("You have currently no bots.", "الان هیچ رباتی نداری.")\n                    .replace("That bot is no longer available.", "اون ربات دیگه در دسترس نیست.")\n                    .replace("Sorry, that name is invalid.", "ببخشید، این اسم معتبر نیست.")\n                    .replace("Please try a different one.", "لطفاً یه اسم دیگه امتحان کن.")\n                    .replace("Please choose a different name.", "لطفاً یه اسم دیگه انتخاب کن.")\n                    .replace("Sorry, this username is already taken.", "ببخشید، این نام کاربری قبلاً گرفته شده.")\n                    .replace("Please send a username for your bot.", "لطفاً یه نام کاربری برای رباتت بفرست.")\n                    .replace("Send the bot\'s username:", "نام کاربری ربات رو بفرست:")\n                    .replace("It must end in `bot`.", "باید به bot ختم بشه.")\n                    .replace("The old token stopped working.", "توکن قبلی دیگه کار نمی\u200cکنه.")\n                    .replace("The old token will stop working immediately.", "توکن قبلی بلافاصله از کار می\u200cافته.")\n                    .replace("The current token will stop working immediately, and every session logged in with it will be terminated.", "توکن فعلی بلافاصله از کار می\u200cافته و همه\u200cی نشست\u200cهای واردشده با اون قطع می\u200cشن.")\n                    .replace("This cannot be undone: the token stops working and every session of the bot is terminated.", "این کار برگشت نداره: توکن از کار می\u200cافته و همه\u200cی نشست\u200cهای ربات قطع می\u200cشن.")\n                    .replace("Its token no longer works and all of its sessions have been terminated.", "توکنش دیگه کار نمی\u200cکنه و همه\u200cی نشست\u200cهاش قطع شدن.")\n                    .replace("Here is the token for bot", "این توکن رباته:")\n                    .replace("Anything else I can do for you?", "کار دیگه\u200cای هم هست که برات انجام بدم؟")\n                    .replace("There is nothing to cancel.", "چیزی برای لغو کردن نیست.")\n                    .replace("I wasn\'t doing anything anyway.", "داشتم کاری انجام نمی\u200cدادم.")\n                    .replace("Unknown command.", "دستور ناشناخته\u200cست.")\n                    .replace("I do not know that command. Send /help for the list.", "این دستور رو نمی\u200cشناسم. برای دیدن لیست، /help رو بفرست.")\n                    .replace("Sorry, deleting bots is not supported on this server.", "ببخشید، حذف ربات روی این سرور پشتیبانی نمی\u200cشه.")\n                    .replace("Something went wrong, I forgot which bot we were editing.", "یه مشکلی پیش اومد، یادم رفت کدوم ربات رو داشتیم ویرایش می\u200cکردیم.")\n                    .replace("Something went wrong, I forgot what we were doing.", "یه مشکلی پیش اومد، یادم رفت داشتیم چیکار می\u200cکردیم.")\n                    .replace("Send /newpack to create a sticker pack.", "برای ساخت پک استیکر، /newpack رو بفرست.")\n                    .replace("Send /newpack to create a sticker pack or /newemoji to create a custom emoji pack.", "برای ساخت پک استیکر /newpack و برای ساخت پک ایموجی سفارشی /newemoji رو بفرست.")\n                    .replace("Start a pack first with /newpack or /newemoji.", "اول با /newpack یا /newemoji یه پک شروع کن.")\n                    .replace("Alright, a new sticker pack. Send me a title for it.", "خب، یه پک استیکر جدید. یه عنوان براش بفرست.")\n                    .replace("Send a sticker material document to add, or /cancel.", "فایل استیکر رو برای اضافه\u200cکردن بفرست، یا /cancel رو بزن.")\n                    .replace("Now send the sticker material document to add.", "حالا فایل استیکر رو برای اضافه\u200cکردن بفرست.")\n                    .replace("Send the emoji for the last document, or /cancel.", "ایموجی مربوط به آخرین فایل رو بفرست، یا /cancel رو بزن.")\n                    .replace("Now send the emoji that should be associated with this item.", "حالا ایموجی مربوط به این مورد رو بفرست.")\n                    .replace("Now send the emoji that should be associated with this added item.", "حالا ایموجی مربوط به این مورد اضافه\u200cشده رو بفرست.")\n                    .replace("Your pack is published and installed.", "پکت منتشر و نصب شد.")\n                    .replace("You don\'t have any packs yet. Use /newpack or /newemoji to create one.", "هنوز هیچ پکی نداری. برای ساختش از /newpack یا /newemoji استفاده کن.")\n                    .replace("That pack is no longer available.", "اون پک دیگه در دسترس نیست.")\n                    .replace("That short name is already taken.", "این نام کوتاه قبلاً گرفته شده.")\n                    .replace("Sorry, this short name is invalid.", "ببخشید، این نام کوتاه معتبر نیست.")\n                    .replace("That document is already in this pack.", "این فایل قبلاً توی این پک هست.")\n                    .replace("Please send a sticker, custom emoji, TGS, Lottie JSON, or WebP document.", "لطفاً یه استیکر، ایموجی سفارشی، فایل TGS، Lottie JSON یا WebP بفرست.")\n                    .replace("Sticker pack editing is not available right now.", "ویرایش پک استیکر الان در دسترس نیست.")\n                    .replace("Sticker pack listing is not available right now.", "لیست پک\u200cهای استیکر الان در دسترس نیست.")\n                    .replace("I lost the pack selection.", "انتخاب پک رو از دست دادم.")\n                    .replace("Please enter a different title.", "لطفاً یه عنوان دیگه وارد کن.")\n                    .replace("Send it as a photo, not as a file.", "به\u200cصورت عکس بفرست، نه فایل.")\n                    .replace("Choose a bot to create a new game for.", "رباتی رو انتخاب کن که می\u200cخوای براش بازی جدید بسازی.")\n                    .replace("Choose a bot to edit one of its games.", "رباتی رو انتخاب کن که می\u200cخوای یکی از بازی\u200cهاش رو ویرایش کنی.")\n                    .replace("OK. Please enter a title for the game.", "خب. لطفاً یه عنوان برای بازی وارد کن.")\n                    .replace("Send me the new title for the game.", "عنوان جدید بازی رو بفرست.")\n                    .replace("Send me the new description for the game.", "توضیحات جدید بازی رو بفرست.")\n                    .replace("Please upload a photo, 640x360 pixels.", "لطفاً یه عکس با اندازه\u200cی 640x360 آپلود کن.")\n                    .replace("Success! Game updated.", "انجام شد! بازی به\u200cروز شد.")\n                    .replace("Done! Congratulations on your new game.", "انجام شد! ساخت بازی جدیدت مبارک.")\n                    .replace("Success! Inline settings updated.", "انجام شد! تنظیمات اینلاین به\u200cروز شد.")\n                    .replace("Success! Inline feedback settings updated.", "انجام شد! تنظیمات بازخورد اینلاین به\u200cروز شد.")\n                    .replace("With inline mode on, people can use the bot in any chat by typing its username in the message field.", "با روشن\u200cبودن حالت اینلاین، کاربرا می\u200cتونن با نوشتن نام کاربری ربات در کادر پیام، در هر چتی ازش استفاده کنن.")\n                    .replace("Group invitations are blocked: the bot can\'t be added to groups.", "دعوت به گروه بسته\u200cست: ربات رو نمی\u200cشه به گروه\u200cها اضافه کرد.")\n                    .replace("The bot will receive all messages that people send to groups.", "ربات همه\u200cی پیام\u200cهایی که مردم در گروه\u200cها می\u200cفرستن رو دریافت می\u200cکنه.")\n                    .replace("People will see this description when they open a chat with your bot, in a block titled \'What can this bot do?\'.", "مردم وقتی چت رباتت رو باز کنن، این توضیحات رو در بخشی با عنوان «این ربات چه کاری می\u200cتونه انجام بده؟» می\u200cبینن.")\n                    .replace("Now send me the title for the menu button, e.g.", "حالا عنوان دکمه\u200cی منو رو بفرست، مثلاً")\n                    .replace("Sorry, that menu button is invalid.", "ببخشید، این دکمه\u200cی منو معتبر نیست.")\n                    .replace("Bot Management is currently", "مدیریت ربات در حال حاضر")\n                    .replace("create a new bot", "ساخت ربات جدید")\n                    .replace("edit bots", "ویرایش ربات\u200cها")\n                    .replace("start the sticker pack assistant", "شروع دستیار پک استیکر")\n                    .replace("create a sticker pack", "ساخت پک استیکر");\n                messageText = _t;', 1)
_old2 = "        if (messageText == null) {"
assert _old2 in s
s = s.replace(_old2, '        if (messageOwner != null && messageOwner.reply_markup instanceof TLRPC.TL_replyInlineMarkup) {\n            for (org.telegram.tgnet.tl.TL_keyboard.KeyboardInlineButtonRow _row : ((TLRPC.TL_replyInlineMarkup) messageOwner.reply_markup).rows) {\n                if (_row.buttons == null) continue;\n                for (org.telegram.tgnet.tl.TL_keyboard.KeyboardInlineButton _b : _row.buttons) {\n                    if (_b.text == null) continue;\n                    switch (_b.text) {\n                        case "Back to Edit Bot": _b.text = "برگشت به ویرایش ربات"; break;\n                        case "Back to Menu": _b.text = "برگشت به منو"; break;\n                        case "Back": _b.text = "برگشت"; break;\n                        case "Cancel": _b.text = "لغو"; break;\n                        case "Delete Bot": _b.text = "حذف ربات"; break;\n                        case "Yes, delete the bot": _b.text = "بله، ربات رو حذف کن"; break;\n                        case "Yes, I am totally sure": _b.text = "بله، کاملاً مطمئنم"; break;\n                        case "Edit Bot": _b.text = "ویرایش ربات"; break;\n                        case "Edit Description Picture": _b.text = "ویرایش عکس توضیحات"; break;\n                        case "Create a New Bot": _b.text = "ساخت ربات جدید"; break;\n                        case "Open App": _b.text = "باز کردن برنامه"; break;\n                        case "Skip": _b.text = "رد کردن"; break;\n                        case "Done": _b.text = "انجام شد"; break;\n                        case "Enable": _b.text = "فعال کردن"; break;\n                        case "Disable": _b.text = "غیرفعال کردن"; break;\n                        case "Turn location data off": _b.text = "خاموش کردن داده\u200cی موقعیت"; break;\n                        case "Find a username": _b.text = "پیدا کردن نام کاربری"; break;\n                    }\n                }\n            }\n        }\n' + _old2, 1)
p.write_text(s)
print("BotFather/Stickers Persian sweep")

# 2027-01-01 URGENT mahdi: bot commands broke after Persian display layer.
# Cause: message text length changed but bot_command entities kept old
# offsets, so tapping a command sent the wrong substring. Rebuild
# bot_command entities from the translated text; command names stay
# exactly /start /newbot /mybots /newpack /cancel etc.
p = root / "TMessagesProj/src/main/java/org/telegram/messenger/MessageObject.java"
s = p.read_text()
_old = "                messageText = _t;"
assert _old in s
_fix = """                messageText = _t;
                if (messageOwner.entities != null) {
                    java.util.Iterator<TLRPC.MessageEntity> _it = messageOwner.entities.iterator();
                    while (_it.hasNext()) {
                        TLRPC.MessageEntity _e = _it.next();
                        if (_e instanceof TLRPC.TL_messageEntityBotCommand || _e.offset + _e.length > _t.length()) {
                            _it.remove();
                        }
                    }
                    java.util.regex.Matcher _m = java.util.regex.Pattern.compile("/[a-zA-Z][a-zA-Z0-9_]*").matcher(_t);
                    while (_m.find()) {
                        TLRPC.TL_messageEntityBotCommand _cmd = new TLRPC.TL_messageEntityBotCommand();
                        _cmd.offset = _m.start();
                        _cmd.length = _m.end() - _m.start();
                        messageOwner.entities.add(_cmd);
                    }
                }"""
s = s.replace(_old, _fix)
p.write_text(s)
print("Bot command entities rebuilt after Persian display")
