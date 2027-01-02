package io.openappcc.hook;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.content.pm.VersionedPackage;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Parcelable;
import android.os.StrictMode;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.provider.Settings;
import android.util.Base64;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.ActionMode;
import android.view.KeyEvent;
import android.view.KeyboardShortcutGroup;
import android.view.Menu;
import android.view.MenuItem;
import android.view.MotionEvent;
import android.view.SearchEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.webkit.MimeTypeMap;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.lang.ref.WeakReference;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Early-init ContentProvider (initOrder=Integer.MAX_VALUE) providing optional pure-Java hooks:
 * original signature spoof, Android ID override, Build.MODEL override, locale override, and FLAG_SECURE control.
 */
public final class BootstrapProvider extends ContentProvider {
    private static final String MANAGER_PKG = "io.openappcc";
    private static final String META_NAME = "__openappcc_meta.properties";
    private static final String SEED_ASSET = "openappcc_seed.zip";
    private static final String SEED_MARKER = ".openappcc_seeded";
    private static final String SEED_LOCK_FILE = ".openappcc_seed.lock";
    private static final int IME_FLAG_NO_PERSONALIZED_LEARNING = 0x01000000;
    private static final int MAX_MAIN_LOOP_RECOVERIES = 8;
    private static final int MAX_ARCHIVE_ENTRIES = 50_000;
    private static final long MAX_XML_ENTRY_BYTES = 16L * 1024L * 1024L;
    private static final long MAX_IMPORT_ZIP_BYTES = 512L * 1024L * 1024L;
    private static final long MAX_TOTAL_EXTRACT_BYTES = 512L * 1024L * 1024L;
    private static final int PIN_MAX_FAILS = 5;
    private static final long PIN_BASE_COOLDOWN_MS = 30_000L;
    private static final long PIN_MAX_COOLDOWN_MS = 10L * 60_000L;
    private static final int MAX_PREFS_JSON_BYTES = 2 * 1024 * 1024;
    private static final int MAX_LOGCAT_BYTES = 512 * 1024;
    private static final int IPC_PROTOCOL_VERSION = 1;
    private static final String OTP_VAULT_FILE = ".openappcc_otp.vault";
    private static final String OTP_KEY_ALIAS = "io.openappcc.clone_otp.v1";
    private static final byte[] OTP_VAULT_MAGIC = {'O', 'T', 'P', '1'};
    private static final int MAX_OTP_PAYLOAD_BYTES = 256;
    private static final int MAX_PREFS_FILES = 100;
    private static final int MAX_PREFS_ENTRIES_PER_FILE = 200;
    private static final int MAX_PREFS_VALUE_CHARS = 200;
    private static final int MAX_DB_FILES = 100;
    private static final int MAX_DB_TABLES_PER_FILE = 200;
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final Pattern SAFE_ACTION_PAT = Pattern.compile("^[A-Za-z0-9._-]+$");

    private static final Object SEED_LOCK = new Object();
    private static final Object PIN_LOCK_STATE = new Object();
    private static int sPinFailCount;
    private static long sPinLockUntilMs;
    private static final AtomicBoolean sSeedForceRestored = new AtomicBoolean(false);
    private static final AtomicBoolean sAudioMutedStart = new AtomicBoolean(false);
    private static final AtomicBoolean sWelcomeShown = new AtomicBoolean(false);
    private static final AtomicBoolean sExitTimerScheduled = new AtomicBoolean(false);
    private static final AtomicBoolean sNotifPermRequested = new AtomicBoolean(false);
    private static final AtomicInteger sMainCrashCount = new AtomicInteger(0);
    private static final AtomicInteger sProxyIdx = new AtomicInteger(0);
    private static final ThreadLocal<Boolean> sBypassInAppBrowser = new ThreadLocal<>();

    private static volatile Thread.UncaughtExceptionHandler sCrashWrapper;
    private static volatile boolean sIgnoreCrashes;
    private static volatile boolean sHideNotifDots;
    private static volatile boolean sStripNotifActions;
    private static volatile Integer sNotifColor;
    private static volatile boolean sNotifNoVibrate;
    private static volatile int sNotifVisibility = -99;
    private static volatile boolean sPrefsInspectorEnabled;
    private static volatile String sDeleteOnExitPaths;
    private static volatile String sExitBroadcastAction;
    private static volatile Object sRealPm;
    private static volatile Object sRealNm;
    private static volatile Object sRealAm;
    private static volatile Object sRealShortcut;
    private static volatile Signature[] sOrigSig;
    private static volatile String sManagerCert;
    private static volatile String sOrigPkg;
    private static volatile String sClonedPkg;
    private static volatile Object sClipListener;
    private static volatile WeakReference<Activity> sLatestActivity = new WeakReference<>(null);

    @SuppressWarnings("deprecation")
    private static String getMetaString(Bundle meta, String key) {
        if (meta == null || key == null) return null;
        try {
            Object v = meta.get(key);
            return v != null ? String.valueOf(v) : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean getMetaBool(Bundle meta, String key) {
        return "true".equalsIgnoreCase(getMetaString(meta, key));
    }

    private static int getMetaInt(Bundle meta, String key, int defVal) {
        String s = getMetaString(meta, key);
        if (s == null) return defVal;
        try {
            return Integer.parseInt(s.trim());
        } catch (Throwable ignored) {
            return defVal;
        }
    }

    @SuppressWarnings("deprecation")
    private static Integer parseColorMeta(Bundle meta, String key) {
        if (meta == null || key == null) return null;
        try {
            Object raw = meta.get(key);
            if (raw == null) return null;
            if (raw instanceof Integer) return (Integer) raw;
            String s = String.valueOf(raw).trim();
            if (s.isEmpty()) return null;
            return Color.parseColor(s);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean isIsolatedProcess() {
        try {
            if (Build.VERSION.SDK_INT >= 28) {
                return android.os.Process.isIsolated();
            }
        } catch (Throwable ignored) {
        }
        try {
            int appId = android.os.Process.myUid() % 100000;
            return (appId >= 99000 && appId <= 99999)
                    || (appId >= 90000 && appId <= 98999);
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public boolean onCreate() {
        if (isIsolatedProcess()) {
            return true;
        }
        Context ctx = getContext();
        if (ctx == null) return true;
        String clonedPkg = null;
        try {
            clonedPkg = ctx.getPackageName();
            sClonedPkg = clonedPkg;
        } catch (Throwable ignored) {
        }
        if (clonedPkg == null) return true;

        try {
            installCrashLogger(ctx, clonedPkg, false);
        } catch (Throwable ignored) {
        }

        Bundle meta = null;
        try {
            ApplicationInfo ai = ctx.getPackageManager()
                    .getApplicationInfo(clonedPkg, PackageManager.GET_META_DATA);
            meta = ai != null ? ai.metaData : null;
        } catch (Throwable ignored) {
        }
        if (meta == null) return true;

        String origPkg = null;
        try {
            origPkg = getMetaString(meta, "io.openappcc.ORIGINAL");
            String mgrCert = getMetaString(meta, "io.openappcc.MANAGER_CERT");
            sOrigPkg = origPkg;
            sManagerCert = (mgrCert != null && !mgrCert.isEmpty()) ? mgrCert.toLowerCase(Locale.US) : null;
        } catch (Throwable ignored) {
        }

        boolean ignoreCrashes = false;
        try {
            ignoreCrashes = getMetaBool(meta, "io.openappcc.IGNORE_CRASHES");
            if (ignoreCrashes) {
                installCrashLogger(ctx, clonedPkg, true);
            }
        } catch (Throwable ignored) {
        }

        try {
            if (getMetaBool(meta, "io.openappcc.NO_STRICT_MODE")) {
                disableStrictMode();
            }
        } catch (Throwable ignored) {
        }

        boolean restoreSeedStart = false;
        try {
            restoreSeedStart = getMetaBool(meta, "io.openappcc.RESTORE_SEED_START");
        } catch (Throwable ignored) {
        }

        try {
            sPrefsInspectorEnabled = getMetaBool(meta, "io.openappcc.PREFS_INSPECTOR");
        } catch (Throwable ignored) {
        }

        try {
            if (isUserUnlocked(ctx)) {
                unpackSeedIfNeeded(ctx, clonedPkg, origPkg, restoreSeedStart);
            }
        } catch (Throwable ignored) {
        }

        String sigB64 = null;
        String fakeAndroidId = null;
        try {
            sigB64 = getMetaString(meta, "io.openappcc.ORIGINAL_SIG");
            fakeAndroidId = getMetaString(meta, "io.openappcc.ANDROID_ID");
        } catch (Throwable ignored) {
        }

        boolean muteNotifs = false;
        try {
            muteNotifs = getMetaBool(meta, "io.openappcc.MUTE_NOTIFS");
        } catch (Throwable ignored) {
        }
        boolean hideNotifDots = false;
        try {
            hideNotifDots = getMetaBool(meta, "io.openappcc.HIDE_NOTIF_DOTS");
            sHideNotifDots = hideNotifDots;
        } catch (Throwable ignored) {
        }
        boolean stripNotifActions = false;
        try {
            stripNotifActions = getMetaBool(meta, "io.openappcc.STRIP_NOTIF_ACTIONS");
            sStripNotifActions = stripNotifActions;
        } catch (Throwable ignored) {
        }
        Integer notifColor = null;
        try {
            notifColor = parseColorMeta(meta, "io.openappcc.NOTIF_COLOR");
            sNotifColor = notifColor;
        } catch (Throwable ignored) {
        }
        boolean notifNoVibrate = false;
        try {
            notifNoVibrate = getMetaBool(meta, "io.openappcc.NOTIF_NO_VIBRATE");
            sNotifNoVibrate = notifNoVibrate;
        } catch (Throwable ignored) {
        }
        int notifVisibility = -99;
        try {
            int rawVis = getMetaInt(meta, "io.openappcc.NOTIF_VISIBILITY", -99);
            if (rawVis == -1 || rawVis == 0 || rawVis == 1) {
                notifVisibility = rawVis;
            }
            sNotifVisibility = notifVisibility;
        } catch (Throwable ignored) {
        }
        boolean hookShortcuts = false;
        try {
            hookShortcuts = getMetaBool(meta, "io.openappcc.HOOK_SHORTCUTS");
        } catch (Throwable ignored) {
        }
        boolean inAppBrowser = false;
        try {
            inAppBrowser = getMetaBool(meta, "io.openappcc.IN_APP_BROWSER");
        } catch (Throwable ignored) {
        }
        boolean pkgRenamed = origPkg != null && !origPkg.isEmpty() && !origPkg.equals(clonedPkg);
        boolean needsNotifHooks = muteNotifs || hideNotifDots || stripNotifActions
                || notifColor != null || notifNoVibrate || notifVisibility != -99 || pkgRenamed;

        try {
            if ((sigB64 != null && !sigB64.isEmpty())
                    || (fakeAndroidId != null && !fakeAndroidId.isEmpty())
                    || (Build.VERSION.SDK_INT >= 28 && Build.VERSION.SDK_INT < 30
                    && (needsNotifHooks || hookShortcuts || inAppBrowser))) {
                unsealHiddenApis();
            }
        } catch (Throwable ignored) {
        }

        try {
            if (sigB64 != null && !sigB64.isEmpty()) {
                byte[] sigBytes = Base64.decode(sigB64, Base64.DEFAULT);
                if (sigBytes != null && sigBytes.length > 0) {
                    Signature[] fakeSigs = new Signature[]{new Signature(sigBytes)};
                    sOrigSig = fakeSigs;
                    installPmHook(ctx, clonedPkg, origPkg, fakeSigs);
                }
            }
        } catch (Throwable ignored) {
        }

        try {
            if (fakeAndroidId != null && !fakeAndroidId.isEmpty()) {
                installAndroidIdHook(ctx, fakeAndroidId);
            }
        } catch (Throwable ignored) {
        }

        try {
            String customModel = getMetaString(meta, "io.openappcc.BUILD_MODEL");
            if (customModel != null && !customModel.isEmpty()) {
                applyBuildModel(customModel);
            }
        } catch (Throwable ignored) {
        }

        try {
            String buildProps = getMetaString(meta, "io.openappcc.BUILD_PROPS");
            if (buildProps != null && !buildProps.isEmpty()) {
                applyBuildProps(buildProps);
            }
        } catch (Throwable ignored) {
        }

        try {
            String jvmProxy = getMetaString(meta, "io.openappcc.JVM_PROXY");
            if (jvmProxy != null && !jvmProxy.isEmpty()) {
                applyJvmProxy(jvmProxy);
            }
        } catch (Throwable ignored) {
        }

        try {
            String userAgent = getMetaString(meta, "io.openappcc.USER_AGENT");
            if (userAgent != null && !userAgent.isEmpty()) {
                applyUserAgent(userAgent);
            }
        } catch (Throwable ignored) {
        }

        try {
            if (getMetaBool(meta, "io.openappcc.WEBVIEW_DEBUG")) {
                enableWebViewDebug();
            }
        } catch (Throwable ignored) {
        }

        Locale customLocale = null;
        try {
            String localeTag = getMetaString(meta, "io.openappcc.LOCALE");
            if (localeTag != null && !localeTag.isEmpty()) {
                customLocale = Locale.forLanguageTag(localeTag.replace('_', '-'));
                if (customLocale != null) {
                    applyLocale(ctx, customLocale);
                }
            }
        } catch (Throwable ignored) {
        }

        float fontScale = 0f;
        try {
            int fontScalePct = getMetaInt(meta, "io.openappcc.FONT_SCALE", 100);
            if (fontScalePct != 100 && fontScalePct >= 75 && fontScalePct <= 150) {
                fontScale = fontScalePct / 100f;
                applyFontScale(ctx, fontScale);
            }
        } catch (Throwable ignored) {
        }

        try {
            int clipTimeoutSec = getMetaInt(meta, "io.openappcc.CLIPBOARD_TIMEOUT", 0);
            if (clipTimeoutSec > 0) {
                installClipboardTimeout(ctx, clipTimeoutSec);
            }
        } catch (Throwable ignored) {
        }

        String effectiveOrigPkg = (origPkg != null && !origPkg.isEmpty()) ? origPkg : clonedPkg;
        try {
            if (muteNotifs) {
                muteNotifications(ctx);
            }
            if (needsNotifHooks) {
                installNotificationHook(ctx, clonedPkg, effectiveOrigPkg, muteNotifs,
                        hideNotifDots, stripNotifActions, notifColor, notifNoVibrate, notifVisibility);
            }
        } catch (Throwable ignored) {
        }
        if (needsNotifHooks) {
            try {
                installForegroundNotificationHook(ctx, clonedPkg, effectiveOrigPkg, muteNotifs,
                        hideNotifDots, stripNotifActions, notifColor, notifNoVibrate, notifVisibility);
            } catch (Throwable ignored) {
            }
        }
        if (hookShortcuts && pkgRenamed) {
            try {
                installShortcutHook(ctx, clonedPkg, effectiveOrigPkg);
            } catch (Throwable ignored) {
            }
        }
        if (inAppBrowser) {
            try {
                installInAppBrowserHook(clonedPkg);
            } catch (Throwable ignored) {
            }
        }

        try {
            int exitTimerMin = getMetaInt(meta, "io.openappcc.EXIT_TIMER_MIN", 0);
            if (exitTimerMin > 0) {
                scheduleExitTimerOnce(exitTimerMin);
            }
        } catch (Throwable ignored) {
        }

        String forceDarkMode = null;
        try {
            forceDarkMode = getMetaString(meta, "io.openappcc.FORCE_DARK");
        } catch (Throwable ignored) {
        }
        String cutoutMode = null;
        try {
            cutoutMode = getMetaString(meta, "io.openappcc.CUTOUT_MODE");
        } catch (Throwable ignored) {
        }
        boolean forceCopy = false;
        try {
            forceCopy = getMetaBool(meta, "io.openappcc.FORCE_COPY");
        } catch (Throwable ignored) {
        }
        boolean decoyCalc = false;
        try {
            decoyCalc = getMetaBool(meta, "io.openappcc.DECOY_CALC");
        } catch (Throwable ignored) {
        }
        boolean muteAudioStart = false;
        try {
            muteAudioStart = getMetaBool(meta, "io.openappcc.MUTE_AUDIO_START");
        } catch (Throwable ignored) {
        }
        String deleteOnExitPaths = null;
        try {
            deleteOnExitPaths = getMetaString(meta, "io.openappcc.DELETE_ON_EXIT");
            sDeleteOnExitPaths = deleteOnExitPaths;
        } catch (Throwable ignored) {
        }
        String exitBroadcastAction = null;
        try {
            exitBroadcastAction = getMetaString(meta, "io.openappcc.EXIT_BROADCAST");
            sExitBroadcastAction = exitBroadcastAction;
        } catch (Throwable ignored) {
        }

        try {
            String shotMode = getMetaString(meta, "io.openappcc.SCREENSHOTS");
            boolean keepScreenOn = getMetaBool(meta, "io.openappcc.KEEP_SCREEN_ON");
            boolean immersiveMode = getMetaBool(meta, "io.openappcc.IMMERSIVE");
            boolean clearOnExit = getMetaBool(meta, "io.openappcc.CLEAR_ON_EXIT");
            boolean forceCloseOnExit = getMetaBool(meta, "io.openappcc.FORCE_CLOSE_EXIT");
            String lockPinHash = getMetaString(meta, "io.openappcc.LOCK_PIN_HASH");
            String lockPatternHash = getMetaString(meta, "io.openappcc.LOCK_PATTERN_HASH");
            String lockOtpSecret = getMetaString(meta, "io.openappcc.LOCK_OTP_SECRET");
            boolean lockOtpEnabled = getMetaBool(meta, "io.openappcc.LOCK_OTP_ENABLED");
            if (lockOtpSecret != null && !lockOtpSecret.trim().isEmpty()) {
                lockOtpEnabled = true;
                try {
                    if (isUserUnlocked(ctx) && !hasCloneOtpVault(ctx)) {
                        saveCloneOtpSecret(ctx, clonedPkg, lockOtpSecret.trim());
                    }
                } catch (Throwable ignored) {
                }
            }
            boolean biometricLock = getMetaBool(meta, "io.openappcc.BIOMETRIC_LOCK");
            boolean confirmExit = getMetaBool(meta, "io.openappcc.CONFIRM_EXIT");
            boolean minimizeOnBack = getMetaBool(meta, "io.openappcc.MINIMIZE_BACK");
            Integer statusBarColor = parseColorMeta(meta, "io.openappcc.STATUS_BAR_COLOR");
            Integer navBarColor = parseColorMeta(meta, "io.openappcc.NAV_BAR_COLOR");
            int brightnessPct = getMetaInt(meta, "io.openappcc.BRIGHTNESS", -1);
            String welcomeMsg = getMetaString(meta, "io.openappcc.WELCOME_MSG");
            String expiryDate = getMetaString(meta, "io.openappcc.EXPIRY_DATE");
            boolean incognitoKb = getMetaBool(meta, "io.openappcc.INCOGNITO_KB");
            String transitionAnim = getMetaString(meta, "io.openappcc.TRANSITION_ANIM");

            Context appCtx = ctx.getApplicationContext();
            Application app = appCtx instanceof Application ? (Application) appCtx : resolveApplicationReflect();
            if (app != null) {
                registerLifecycle(app, clonedPkg, customLocale, shotMode,
                        keepScreenOn, immersiveMode, clearOnExit, forceCloseOnExit,
                        lockPinHash, lockPatternHash, lockOtpSecret, lockOtpEnabled, biometricLock,
                        confirmExit, minimizeOnBack, statusBarColor, navBarColor, brightnessPct,
                        fontScale, welcomeMsg, expiryDate, incognitoKb, muteNotifs, ignoreCrashes,
                        forceDarkMode, cutoutMode, forceCopy, decoyCalc, muteAudioStart,
                        deleteOnExitPaths, exitBroadcastAction, transitionAnim);
            }
        } catch (Throwable ignored) {
        }
        return true;
    }

    private static Application resolveApplicationReflect() {
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Method curAt = atClass.getDeclaredMethod("currentActivityThread");
            curAt.setAccessible(true);
            Object at = curAt.invoke(null);
            if (at != null) {
                Method getApp = atClass.getDeclaredMethod("getApplication");
                getApp.setAccessible(true);
                Object app = getApp.invoke(at);
                if (app instanceof Application) return (Application) app;
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> agClass = Class.forName("android.app.AppGlobals");
            Method getInitApp = agClass.getDeclaredMethod("getInitialApplication");
            getInitApp.setAccessible(true);
            Object app = getInitApp.invoke(null);
            if (app instanceof Application) return (Application) app;
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static void unsealHiddenApis() {
        if (Build.VERSION.SDK_INT < 28 || Build.VERSION.SDK_INT >= 30) return;
        try {
            Method forName = Class.class.getDeclaredMethod("forName", String.class);
            Method getDeclaredMethod = Class.class.getDeclaredMethod("getDeclaredMethod", String.class, Class[].class);
            Class<?> vmRuntimeClass = (Class<?>) forName.invoke(null, "dalvik.system.VMRuntime");
            Method getRuntime = (Method) getDeclaredMethod.invoke(vmRuntimeClass, "getRuntime", new Class[0]);
            Method setExemptions = (Method) getDeclaredMethod.invoke(vmRuntimeClass, "setHiddenApiExemptions", new Class[]{String[].class});
            Object runtime = getRuntime.invoke(null);
            setExemptions.invoke(runtime, new Object[]{new String[]{"L"}});
        } catch (Throwable ignored) {
        }
    }

    private static void patchPmField(PackageManager pm, Object proxy) {
        if (pm == null) return;
        for (Class<?> c = pm.getClass(); c != null; c = c.getSuperclass()) {
            try {
                Field f = c.getDeclaredField("mPM");
                f.setAccessible(true);
                f.set(pm, proxy);
                break;
            } catch (NoSuchFieldException ignored) {
            } catch (Throwable ignored) {
                break;
            }
        }
        for (String methodName : new String[]{"disableGetPackageInfoCache", "disableApplicationInfoCache"}) {
            try {
                Method m = pm.getClass().getDeclaredMethod(methodName);
                m.setAccessible(true);
                m.invoke(null);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void installPmHook(Context ctx, String clonedPkg, String origPkg, Signature[] fakeSigs)
            throws Exception {
        Class<?> atClass = Class.forName("android.app.ActivityThread");
        Field sPmField = atClass.getDeclaredField("sPackageManager");
        sPmField.setAccessible(true);
        Object realPm = sPmField.get(null);
        if (realPm == null || (Proxy.isProxyClass(realPm.getClass())
                && Proxy.getInvocationHandler(realPm) instanceof PmHandler)) {
            return;
        }
        sRealPm = realPm;

        Class<?> iPmClass = Class.forName("android.content.pm.IPackageManager");
        Object proxy = Proxy.newProxyInstance(
                iPmClass.getClassLoader(),
                new Class<?>[]{iPmClass},
                new PmHandler(realPm, clonedPkg, origPkg, fakeSigs));
        sPmField.set(null, proxy);

        PackageManager pm = ctx.getPackageManager();
        patchPmField(pm, proxy);
        Context appCtx = ctx.getApplicationContext();
        PackageManager appPm = appCtx != null ? appCtx.getPackageManager() : null;
        if (appPm != null && appPm != pm) {
            patchPmField(appPm, proxy);
        }
    }

    private static Object fastObjectMethod(Object proxy, Method method, Object[] args, String label) {
        if (method.getDeclaringClass() != Object.class) return UNHANDLED_OBJ;
        String name = method.getName();
        if ("equals".equals(name)) {
            return proxy == (args != null && args.length > 0 ? args[0] : null);
        }
        if ("hashCode".equals(name)) {
            return System.identityHashCode(proxy);
        }
        if ("toString".equals(name)) {
            return label + "@" + Integer.toHexString(System.identityHashCode(proxy));
        }
        return UNHANDLED_OBJ;
    }

    private static final Object UNHANDLED_OBJ = new Object();

    private static final class PmHandler implements InvocationHandler {
        private final Object real;
        private final String clonedPkg;
        private final String origPkg;
        private final Signature[] fakeSigs;

        PmHandler(Object real, String clonedPkg, String origPkg, Signature[] fakeSigs) {
            this.real = real;
            this.clonedPkg = clonedPkg;
            this.origPkg = origPkg;
            this.fakeSigs = fakeSigs;
        }

        private static String extractPkg(Object arg) {
            if (arg instanceof String) return (String) arg;
            if (Build.VERSION.SDK_INT >= 26 && arg instanceof VersionedPackage) {
                return ((VersionedPackage) arg).getPackageName();
            }
            return null;
        }

        private static Object withPkg(Object arg, String pkg) {
            if (arg instanceof String) return pkg;
            if (Build.VERSION.SDK_INT >= 26 && arg instanceof VersionedPackage) {
                VersionedPackage vp = (VersionedPackage) arg;
                return Build.VERSION.SDK_INT >= 28
                        ? new VersionedPackage(pkg, vp.getLongVersionCode())
                        : new VersionedPackage(pkg, vp.getVersionCode());
            }
            return arg;
        }

        private Object invokeReal(Method method, Object[] args) throws Throwable {
            try {
                return method.invoke(real, args);
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                throw cause != null ? cause : ite;
            }
        }

        private Object postProcess(String name, boolean isPkgInfo, Object res) {
            if (isPkgInfo && res instanceof PackageInfo) {
                patchSignatures((PackageInfo) res, fakeSigs);
            } else if ("getInstallerPackageName".equals(name)) {
                return "com.android.vending";
            } else if ("getInstallSourceInfo".equals(name) && res != null) {
                return patchInstallSourceInfoParcel(res, "com.android.vending");
            }
            return res;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object fast = fastObjectMethod(proxy, method, args, "PmHandler");
            if (fast != UNHANDLED_OBJ) return fast;
            try {
                String name = method.getName();
                boolean hasSpoofSig = fakeSigs != null && fakeSigs.length > 0;
                if (hasSpoofSig && args != null) {
                    if ("checkSignatures".equals(name) && args.length >= 2) {
                        Object a0 = args[0], a1 = args[1];
                        int myUid = android.os.Process.myUid();
                        boolean bothTargetPkgs = matchesTarget(a0, clonedPkg, origPkg) && matchesTarget(a1, clonedPkg, origPkg);
                        boolean bothMyUid = (a0 instanceof Integer) && (a1 instanceof Integer)
                                && ((Integer) a0) == myUid && ((Integer) a1) == myUid;
                        if (bothTargetPkgs || bothMyUid) {
                            return PackageManager.SIGNATURE_MATCH;
                        }
                    } else if ("checkUidSignatures".equals(name) && args.length >= 2) {
                        int myUid = android.os.Process.myUid();
                        if ((args[0] instanceof Integer) && (args[1] instanceof Integer)
                                && ((Integer) args[0]) == myUid && ((Integer) args[1]) == myUid) {
                            return PackageManager.SIGNATURE_MATCH;
                        }
                    } else if ("hasSigningCertificate".equals(name) && args.length >= 2
                            && args[0] instanceof String && args[1] instanceof byte[]
                            && matchesTarget(args[0], clonedPkg, origPkg)) {
                        int type = (args.length >= 3 && args[2] instanceof Integer) ? (Integer) args[2] : -1;
                        if (matchesFakeCert(fakeSigs, (byte[]) args[1], type)) {
                            return Boolean.TRUE;
                        }
                    } else if ("hasUidSigningCertificate".equals(name) && args.length >= 2
                            && args[0] instanceof Integer && ((Integer) args[0]) == android.os.Process.myUid()
                            && args[1] instanceof byte[]) {
                        int type = (args.length >= 3 && args[2] instanceof Integer) ? (Integer) args[2] : -1;
                        if (matchesFakeCert(fakeSigs, (byte[]) args[1], type)) {
                            return Boolean.TRUE;
                        }
                    }
                }

                boolean isPkgInfo = "getPackageInfo".equals(name) || "getPackageInfoVersioned".equals(name);
                boolean isAppInfo = "getApplicationInfo".equals(name);
                boolean isInstaller = "getInstallerPackageName".equals(name) || "getInstallSourceInfo".equals(name);
                if ((isPkgInfo || isAppInfo || isInstaller) && args != null && args.length > 0) {
                    String reqPkg = extractPkg(args[0]);
                    if (clonedPkg.equals(reqPkg)) {
                        Object res = invokeReal(method, args);
                        return postProcess(name, isPkgInfo, res);
                    }
                    if (origPkg != null && !origPkg.isEmpty() && origPkg.equals(reqPkg) && !origPkg.equals(clonedPkg)) {
                        Object res = null;
                        boolean notFound = false;
                        try {
                            res = invokeReal(method, args);
                        } catch (PackageManager.NameNotFoundException e) {
                            notFound = true;
                        }
                        if (!notFound && res != null) {
                            return res;
                        }
                        Object[] retryArgs = args.clone();
                        retryArgs[0] = withPkg(args[0], clonedPkg);
                        res = postProcess(name, isPkgInfo, invokeReal(method, retryArgs));
                        if (isPkgInfo && res instanceof PackageInfo) {
                            PackageInfo pi = (PackageInfo) res;
                            pi.packageName = origPkg;
                            if (pi.applicationInfo != null) pi.applicationInfo.packageName = origPkg;
                            normalizeComponentPackages(pi.activities, clonedPkg, origPkg);
                            normalizeComponentPackages(pi.services, clonedPkg, origPkg);
                            normalizeComponentPackages(pi.providers, clonedPkg, origPkg);
                            normalizeComponentPackages(pi.receivers, clonedPkg, origPkg);
                        } else if (isAppInfo && res instanceof ApplicationInfo) {
                            ((ApplicationInfo) res).packageName = origPkg;
                        }
                        return res;
                    }
                }
                Object res = invokeReal(method, args);
                if (isPkgInfo && res instanceof PackageInfo) {
                    PackageInfo pi = (PackageInfo) res;
                    if (matchesTarget(pi.packageName, clonedPkg, origPkg)) {
                        patchSignatures(pi, fakeSigs);
                    }
                }
                return res;
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                throw cause != null ? cause : ite;
            }
        }
    }

    private static void normalizeComponentPackages(
            android.content.pm.ComponentInfo[] comps, String clonedPkg, String origPkg) {
        if (comps == null || clonedPkg == null || origPkg == null) return;
        for (android.content.pm.ComponentInfo ci : comps) {
            if (ci == null) continue;
            if (clonedPkg.equals(ci.packageName)) {
                ci.packageName = origPkg;
            }
            if (ci.applicationInfo != null && clonedPkg.equals(ci.applicationInfo.packageName)) {
                ci.applicationInfo.packageName = origPkg;
            }
        }
    }

    private static boolean matchesTarget(Object pkg, String clonedPkg, String origPkg) {
        return clonedPkg.equals(pkg) || (origPkg != null && !origPkg.isEmpty() && origPkg.equals(pkg));
    }

    private static boolean matchesFakeCert(Signature[] fakeSigs, byte[] target, int type) {
        if (fakeSigs == null || target == null) return false;
        for (Signature s : fakeSigs) {
            if (s == null) continue;
            byte[] raw = s.toByteArray();
            if (type == 0) {
                if (Arrays.equals(raw, target)) return true;
            } else if (type == 1) {
                try {
                    byte[] sha = MessageDigest.getInstance("SHA-256").digest(raw);
                    if (Arrays.equals(sha, target)) return true;
                } catch (Throwable ignored) {
                }
            } else {
                if (Arrays.equals(raw, target)) return true;
                try {
                    byte[] sha = MessageDigest.getInstance("SHA-256").digest(raw);
                    if (Arrays.equals(sha, target)) return true;
                } catch (Throwable ignored) {
                }
            }
        }
        return false;
    }

    private static Object patchInstallSourceInfoParcel(Object info, String storePkg) {
        if (!(info instanceof Parcelable) || Build.VERSION.SDK_INT < 30) return info;
        try {
            Set<String> oldPkgs = new LinkedHashSet<>();
            Class<?> cls = info.getClass();
            for (String mName : new String[]{
                    "getInitiatingPackageName",
                    "getInstallingPackageName",
                    "getOriginatingPackageName",
                    "getUpdateOwnerPackageName"
            }) {
                try {
                    Object v = cls.getMethod(mName).invoke(info);
                    if (v instanceof String) {
                        String s = (String) v;
                        if (!s.isEmpty() && !storePkg.equals(s)) oldPkgs.add(s);
                    }
                } catch (Throwable ignored) {
                }
            }
            if (oldPkgs.isEmpty()) return info;

            byte[] raw;
            Parcel p = Parcel.obtain();
            try {
                ((Parcelable) info).writeToParcel(p, 0);
                raw = p.marshall();
            } finally {
                p.recycle();
            }
            if (raw == null || raw.length == 0) return info;

            byte[] cur = raw;
            boolean changed = false;
            for (String oldPkg : oldPkgs) {
                byte[] next = replaceParcelString(cur, oldPkg, storePkg);
                if (next != cur) {
                    cur = next;
                    changed = true;
                }
            }
            if (!changed) return info;

            @SuppressWarnings("unchecked")
            Parcelable.Creator<Object> creator = (Parcelable.Creator<Object>) cls.getField("CREATOR").get(null);
            if (creator == null) return info;
            Parcel out = Parcel.obtain();
            try {
                out.unmarshall(cur, 0, cur.length);
                out.setDataPosition(0);
                Object rebuilt = creator.createFromParcel(out);
                if (rebuilt == null) return info;
                for (String checkMethod : new String[]{"getInstallingPackageName", "getInitiatingPackageName"}) {
                    try {
                        if (storePkg.equals(cls.getMethod(checkMethod).invoke(rebuilt))) {
                            return rebuilt;
                        }
                    } catch (Throwable ignored) {
                    }
                }
                return info;
            } finally {
                out.recycle();
            }
        } catch (Throwable ignored) {
            return info;
        }
    }

    @SuppressWarnings("deprecation")
    private static void patchSignatures(PackageInfo pi, Signature[] fakeSigs) {
        if (pi.signatures != null) {
            pi.signatures = fakeSigs;
        }
        if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null && fakeSigs != null && fakeSigs.length > 0) {
            SigningInfo rebuilt = patchSigningInfoParcel(pi.signingInfo, fakeSigs[0]);
            if (rebuilt != null) {
                pi.signingInfo = rebuilt;
                return;
            }
            if (Build.VERSION.SDK_INT < 30) {
                try {
                    Field detailsField = pi.signingInfo.getClass().getDeclaredField("mSigningDetails");
                    detailsField.setAccessible(true);
                    Object details = detailsField.get(pi.signingInfo);
                    if (details != null) {
                        for (String fn : new String[]{"signatures", "mSignatures"}) {
                            try {
                                Field f = details.getClass().getDeclaredField(fn);
                                f.setAccessible(true);
                                f.set(details, fakeSigs);
                            } catch (Throwable ignored) {
                            }
                        }
                        for (String fn : new String[]{"pastSigningCertificates", "mPastSigningCertificates"}) {
                            try {
                                Field f = details.getClass().getDeclaredField(fn);
                                f.setAccessible(true);
                                f.set(details, null);
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void collectUniqueSigBytes(List<byte[]> out, Signature[] sigs, byte[] fakeBytes) {
        if (sigs == null) return;
        for (Signature s : sigs) {
            if (s == null) continue;
            byte[] b = s.toByteArray();
            if (b == null || b.length == 0 || Arrays.equals(b, fakeBytes)) continue;
            boolean dup = false;
            for (byte[] existing : out) {
                if (Arrays.equals(existing, b)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) out.add(b);
        }
    }

    private static SigningInfo patchSigningInfoParcel(SigningInfo orig, Signature fakeSig) {
        if (Build.VERSION.SDK_INT < 28 || orig == null || fakeSig == null) return null;
        try {
            byte[] fakeBytes = fakeSig.toByteArray();
            if (fakeBytes == null || fakeBytes.length == 0) return null;
            List<byte[]> realList = new ArrayList<>();
            collectUniqueSigBytes(realList, orig.getApkContentsSigners(), fakeBytes);
            try {
                collectUniqueSigBytes(realList, orig.getSigningCertificateHistory(), fakeBytes);
            } catch (Throwable ignored) {
            }
            if (realList.isEmpty()) {
                Signature[] current = orig.getApkContentsSigners();
                return (current != null && current.length > 0) ? orig : null;
            }

            byte[] raw;
            Parcel p = Parcel.obtain();
            try {
                orig.writeToParcel(p, 0);
                raw = p.marshall();
            } finally {
                p.recycle();
            }
            if (raw == null || raw.length == 0) return null;

            byte[] cur = raw;
            boolean changed = false;
            for (byte[] realBytes : realList) {
                byte[] next = replaceParcelByteArray(cur, realBytes, fakeBytes);
                if (next != cur) {
                    cur = next;
                    changed = true;
                }
            }
            if (!changed) return null;

            Parcel out = Parcel.obtain();
            try {
                out.unmarshall(cur, 0, cur.length);
                out.setDataPosition(0);
                SigningInfo rebuilt = SigningInfo.CREATOR.createFromParcel(out);
                if (rebuilt == null) return null;
                Signature[] check = rebuilt.getApkContentsSigners();
                if (check == null || check.length == 0) return null;
                for (Signature s : check) {
                    if (s == null || !fakeSig.equals(s)) return null;
                }
                try {
                    Signature[] hist = rebuilt.getSigningCertificateHistory();
                    if (hist != null) {
                        for (Signature s : hist) {
                            if (s != null && !fakeSig.equals(s)) return null;
                        }
                    }
                } catch (Throwable ignored) {
                }
                return rebuilt;
            } finally {
                out.recycle();
            }
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static int readLeInt(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    private static void writeLeInt(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >>> 8) & 0xff);
        out.write((v >>> 16) & 0xff);
        out.write((v >>> 24) & 0xff);
    }

    private static boolean bytesMatch(byte[] a, int off, byte[] b) {
        if (off + b.length > a.length) return false;
        for (int i = 0; i < b.length; i++) {
            if (a[off + i] != b[i]) return false;
        }
        return true;
    }

    private static byte[] replaceParcelByteArray(byte[] raw, byte[] oldBytes, byte[] newBytes) {
        int oldSpan = 4 + ((oldBytes.length + 3) & ~3);
        int newPad = (4 - (newBytes.length & 3)) & 3;
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length + Math.max(0, newBytes.length - oldBytes.length) + 16);
        boolean replaced = false;
        int i = 0;
        while (i + 4 <= raw.length) {
            if (readLeInt(raw, i) == oldBytes.length && i + oldSpan <= raw.length && bytesMatch(raw, i + 4, oldBytes)) {
                writeLeInt(out, newBytes.length);
                out.write(newBytes, 0, newBytes.length);
                for (int k = 0; k < newPad; k++) out.write(0);
                i += oldSpan;
                replaced = true;
            } else {
                int step = Math.min(4, raw.length - i);
                out.write(raw, i, step);
                i += step;
            }
        }
        if (i < raw.length) out.write(raw, i, raw.length - i);
        return replaced ? out.toByteArray() : raw;
    }

    private static byte[] replaceParcelString(byte[] raw, String oldStr, String newStr) {
        byte[] oldU16 = (oldStr + "\0").getBytes(StandardCharsets.UTF_16LE);
        byte[] newU16 = (newStr + "\0").getBytes(StandardCharsets.UTF_16LE);
        int oldU16Span = 4 + ((oldU16.length + 3) & ~3);
        int newU16Pad = (4 - (newU16.length & 3)) & 3;

        byte[] oldU8 = oldStr.getBytes(StandardCharsets.UTF_8);
        byte[] newU8 = newStr.getBytes(StandardCharsets.UTF_8);
        int oldU8Span = 4 + ((oldU8.length + 1 + 3) & ~3);
        int newU8Pad = (4 - ((newU8.length + 1) & 3)) & 3;

        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length + 32);
        boolean replaced = false;
        int i = 0;
        while (i + 4 <= raw.length) {
            int len = readLeInt(raw, i);
            if (len == oldStr.length() && i + oldU16Span <= raw.length && bytesMatch(raw, i + 4, oldU16)) {
                writeLeInt(out, newStr.length());
                out.write(newU16, 0, newU16.length);
                for (int k = 0; k < newU16Pad; k++) out.write(0);
                i += oldU16Span;
                replaced = true;
            } else if (len == oldU8.length && i + oldU8Span <= raw.length
                    && bytesMatch(raw, i + 4, oldU8) && raw[i + 4 + oldU8.length] == 0) {
                writeLeInt(out, newU8.length);
                out.write(newU8, 0, newU8.length);
                out.write(0);
                for (int k = 0; k < newU8Pad; k++) out.write(0);
                i += oldU8Span;
                replaced = true;
            } else {
                int step = Math.min(4, raw.length - i);
                out.write(raw, i, step);
                i += step;
            }
        }
        if (i < raw.length) out.write(raw, i, raw.length - i);
        return replaced ? out.toByteArray() : raw;
    }

    private static boolean isAndroidIdGetCall(Object[] args) {
        if (args == null || args.length < 4) return false;
        int methodIdx = args.length - 3;
        int keyIdx = args.length - 2;
        Object last = args[args.length - 1];
        if (last != null && !(last instanceof Bundle)) return false;
        return "GET_secure".equals(args[methodIdx])
                && Settings.Secure.ANDROID_ID.equals(args[keyIdx]);
    }

    private static final class AndroidIdHandler implements InvocationHandler {
        private final Object realCp;
        private final String fakeId;

        AndroidIdHandler(Object realCp, String fakeId) {
            this.realCp = realCp;
            this.fakeId = fakeId;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object fast = fastObjectMethod(proxy, method, args, "AndroidIdHandler");
            if (fast != UNHANDLED_OBJ) return fast;
            Object res;
            try {
                res = method.invoke(realCp, args);
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                throw cause != null ? cause : ite;
            }
            if ("call".equals(method.getName()) && res instanceof Bundle && isAndroidIdGetCall(args)) {
                Bundle b = new Bundle((Bundle) res);
                b.putString("value", fakeId);
                return b;
            }
            return res;
        }
    }

    @SuppressWarnings("unchecked")
    private static void installAndroidIdHook(Context ctx, String fakeId) {
        try {
            Field cacheField = Settings.Secure.class.getDeclaredField("sNameValueCache");
            cacheField.setAccessible(true);
            Object cache = cacheField.get(null);
            if (cache == null) return;

            try {
                Field holderField = cache.getClass().getDeclaredField("mProviderHolder");
                holderField.setAccessible(true);
                Object holder = holderField.get(cache);
                if (holder != null) {
                    Field cpField = holder.getClass().getDeclaredField("mContentProvider");
                    cpField.setAccessible(true);
                    Object realCp = cpField.get(holder);
                    if (realCp == null && ctx != null) {
                        try {
                            android.content.ContentResolver cr = ctx.getContentResolver();
                            if (cr != null) {
                                Object ret = null;
                                try {
                                    Method gp = holder.getClass().getDeclaredMethod(
                                            "getProvider", android.content.ContentResolver.class);
                                    gp.setAccessible(true);
                                    ret = gp.invoke(holder, cr);
                                } catch (Throwable ignored) {
                                    Settings.Secure.getString(cr, Settings.Secure.ANDROID_ID);
                                }
                                realCp = cpField.get(holder);
                                if (realCp == null) realCp = ret;
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    if (realCp != null && !(Proxy.isProxyClass(realCp.getClass())
                            && Proxy.getInvocationHandler(realCp) instanceof AndroidIdHandler)) {
                        Class<?> iCpClass = Class.forName("android.content.IContentProvider");
                        Object proxy = Proxy.newProxyInstance(
                                iCpClass.getClassLoader(),
                                new Class<?>[]{iCpClass},
                                new AndroidIdHandler(realCp, fakeId));
                        cpField.set(holder, proxy);
                    }
                }
            } catch (Throwable ignored) {
            }

            if (Build.VERSION.SDK_INT < 30) {
                try {
                    Field valuesField = cache.getClass().getDeclaredField("mValues");
                    valuesField.setAccessible(true);
                    Object map = valuesField.get(cache);
                    if (map instanceof Map) {
                        ((Map<String, String>) map).put(Settings.Secure.ANDROID_ID, fakeId);
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void applyBuildModel(String spec) {
        try {
            String manufacturer = null;
            String model = spec;
            int colon = spec.indexOf(':');
            if (colon > 0 && colon < spec.length() - 1) {
                manufacturer = spec.substring(0, colon).trim();
                model = spec.substring(colon + 1).trim();
            }
            Field mf = Build.class.getDeclaredField("MODEL");
            mf.setAccessible(true);
            mf.set(null, model);
            if (manufacturer != null && !manufacturer.isEmpty()) {
                Field br = Build.class.getDeclaredField("MANUFACTURER");
                br.setAccessible(true);
                br.set(null, manufacturer);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void applyBuildProps(String spec) {
        Set<String> allowed = new LinkedHashSet<>(Arrays.asList(
                "BRAND", "DEVICE", "PRODUCT", "HARDWARE", "BOARD", "MANUFACTURER", "MODEL", "SERIAL"));
        for (String pair : spec.split("[;\n]")) {
            int eq = pair.indexOf('=');
            if (eq <= 0 || eq >= pair.length() - 1) continue;
            String k = pair.substring(0, eq).trim().toUpperCase(Locale.US);
            String v = pair.substring(eq + 1).trim();
            if (!allowed.contains(k) || v.isEmpty()) continue;
            try {
                Field f = Build.class.getDeclaredField(k);
                f.setAccessible(true);
                f.set(null, v);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void applyJvmProxy(String spec) {
        try {
            if (spec == null || spec.trim().isEmpty()) return;
            List<String> entries = new ArrayList<>();
            for (String raw : spec.split("[,;\\n]+")) {
                String t = raw.trim();
                if (!t.isEmpty()) entries.add(t);
            }
            if (entries.isEmpty()) return;
            int n = entries.size();
            int start = Math.floorMod(sProxyIdx.getAndIncrement(), n);
            for (int attempt = 0; attempt < n; attempt++) {
                String s = entries.get((start + attempt) % n);
                boolean isSocks = false;
                String scheme = "http";
                if (s.regionMatches(true, 0, "socks://", 0, 8) || s.regionMatches(true, 0, "socks5://", 0, 9)) {
                    isSocks = true;
                    scheme = "socks5";
                    s = s.substring(s.indexOf("://") + 3);
                } else if (s.regionMatches(true, 0, "http://", 0, 7) || s.regionMatches(true, 0, "https://", 0, 8)) {
                    if (s.regionMatches(true, 0, "https://", 0, 8)) scheme = "https";
                    s = s.substring(s.indexOf("://") + 3);
                }
                int slash = s.indexOf('/');
                if (slash > 0) s = s.substring(0, slash);
                int colon = s.lastIndexOf(':');
                if (colon <= 0 || colon >= s.length() - 1) continue;
                String host = s.substring(0, colon).trim();
                String port = s.substring(colon + 1).trim();
                if (host.isEmpty() || port.isEmpty()) continue;
                int portNum;
                try {
                    portNum = Integer.parseInt(port);
                } catch (Throwable ignored) {
                    continue;
                }
                if (portNum <= 0 || portNum > 65535) continue;
                if (isSocks) {
                    System.setProperty("socksProxyHost", host);
                    System.setProperty("socksProxyPort", String.valueOf(portNum));
                } else {
                    System.setProperty("http.proxyHost", host);
                    System.setProperty("http.proxyPort", String.valueOf(portNum));
                    System.setProperty("https.proxyHost", host);
                    System.setProperty("https.proxyPort", String.valueOf(portNum));
                }
                applyWebViewProxyReflect(scheme + "://" + host + ":" + portNum);
                return;
            }
        } catch (Throwable ignored) {
        }
    }

    private static void applyWebViewProxyReflect(String proxyRule) {
        try {
            Class<?> featCls = Class.forName("androidx.webkit.WebViewFeature");
            Method isSup = featCls.getMethod("isFeatureSupported", String.class);
            if (!Boolean.TRUE.equals(isSup.invoke(null, "PROXY_OVERRIDE"))) return;
            Class<?> builderCls = Class.forName("androidx.webkit.ProxyConfig$Builder");
            Object builder = builderCls.getConstructor().newInstance();
            builderCls.getMethod("addProxyRule", String.class).invoke(builder, proxyRule);
            Object proxyCfg = builderCls.getMethod("build").invoke(builder);
            Class<?> cfgCls = Class.forName("androidx.webkit.ProxyConfig");
            Class<?> ctrlCls = Class.forName("androidx.webkit.ProxyController");
            Object ctrl = ctrlCls.getMethod("getInstance").invoke(null);
            if (ctrl == null || proxyCfg == null) return;
            java.util.concurrent.Executor direct = Runnable::run;
            ctrlCls.getMethod("setProxyOverride", cfgCls, java.util.concurrent.Executor.class, Runnable.class)
                    .invoke(ctrl, proxyCfg, direct, (Runnable) () -> {});
        } catch (Throwable ignored) {
        }
    }

    private static void disableStrictMode() {
        try {
            StrictMode.setThreadPolicy(StrictMode.ThreadPolicy.LAX);
        } catch (Throwable ignored) {
        }
        try {
            StrictMode.setVmPolicy(StrictMode.VmPolicy.LAX);
        } catch (Throwable ignored) {
        }
    }

    private static void applyUserAgent(String ua) {
        if (ua == null || ua.isEmpty()) return;
        try {
            System.setProperty("http.agent", ua);
        } catch (Throwable ignored) {
        }
        try {
            System.setProperty("http.useragent", ua);
        } catch (Throwable ignored) {
        }
        try {
            Class<?> ws = Class.forName("android.webkit.WebSettings");
            for (String fn : new String[]{"sDefaultUserAgent", "DEFAULT_USER_AGENT"}) {
                try {
                    Field f = ws.getDeclaredField(fn);
                    f.setAccessible(true);
                    if (f.getType() == String.class) {
                        f.set(null, ua);
                        break;
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void enableWebViewDebug() {
        try {
            Class<?> wv = Class.forName("android.webkit.WebView");
            Method m = wv.getMethod("setWebContentsDebuggingEnabled", boolean.class);
            m.invoke(null, Boolean.TRUE);
        } catch (Throwable ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    private static void applyLocale(Context ctx, Locale loc) {
        Locale.setDefault(loc);
        try {
            android.os.LocaleList.setDefault(new android.os.LocaleList(loc));
        } catch (Throwable ignored) {
        }
        if (Build.VERSION.SDK_INT >= 33) {
            try {
                android.app.LocaleManager lm = ctx.getSystemService(android.app.LocaleManager.class);
                if (lm != null) {
                    android.os.LocaleList desired = new android.os.LocaleList(loc);
                    android.os.LocaleList current = lm.getApplicationLocales();
                    if (!Objects.equals(current, desired)) {
                        lm.setApplicationLocales(desired);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        Resources res = ctx.getResources();
        if (res != null) {
            Configuration cur = res.getConfiguration();
            Locale curLoc = (cur.getLocales() != null && !cur.getLocales().isEmpty())
                    ? cur.getLocales().get(0) : cur.locale;
            if (loc.equals(curLoc)) return;
            Configuration cfg = new Configuration(cur);
            cfg.setLocale(loc);
            res.updateConfiguration(cfg, res.getDisplayMetrics());
        }
    }

    @SuppressWarnings("deprecation")
    private static void applyFontScale(Context ctx, float scale) {
        if (ctx == null || scale <= 0f) return;
        Resources res = ctx.getResources();
        if (res == null) return;
        Configuration cfg = new Configuration(res.getConfiguration());
        if (Math.abs(cfg.fontScale - scale) < 0.001f) return;
        cfg.fontScale = scale;
        DisplayMetrics dm = res.getDisplayMetrics();
        if (dm != null) {
            dm.scaledDensity = scale * dm.density;
        }
        res.updateConfiguration(cfg, dm);
    }

    private static void installClipboardTimeout(Context ctx, int timeoutSec) {
        if (timeoutSec <= 0 || ctx == null) return;
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        final long delayMs = Math.min((long) timeoutSec, 86400L) * 1000L;
        final Handler handler = new Handler(Looper.getMainLooper());
        handler.post(() -> {
            try {
                if (sClipListener != null) return;
                final ClipboardManager cm = (ClipboardManager) appCtx.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm == null) return;
                final boolean[] clearing = {false};
                final Runnable clearTask = () -> {
                    try {
                        clearing[0] = true;
                        if (Build.VERSION.SDK_INT >= 28) {
                            try {
                                cm.clearPrimaryClip();
                            } catch (Throwable ignored) {
                                cm.setPrimaryClip(ClipData.newPlainText("", ""));
                            }
                        } else {
                            cm.setPrimaryClip(ClipData.newPlainText("", ""));
                        }
                    } catch (Throwable ignored) {
                    } finally {
                        handler.postDelayed(() -> clearing[0] = false, 200L);
                    }
                };
                ClipboardManager.OnPrimaryClipChangedListener listener = () -> {
                    try {
                        if (clearing[0]) return;
                        handler.removeCallbacks(clearTask);
                        handler.postDelayed(clearTask, delayMs);
                    } catch (Throwable ignored) {
                    }
                };
                sClipListener = listener;
                cm.addPrimaryClipChangedListener(listener);
            } catch (Throwable ignored) {
            }
        });
    }

    private static void silenceNotificationChannelsApi26(NotificationManager nm) {
        if (Build.VERSION.SDK_INT < 26 || nm == null) return;
        try {
            List<NotificationChannel> channels = nm.getNotificationChannels();
            if (channels == null) return;
            for (NotificationChannel ch : channels) {
                if (ch == null || ch.getImportance() == NotificationManager.IMPORTANCE_NONE) continue;
                try {
                    ch.setSound(null, null);
                    ch.enableVibration(false);
                    ch.enableLights(false);
                    ch.setImportance(NotificationManager.IMPORTANCE_NONE);
                    nm.createNotificationChannel(ch);
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void muteNotifications(Context ctx) {
        if (ctx == null) return;
        try {
            NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.cancelAll();
                if (Build.VERSION.SDK_INT >= 26) {
                    silenceNotificationChannelsApi26(nm);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static Uri rebasePkgUri(Uri uri, String origPkg, String clonedPkg) {
        if (uri == null || origPkg == null || clonedPkg == null || origPkg.equals(clonedPkg)) return null;
        String scheme = uri.getScheme();
        if (!"android.resource".equals(scheme) && !"content".equals(scheme)) return null;
        String auth = uri.getEncodedAuthority();
        String newAuth = null;
        if (auth != null && !auth.isEmpty()) {
            if (auth.equals(origPkg)) {
                newAuth = clonedPkg;
            } else if (auth.startsWith(origPkg + ".")) {
                newAuth = clonedPkg + auth.substring(origPkg.length());
            }
        }
        String path = uri.getEncodedPath();
        String newPath = null;
        if ("android.resource".equals(scheme) && path != null && path.startsWith("/" + origPkg + ":")) {
            newPath = "/" + clonedPkg + path.substring(origPkg.length() + 1);
        }
        if (newAuth == null && newPath == null) return null;
        Uri.Builder b = uri.buildUpon();
        if (newAuth != null) b.encodedAuthority(newAuth);
        if (newPath != null) b.encodedPath(newPath);
        return b.build();
    }

    private static void setFieldQuiet(Class<?> cls, Object target, String fieldName, Object val) {
        if (cls == null || target == null || fieldName == null) return;
        try {
            Field f = cls.getDeclaredField(fieldName);
            f.setAccessible(true);
            f.set(target, val);
        } catch (Throwable ignored) {
        }
    }

    private static android.graphics.drawable.Icon rebaseIcon(
            android.graphics.drawable.Icon ic, String origPkg, String clonedPkg) {
        if (Build.VERSION.SDK_INT < 28 || ic == null || origPkg == null || clonedPkg == null) return null;
        if (origPkg.equals(clonedPkg)) return null;
        try {
            int type = ic.getType();
            android.graphics.drawable.Icon out = null;
            if (type == android.graphics.drawable.Icon.TYPE_RESOURCE) {
                if (origPkg.equals(ic.getResPackage())) {
                    int resId = ic.getResId();
                    if (resId != 0) {
                        out = android.graphics.drawable.Icon.createWithResource(clonedPkg, resId);
                    }
                }
            } else if (type == android.graphics.drawable.Icon.TYPE_URI) {
                Uri rebased = rebasePkgUri(ic.getUri(), origPkg, clonedPkg);
                if (rebased != null) {
                    out = android.graphics.drawable.Icon.createWithContentUri(rebased);
                }
            } else if (Build.VERSION.SDK_INT >= 30
                    && type == android.graphics.drawable.Icon.TYPE_URI_ADAPTIVE_BITMAP) {
                Uri rebased = rebasePkgUri(ic.getUri(), origPkg, clonedPkg);
                if (rebased != null) {
                    out = android.graphics.drawable.Icon.createWithAdaptiveBitmapContentUri(rebased);
                }
            }
            if (out != null) {
                try {
                    Field tintListField = android.graphics.drawable.Icon.class.getDeclaredField("mTintList");
                    tintListField.setAccessible(true);
                    Object tintList = tintListField.get(ic);
                    if (tintList instanceof android.content.res.ColorStateList) {
                        out.setTintList((android.content.res.ColorStateList) tintList);
                    }
                } catch (Throwable ignored) {
                }
                try {
                    Field tintModeField = android.graphics.drawable.Icon.class.getDeclaredField("mTintMode");
                    tintModeField.setAccessible(true);
                    Object tintMode = tintModeField.get(ic);
                    if (tintMode instanceof android.graphics.PorterDuff.Mode) {
                        out.setTintMode((android.graphics.PorterDuff.Mode) tintMode);
                    }
                } catch (Throwable ignored) {
                }
            }
            return out;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void patchRemoteViewsObj(
            android.widget.RemoteViews rv, ApplicationInfo clonedAi, String origPkg) {
        if (rv == null || clonedAi == null || origPkg == null) return;
        try {
            if (origPkg.equals(rv.getPackage())) {
                setFieldQuiet(android.widget.RemoteViews.class, rv, "mApplication", clonedAi);
            }
        } catch (Throwable ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    private static void applyNotificationVisualOverrides(
            android.app.Notification n, boolean hideNotifDots, boolean stripNotifActions,
            Integer notifColor, boolean notifNoVibrate, int notifVisibility) {
        if (n == null) return;
        if (hideNotifDots) {
            try {
                n.number = 0;
            } catch (Throwable ignored) {
            }
        }
        if (stripNotifActions) {
            try {
                n.actions = null;
            } catch (Throwable ignored) {
            }
        }
        if (notifColor != null) {
            try {
                n.color = notifColor;
            } catch (Throwable ignored) {
            }
        }
        if (notifNoVibrate) {
            try {
                n.vibrate = null;
                n.defaults &= ~android.app.Notification.DEFAULT_VIBRATE;
            } catch (Throwable ignored) {
            }
        }
        if (notifVisibility != -99) {
            try {
                n.visibility = notifVisibility;
            } catch (Throwable ignored) {
            }
        }
    }

    @SuppressWarnings("deprecation")
    private static android.app.Notification patchNotificationObj(
            android.app.Notification n, Context appCtx, String origPkg, String clonedPkg,
            boolean hideNotifDots, boolean stripNotifActions,
            Integer notifColor, boolean notifNoVibrate, int notifVisibility, int depth) {
        if (n == null) return null;
        boolean pkgDiff = origPkg != null && clonedPkg != null && !origPkg.equals(clonedPkg);
        boolean hasVisual = hideNotifDots || stripNotifActions || notifColor != null
                || notifNoVibrate || notifVisibility != -99;
        if (!pkgDiff && !hasVisual) return n;
        android.app.Notification cur = n;
        applyNotificationVisualOverrides(cur, hideNotifDots, stripNotifActions,
                notifColor, notifNoVibrate, notifVisibility);
        if (pkgDiff) {
            try {
                if (cur.sound != null) {
                    Uri rebased = rebasePkgUri(cur.sound, origPkg, clonedPkg);
                    if (rebased != null) cur.sound = rebased;
                }
            } catch (Throwable ignored) {
            }

            if (Build.VERSION.SDK_INT >= 28) {
                try {
                    android.graphics.drawable.Icon small = cur.getSmallIcon();
                    android.graphics.drawable.Icon newSmall = rebaseIcon(small, origPkg, clonedPkg);
                    if (newSmall != null) {
                        setFieldQuiet(android.app.Notification.class, cur, "mSmallIcon", newSmall);
                    }
                } catch (Throwable ignored) {
                }
                try {
                    android.graphics.drawable.Icon large = cur.getLargeIcon();
                    android.graphics.drawable.Icon newLarge = rebaseIcon(large, origPkg, clonedPkg);
                    if (newLarge != null) {
                        setFieldQuiet(android.app.Notification.class, cur, "mLargeIcon", newLarge);
                    }
                } catch (Throwable ignored) {
                }
            }

            try {
                if (!stripNotifActions && cur.actions != null && Build.VERSION.SDK_INT >= 28) {
                    for (android.app.Notification.Action act : cur.actions) {
                        if (act == null) continue;
                        try {
                            android.graphics.drawable.Icon ai = act.getIcon();
                            android.graphics.drawable.Icon newAi = rebaseIcon(ai, origPkg, clonedPkg);
                            if (newAi != null) {
                                setFieldQuiet(android.app.Notification.Action.class, act, "mIcon", newAi);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            } catch (Throwable ignored) {
            }

            if (Build.VERSION.SDK_INT >= 28 && appCtx != null) {
                try {
                    android.graphics.drawable.Icon rebuiltSmall =
                            rebaseIcon(cur.getSmallIcon(), origPkg, clonedPkg);
                    android.graphics.drawable.Icon rebuiltLarge =
                            rebaseIcon(cur.getLargeIcon(), origPkg, clonedPkg);
                    boolean actionStillOrig = false;
                    if (!stripNotifActions && cur.actions != null) {
                        for (android.app.Notification.Action act : cur.actions) {
                            if (act != null && rebaseIcon(act.getIcon(), origPkg, clonedPkg) != null) {
                                actionStillOrig = true;
                                break;
                            }
                        }
                    }
                    if (rebuiltSmall != null || rebuiltLarge != null || actionStillOrig) {
                        android.app.Notification.Builder b =
                                android.app.Notification.Builder.recoverBuilder(appCtx, cur);
                        if (rebuiltSmall != null) {
                            b.setSmallIcon(rebuiltSmall);
                        }
                        if (rebuiltLarge != null) {
                            b.setLargeIcon(rebuiltLarge);
                        }
                        if (actionStillOrig && cur.actions != null) {
                            rebuildActionsViaReflection(b, cur.actions, origPkg, clonedPkg);
                        }
                        cur = b.build();
                        applyNotificationVisualOverrides(cur, hideNotifDots, stripNotifActions,
                                notifColor, notifNoVibrate, notifVisibility);
                    }
                } catch (Throwable ignored) {
                }
            }

            ApplicationInfo clonedAi = null;
            try {
                clonedAi = appCtx != null ? appCtx.getApplicationInfo() : null;
            } catch (Throwable ignored) {
            }
            if (clonedAi != null) {
                patchRemoteViewsObj(cur.contentView, clonedAi, origPkg);
                patchRemoteViewsObj(cur.bigContentView, clonedAi, origPkg);
                patchRemoteViewsObj(cur.headsUpContentView, clonedAi, origPkg);
                patchRemoteViewsObj(cur.tickerView, clonedAi, origPkg);
            }

            try {
                if (cur.extras != null) {
                    if (clonedAi != null) {
                        try {
                            Object infoObj = cur.extras.getParcelable("android.appInfo");
                            if (infoObj instanceof ApplicationInfo
                                    && origPkg.equals(((ApplicationInfo) infoObj).packageName)) {
                                cur.extras.putParcelable("android.appInfo", clonedAi);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    for (String key : new String[]{
                            "android.largeIcon", "android.largeIcon.big", "android.bigPicture", "android.pictureIcon"}) {
                        try {
                            Object val = cur.extras.get(key);
                            if (Build.VERSION.SDK_INT >= 28 && val instanceof android.graphics.drawable.Icon) {
                                android.graphics.drawable.Icon rebased =
                                        rebaseIcon((android.graphics.drawable.Icon) val, origPkg, clonedPkg);
                                if (rebased != null) {
                                    cur.extras.putParcelable(key, rebased);
                                }
                            } else if (val instanceof Uri) {
                                Uri rebased = rebasePkgUri((Uri) val, origPkg, clonedPkg);
                                if (rebased != null) {
                                    cur.extras.putParcelable(key, rebased);
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    for (String msgKey : new String[]{"android.messages", "android.historicMessages"}) {
                        try {
                            Object rawMsgs = cur.extras.get(msgKey);
                            if (!(rawMsgs instanceof Parcelable[])) continue;
                            for (Parcelable item : (Parcelable[]) rawMsgs) {
                                if (!(item instanceof Bundle)) continue;
                                Bundle mb = (Bundle) item;
                                try {
                                    Object uriVal = mb.get("uri");
                                    if (uriVal instanceof Uri) {
                                        Uri rebasedUri = rebasePkgUri((Uri) uriVal, origPkg, clonedPkg);
                                        if (rebasedUri != null) {
                                            mb.putParcelable("uri", rebasedUri);
                                        }
                                    }
                                } catch (Throwable ignored) {
                                }
                                if (Build.VERSION.SDK_INT >= 28) {
                                    try {
                                        Object sp = mb.get("sender_person");
                                        if (sp instanceof android.app.Person) {
                                            android.app.Person p = (android.app.Person) sp;
                                            android.graphics.drawable.Icon rebasedIc =
                                                    rebaseIcon(p.getIcon(), origPkg, clonedPkg);
                                            if (rebasedIc != null) {
                                                mb.putParcelable("sender_person", p.toBuilder().setIcon(rebasedIc).build());
                                            }
                                        }
                                    } catch (Throwable ignored) {
                                    }
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    if (Build.VERSION.SDK_INT >= 28) {
                        for (String key : new String[]{"android.messagingUser", "android.callPerson"}) {
                            try {
                                Object val = cur.extras.get(key);
                                if (val instanceof android.app.Person) {
                                    android.app.Person p = (android.app.Person) val;
                                    android.graphics.drawable.Icon rebased =
                                            rebaseIcon(p.getIcon(), origPkg, clonedPkg);
                                    if (rebased != null) {
                                        cur.extras.putParcelable(key, p.toBuilder().setIcon(rebased).build());
                                    }
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }

            if (Build.VERSION.SDK_INT >= 29) {
                try {
                    android.app.Notification.BubbleMetadata bm = cur.getBubbleMetadata();
                    if (bm != null) {
                        android.graphics.drawable.Icon bi = bm.getIcon();
                        android.graphics.drawable.Icon newBi = rebaseIcon(bi, origPkg, clonedPkg);
                        if (newBi != null) {
                            setFieldQuiet(android.app.Notification.BubbleMetadata.class, bm, "mIcon", newBi);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }

        if (depth < 1) {
            try {
                if (cur.publicVersion != null) {
                    cur.publicVersion = patchNotificationObj(
                            cur.publicVersion, appCtx, origPkg, clonedPkg,
                            hideNotifDots, stripNotifActions,
                            notifColor, notifNoVibrate, notifVisibility, depth + 1);
                }
            } catch (Throwable ignored) {
            }
        }

        return cur;
    }

    private static void rebuildActionsViaReflection(
            android.app.Notification.Builder builder,
            android.app.Notification.Action[] actions,
            String origPkg,
            String clonedPkg) {
        if (builder == null || actions == null) return;
        try {
            Class<?> actCls = android.app.Notification.Action.class;
            Class<?> actBuilderCls = Class.forName("android.app.Notification$Action$Builder");
            Class<?> piCls = Class.forName("android.app.PendingIntent");
            java.lang.reflect.Constructor<?> ctor = actBuilderCls.getConstructor(
                    android.graphics.drawable.Icon.class, CharSequence.class, piCls);
            Field titleField = actCls.getField("title");
            Field intentField = actCls.getField("actionIntent");
            Method getExtras = actCls.getMethod("getExtras");
            Method addExtras = actBuilderCls.getMethod("addExtras", Bundle.class);
            Method getRemoteInputs = actCls.getMethod("getRemoteInputs");
            Class<?> riCls = Class.forName("android.app.RemoteInput");
            Method addRemoteInput = actBuilderCls.getMethod("addRemoteInput", riCls);
            Method getAllowGen = actCls.getMethod("getAllowGeneratedReplies");
            Method setAllowGen = actBuilderCls.getMethod("setAllowGeneratedReplies", boolean.class);
            Method buildAct = actBuilderCls.getMethod("build");
            Method getSem = null;
            Method setSem = null;
            if (Build.VERSION.SDK_INT >= 28) {
                try {
                    getSem = actCls.getMethod("getSemanticAction");
                    setSem = actBuilderCls.getMethod("setSemanticAction", int.class);
                } catch (Throwable ignored) {
                }
            }
            android.app.Notification.Action[] rebuilt = new android.app.Notification.Action[actions.length];
            boolean anyChanged = false;
            for (int i = 0; i < actions.length; i++) {
                android.app.Notification.Action act = actions[i];
                rebuilt[i] = act;
                if (act == null) continue;
                android.graphics.drawable.Icon newIc = rebaseIcon(act.getIcon(), origPkg, clonedPkg);
                if (newIc == null) continue;
                Object ab = ctor.newInstance(newIc, titleField.get(act), intentField.get(act));
                Object extras = getExtras.invoke(act);
                if (extras instanceof Bundle) addExtras.invoke(ab, extras);
                Object ris = getRemoteInputs.invoke(act);
                if (ris instanceof Object[]) {
                    for (Object ri : (Object[]) ris) {
                        if (ri != null) addRemoteInput.invoke(ab, ri);
                    }
                }
                Object allowGen = getAllowGen.invoke(act);
                if (allowGen instanceof Boolean) setAllowGen.invoke(ab, allowGen);
                if (getSem != null && setSem != null) {
                    try {
                        Object sem = getSem.invoke(act);
                        if (sem instanceof Integer) setSem.invoke(ab, sem);
                    } catch (Throwable ignored) {
                    }
                }
                Object built = buildAct.invoke(ab);
                if (built instanceof android.app.Notification.Action) {
                    rebuilt[i] = (android.app.Notification.Action) built;
                    anyChanged = true;
                }
            }
            if (anyChanged) {
                Method setActions = builder.getClass().getMethod(
                        "setActions", android.app.Notification.Action[].class);
                setActions.invoke(builder, (Object) rebuilt);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void muteNotificationChannelObj(Object obj) {
        if (Build.VERSION.SDK_INT < 26 || !(obj instanceof NotificationChannel)) return;
        try {
            NotificationChannel ch = (NotificationChannel) obj;
            ch.setSound(null, null);
            ch.enableVibration(false);
            ch.enableLights(false);
            ch.setImportance(NotificationManager.IMPORTANCE_NONE);
        } catch (Throwable ignored) {
        }
    }

    private static Object defaultReturnValue(Class<?> retType) {
        if (retType == boolean.class) return Boolean.FALSE;
        if (retType == int.class) return 0;
        if (retType == long.class) return 0L;
        if (retType == short.class) return (short) 0;
        if (retType == byte.class) return (byte) 0;
        if (retType == char.class) return (char) 0;
        if (retType == float.class) return 0f;
        if (retType == double.class) return 0d;
        return null;
    }

    private static void patchNotificationChannelObj(
            Object obj, String origPkg, String clonedPkg,
            boolean hideNotifDots, boolean notifNoVibrate, int notifVisibility) {
        if (Build.VERSION.SDK_INT < 26 || obj == null) return;
        if (obj instanceof android.app.NotificationChannelGroup) {
            try {
                List<NotificationChannel> chs = ((android.app.NotificationChannelGroup) obj).getChannels();
                if (chs != null) {
                    for (NotificationChannel c : chs) {
                        patchNotificationChannelObj(c, origPkg, clonedPkg,
                                hideNotifDots, notifNoVibrate, notifVisibility);
                    }
                }
            } catch (Throwable ignored) {
            }
            return;
        }
        if (!(obj instanceof NotificationChannel)) return;
        try {
            NotificationChannel ch = (NotificationChannel) obj;
            if (hideNotifDots) {
                try {
                    ch.setShowBadge(false);
                } catch (Throwable ignored) {
                }
            }
            if (notifNoVibrate) {
                try {
                    ch.enableVibration(false);
                } catch (Throwable ignored) {
                }
            }
            if (notifVisibility != -99) {
                try {
                    ch.setLockscreenVisibility(notifVisibility);
                } catch (Throwable ignored) {
                }
            }
            if (origPkg != null && clonedPkg != null && !origPkg.equals(clonedPkg)) {
                Uri s = ch.getSound();
                if (s != null) {
                    Uri rebased = rebasePkgUri(s, origPkg, clonedPkg);
                    if (rebased != null) {
                        ch.setSound(rebased, ch.getAudioAttributes());
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void patchChannelOrListObj(
            Object obj, String origPkg, String clonedPkg,
            boolean muteCreate, boolean hideNotifDots, boolean notifNoVibrate, int notifVisibility) {
        if (Build.VERSION.SDK_INT < 26 || obj == null) return;
        if (obj instanceof NotificationChannel) {
            if (muteCreate) muteNotificationChannelObj(obj);
            patchNotificationChannelObj(obj, origPkg, clonedPkg,
                    hideNotifDots, notifNoVibrate, notifVisibility);
        } else if (obj instanceof android.app.NotificationChannelGroup) {
            try {
                List<NotificationChannel> chs = ((android.app.NotificationChannelGroup) obj).getChannels();
                if (chs != null) {
                    for (Object item : chs) {
                        if (muteCreate) muteNotificationChannelObj(item);
                        patchNotificationChannelObj(item, origPkg, clonedPkg,
                                hideNotifDots, notifNoVibrate, notifVisibility);
                    }
                }
            } catch (Throwable ignored) {
            }
        } else if (obj instanceof List) {
            for (Object item : (List<?>) obj) {
                patchChannelOrListObj(item, origPkg, clonedPkg,
                        muteCreate, hideNotifDots, notifNoVibrate, notifVisibility);
            }
        } else if ("android.content.pm.ParceledListSlice".equals(obj.getClass().getName())) {
            try {
                Object list = obj.getClass().getMethod("getList").invoke(obj);
                if (list instanceof List) {
                    for (Object item : (List<?>) list) {
                        patchChannelOrListObj(item, origPkg, clonedPkg,
                                muteCreate, hideNotifDots, notifNoVibrate, notifVisibility);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static boolean isPkgArgPosition(String methodName, Object[] args, int i) {
        if (methodName == null || args == null) return false;
        if (i == 0) return true;
        if (i == 1 && methodName.endsWith("WithTag") && args.length >= 5 && (args[3] instanceof Integer)) {
            return true;
        }
        return i == 2 && (args[0] instanceof String) && (args[1] instanceof Integer)
                && !methodName.endsWith("WithTag");
    }

    private static void installNotificationHook(
            Context ctx, String clonedPkg, String origPkg,
            boolean muteNotifs, boolean hideNotifDots, boolean stripNotifActions,
            Integer notifColor, boolean notifNoVibrate, int notifVisibility) {
        try {
            Method getSvc = NotificationManager.class.getDeclaredMethod("getService");
            getSvc.setAccessible(true);
            getSvc.invoke(null);
            Field sSvcField = NotificationManager.class.getDeclaredField("sService");
            sSvcField.setAccessible(true);
            Object realNm = sSvcField.get(null);
            if (realNm == null || (Proxy.isProxyClass(realNm.getClass())
                    && Proxy.getInvocationHandler(realNm) instanceof NmHandler)) {
                return;
            }
            sRealNm = realNm;
            Context appCtx = ctx != null && ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            Class<?> iNmClass = Class.forName("android.app.INotificationManager");
            Object proxy = Proxy.newProxyInstance(
                    iNmClass.getClassLoader(),
                    new Class<?>[]{iNmClass},
                    new NmHandler(realNm, appCtx, clonedPkg, origPkg, muteNotifs,
                            hideNotifDots, stripNotifActions, notifColor, notifNoVibrate, notifVisibility));
            sSvcField.set(null, proxy);
        } catch (Throwable ignored) {
        }
    }

    private static final class NmHandler implements InvocationHandler {
        private final Object real;
        private final Context appCtx;
        private final String clonedPkg;
        private final String origPkg;
        private final boolean muteNotifs;
        private final boolean hideNotifDots;
        private final boolean stripNotifActions;
        private final Integer notifColor;
        private final boolean notifNoVibrate;
        private final int notifVisibility;

        NmHandler(Object real, Context appCtx, String clonedPkg, String origPkg,
                  boolean muteNotifs, boolean hideNotifDots, boolean stripNotifActions,
                  Integer notifColor, boolean notifNoVibrate, int notifVisibility) {
            this.real = real;
            this.appCtx = appCtx;
            this.clonedPkg = clonedPkg;
            this.origPkg = origPkg;
            this.muteNotifs = muteNotifs;
            this.hideNotifDots = hideNotifDots;
            this.stripNotifActions = stripNotifActions;
            this.notifColor = notifColor;
            this.notifNoVibrate = notifNoVibrate;
            this.notifVisibility = notifVisibility;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object fast = fastObjectMethod(proxy, method, args, "NmHandler");
            if (fast != UNHANDLED_OBJ) return fast;
            Object[] callArgs = args;
            String mName = method.getName();
            boolean pkgDiff = !origPkg.equals(clonedPkg);
            boolean hasNotifVisual = hideNotifDots || stripNotifActions || notifColor != null
                    || notifNoVibrate || notifVisibility != -99;
            boolean hasChannelOverride = pkgDiff || hideNotifDots || notifNoVibrate || notifVisibility != -99;
            try {
                if (muteNotifs && mName != null
                        && (mName.startsWith("enqueueNotification") || mName.startsWith("notify"))) {
                    return defaultReturnValue(method.getReturnType());
                }
                boolean isChannelCreateOrUpdate = mName != null
                        && (mName.startsWith("createNotificationChannel")
                        || mName.startsWith("updateNotificationChannel"));
                if (args != null && args.length > 0) {
                    boolean muteCreate = muteNotifs && isChannelCreateOrUpdate;
                    for (int i = 0; i < args.length; i++) {
                        Object a = args[i];
                        if (pkgDiff && a instanceof String && origPkg.equals(a) && isPkgArgPosition(mName, args, i)) {
                            if (callArgs == args) callArgs = args.clone();
                            callArgs[i] = clonedPkg;
                        } else if (a instanceof android.app.Notification) {
                            if (pkgDiff || hasNotifVisual) {
                                android.app.Notification origN = (android.app.Notification) a;
                                android.app.Notification patched = patchNotificationObj(
                                        origN, appCtx, origPkg, clonedPkg,
                                        hideNotifDots, stripNotifActions,
                                        notifColor, notifNoVibrate, notifVisibility, 0);
                                if (patched != origN) {
                                    if (callArgs == args) callArgs = args.clone();
                                    callArgs[i] = patched;
                                }
                            }
                        } else if (Build.VERSION.SDK_INT >= 26 && a != null && (muteCreate || hasChannelOverride)) {
                            patchChannelOrListObj(a, origPkg, clonedPkg,
                                    muteCreate, hideNotifDots, notifNoVibrate, notifVisibility);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            Object res;
            try {
                res = method.invoke(real, callArgs);
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                throw cause != null ? cause : ite;
            }
            if (Build.VERSION.SDK_INT >= 26 && res != null && mName != null
                    && mName.startsWith("getNotificationChannel") && hasChannelOverride) {
                try {
                    patchChannelOrListObj(res, origPkg, clonedPkg,
                            false, hideNotifDots, notifNoVibrate, notifVisibility);
                } catch (Throwable ignored) {
                }
            }
            return res;
        }
    }

    private static void installForegroundNotificationHook(
            Context ctx, String clonedPkg, String origPkg,
            boolean muteNotifs, boolean hideNotifDots, boolean stripNotifActions,
            Integer notifColor, boolean notifNoVibrate, int notifVisibility) {
        try {
            Field holderField;
            Object holderObj;
            if (Build.VERSION.SDK_INT >= 26) {
                Class<?> amClass = Class.forName("android.app.ActivityManager");
                holderField = amClass.getDeclaredField("IActivityManagerSingleton");
                holderField.setAccessible(true);
                holderObj = holderField.get(null);
            } else {
                Class<?> amnClass = Class.forName("android.app.ActivityManagerNative");
                holderField = amnClass.getDeclaredField("gDefault");
                holderField.setAccessible(true);
                holderObj = holderField.get(null);
            }
            if (holderObj == null) return;
            Class<?> iAmClass = Class.forName("android.app.IActivityManager");
            Context appCtx = ctx != null && ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            if (iAmClass.isInstance(holderObj)) {
                if (Proxy.isProxyClass(holderObj.getClass())
                        && Proxy.getInvocationHandler(holderObj) instanceof AmFgHandler) {
                    return;
                }
                sRealAm = holderObj;
                Object proxy = Proxy.newProxyInstance(
                        iAmClass.getClassLoader(),
                        new Class<?>[]{iAmClass},
                        new AmFgHandler(holderObj, appCtx, clonedPkg, origPkg, muteNotifs,
                                hideNotifDots, stripNotifActions, notifColor, notifNoVibrate, notifVisibility));
                holderField.set(null, proxy);
                return;
            }
            Method getMethod = holderObj.getClass().getMethod("get");
            Object realAm = getMethod.invoke(holderObj);
            if (realAm == null || (Proxy.isProxyClass(realAm.getClass())
                    && Proxy.getInvocationHandler(realAm) instanceof AmFgHandler)) {
                return;
            }
            Field instField = null;
            for (Class<?> c = holderObj.getClass(); c != null; c = c.getSuperclass()) {
                try {
                    instField = c.getDeclaredField("mInstance");
                    break;
                } catch (NoSuchFieldException ignored) {
                }
            }
            if (instField == null) return;
            instField.setAccessible(true);
            sRealAm = realAm;
            Object proxy = Proxy.newProxyInstance(
                    iAmClass.getClassLoader(),
                    new Class<?>[]{iAmClass},
                    new AmFgHandler(realAm, appCtx, clonedPkg, origPkg, muteNotifs,
                            hideNotifDots, stripNotifActions, notifColor, notifNoVibrate, notifVisibility));
            instField.set(holderObj, proxy);
        } catch (Throwable ignored) {
        }
    }

    private static final class AmFgHandler implements InvocationHandler {
        private final Object real;
        private final Context appCtx;
        private final String clonedPkg;
        private final String origPkg;
        private final boolean muteNotifs;
        private final boolean hideNotifDots;
        private final boolean stripNotifActions;
        private final Integer notifColor;
        private final boolean notifNoVibrate;
        private final int notifVisibility;

        AmFgHandler(Object real, Context appCtx, String clonedPkg, String origPkg,
                    boolean muteNotifs, boolean hideNotifDots, boolean stripNotifActions,
                    Integer notifColor, boolean notifNoVibrate, int notifVisibility) {
            this.real = real;
            this.appCtx = appCtx;
            this.clonedPkg = clonedPkg;
            this.origPkg = origPkg;
            this.muteNotifs = muteNotifs;
            this.hideNotifDots = hideNotifDots;
            this.stripNotifActions = stripNotifActions;
            this.notifColor = notifColor;
            this.notifNoVibrate = notifNoVibrate;
            this.notifVisibility = notifVisibility;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object fast = fastObjectMethod(proxy, method, args, "AmFgHandler");
            if (fast != UNHANDLED_OBJ) return fast;
            Object[] callArgs = args;
            boolean isSetFg = "setServiceForeground".equals(method.getName());
            try {
                if (isSetFg && args != null && args.length > 0) {
                    boolean pkgDiff = !origPkg.equals(clonedPkg);
                    boolean hasVisual = hideNotifDots || stripNotifActions || notifColor != null
                            || notifNoVibrate || notifVisibility != -99;
                    for (int i = 0; i < args.length; i++) {
                        if (args[i] instanceof android.app.Notification) {
                            android.app.Notification origN = (android.app.Notification) args[i];
                            android.app.Notification target = origN;
                            if (pkgDiff || hasVisual) {
                                target = patchNotificationObj(
                                        origN, appCtx, origPkg, clonedPkg,
                                        hideNotifDots, stripNotifActions,
                                        notifColor, notifNoVibrate, notifVisibility, 0);
                            }
                            if (muteNotifs && target != null) {
                                target.sound = null;
                                if (Build.VERSION.SDK_INT >= 26 && appCtx != null) {
                                    NotificationManager nm = (NotificationManager)
                                            appCtx.getSystemService(Context.NOTIFICATION_SERVICE);
                                    silenceNotificationChannelsApi26(nm);
                                }
                            }
                            if (target != origN) {
                                if (callArgs == args) callArgs = args.clone();
                                callArgs[i] = target;
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            try {
                return method.invoke(real, callArgs);
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                if (cause != null) {
                    String cn = cause.getClass().getName();
                    if ("android.app.MissingForegroundServiceTypeException".equals(cn)
                            || "android.app.ForegroundServiceStartNotAllowedException".equals(cn)
                            || (isSetFg && cause instanceof SecurityException)) {
                        try {
                            if (appCtx != null) {
                                String diag = "\nopenappcc fgs-diagnostic\npkg=" + clonedPkg
                                        + "\nsdk=" + Build.VERSION.SDK_INT
                                        + "\ntime=" + System.currentTimeMillis()
                                        + "\nmethod=" + method.getName()
                                        + "\nrootCause=" + rootCauseSummary(cause) + "\n";
                                appendCrashLog(appCtx, diag);
                            }
                        } catch (Throwable ignored2) {
                        }
                    }
                }
                throw cause != null ? cause : ite;
            }
        }
    }

    private static void installShortcutHook(Context ctx, String clonedPkg, String origPkg) {
        if (Build.VERSION.SDK_INT < 25 || ctx == null || origPkg == null || origPkg.isEmpty()
                || origPkg.equals(clonedPkg)) {
            return;
        }
        try {
            Object sm = ctx.getSystemService("shortcut");
            if (sm == null || !(sm instanceof android.content.pm.ShortcutManager)) return;
            Field f = null;
            for (Class<?> c = sm.getClass(); c != null; c = c.getSuperclass()) {
                try {
                    f = c.getDeclaredField("mService");
                    break;
                } catch (NoSuchFieldException ignored) {
                }
            }
            if (f == null) return;
            f.setAccessible(true);
            Object real = f.get(sm);
            if (real == null || (Proxy.isProxyClass(real.getClass())
                    && Proxy.getInvocationHandler(real) instanceof ShortcutHandler)) {
                return;
            }
            Class<?> iShortcutCls = Class.forName("android.content.pm.IShortcutService");
            if (!iShortcutCls.isInstance(real)) return;
            sRealShortcut = real;
            Object proxy = Proxy.newProxyInstance(
                    iShortcutCls.getClassLoader(),
                    new Class<?>[]{iShortcutCls},
                    new ShortcutHandler(real, clonedPkg, origPkg));
            f.set(sm, proxy);
        } catch (Throwable ignored) {
        }
    }

    private static final class ShortcutHandler implements InvocationHandler {
        private final Object real;
        private final String clonedPkg;
        private final String origPkg;

        ShortcutHandler(Object real, String clonedPkg, String origPkg) {
            this.real = real;
            this.clonedPkg = clonedPkg;
            this.origPkg = origPkg;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object fast = fastObjectMethod(proxy, method, args, "ShortcutHandler");
            if (fast != UNHANDLED_OBJ) return fast;
            Object[] callArgs = args;
            try {
                if (args != null && args.length > 0 && args[0] instanceof String && origPkg.equals(args[0])) {
                    callArgs = args.clone();
                    callArgs[0] = clonedPkg;
                }
            } catch (Throwable ignored) {
            }
            try {
                return method.invoke(real, callArgs);
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                throw cause != null ? cause : ite;
            }
        }
    }

    private static void installInAppBrowserHook(String clonedPkg) {
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Method curAt = atClass.getDeclaredMethod("currentActivityThread");
            curAt.setAccessible(true);
            Object at = curAt.invoke(null);
            if (at == null) return;
            Field instField = atClass.getDeclaredField("mInstrumentation");
            instField.setAccessible(true);
            Object orig = instField.get(at);
            if (orig instanceof InAppBrowserInstrumentation) return;
            if (orig != null && !(orig instanceof android.app.Instrumentation)) return;
            instField.set(at, new InAppBrowserInstrumentation(
                    (android.app.Instrumentation) orig, clonedPkg));
        } catch (Throwable ignored) {
        }
    }

    private static boolean shouldInterceptInAppBrowser(String clonedPkg, android.content.Intent intent) {
        if (Boolean.TRUE.equals(sBypassInAppBrowser.get())) return false;
        if (intent == null || !android.content.Intent.ACTION_VIEW.equals(intent.getAction())) return false;
        Uri data = intent.getData();
        if (data == null) return false;
        String scheme = data.getScheme();
        if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) return false;
        if (intent.getComponent() != null) return false;
        String targetPkg = intent.getPackage();
        if (targetPkg == null) return true;
        return !targetPkg.equals(clonedPkg);
    }

    private static void openExternalBrowserFallback(Context who, android.content.Intent intent) {
        try {
            sBypassInAppBrowser.set(Boolean.TRUE);
            android.content.Intent ext = new android.content.Intent(intent);
            if (!(who instanceof Activity)) {
                ext.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
            }
            who.startActivity(ext);
        } catch (Throwable ignored) {
        } finally {
            sBypassInAppBrowser.remove();
        }
    }

    @SuppressWarnings("deprecation")
    private static void showInAppBrowserDialog(Activity act, Uri uri, android.content.Intent origIntent) {
        if (act == null || uri == null) return;
        String initScheme = uri.getScheme();
        if (!("http".equalsIgnoreCase(initScheme) || "https".equalsIgnoreCase(initScheme))) return;
        final android.content.Intent fallbackIntent = new android.content.Intent(origIntent);
        act.runOnUiThread(() -> {
            try {
                if (act.isFinishing() || act.isDestroyed()) {
                    openExternalBrowserFallback(act, fallbackIntent);
                    return;
                }
                android.webkit.WebView wv = new android.webkit.WebView(act);
                android.webkit.WebSettings ws = wv.getSettings();
                ws.setJavaScriptEnabled(true);
                ws.setDomStorageEnabled(true);
                ws.setAllowFileAccess(false);
                ws.setAllowContentAccess(false);
                ws.setAllowFileAccessFromFileURLs(false);
                ws.setAllowUniversalAccessFromFileURLs(false);
                ws.setGeolocationEnabled(false);
                ws.setSaveFormData(false);
                ws.setMixedContentMode(android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW);
                if (Build.VERSION.SDK_INT >= 26) {
                    ws.setSafeBrowsingEnabled(true);
                }

                String initialTitle = uri.getHost() != null && !uri.getHost().isEmpty()
                        ? uri.getHost() : "Browser";
                final AlertDialog[] dlgRef = {null};
                wv.setWebViewClient(new android.webkit.WebViewClient() {
                    @Override
                    public boolean shouldOverrideUrlLoading(
                            android.webkit.WebView view, android.webkit.WebResourceRequest request) {
                        Uri u = request != null ? request.getUrl() : null;
                        if (u == null) return true;
                        String sch = u.getScheme();
                        return !("http".equalsIgnoreCase(sch) || "https".equalsIgnoreCase(sch));
                    }

                    @Override
                    public void onReceivedSslError(
                            android.webkit.WebView view,
                            android.webkit.SslErrorHandler handler,
                            android.net.http.SslError error) {
                        if (handler != null) handler.cancel();
                    }

                    @Override
                    public void onPageFinished(android.webkit.WebView view, String url) {
                        try {
                            String title = view != null ? view.getTitle() : null;
                            if (dlgRef[0] != null && title != null && !title.isEmpty()) {
                                dlgRef[0].setTitle(title);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });

                int dmHeight = act.getResources().getDisplayMetrics().heightPixels;
                int viewHeight = dmHeight > 0 ? Math.max(320, (int) (dmHeight * 0.7f)) : 900;
                android.widget.FrameLayout box = new android.widget.FrameLayout(act);
                box.addView(wv, new android.widget.FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, viewHeight));

                AlertDialog dlg = new AlertDialog.Builder(act)
                        .setTitle(initialTitle)
                        .setView(box)
                        .setPositiveButton("Close", (d, w) -> d.dismiss())
                        .setNeutralButton("Open External", (d, w) -> {
                            openExternalBrowserFallback(act, fallbackIntent);
                            d.dismiss();
                        })
                        .create();
                dlgRef[0] = dlg;
                dlg.setOnDismissListener(d -> {
                    try {
                        wv.stopLoading();
                        wv.loadUrl("about:blank");
                        wv.clearHistory();
                        if (wv.getParent() instanceof ViewGroup) {
                            ((ViewGroup) wv.getParent()).removeView(wv);
                        }
                        wv.destroy();
                    } catch (Throwable ignored) {
                    }
                });
                wv.loadUrl(uri.toString());
                dlg.show();
            } catch (Throwable ignored) {
                openExternalBrowserFallback(act, fallbackIntent);
            }
        });
    }

    private static final class InAppBrowserInstrumentation extends android.app.Instrumentation {
        private final android.app.Instrumentation orig;
        private final String clonedPkg;

        InAppBrowserInstrumentation(android.app.Instrumentation orig, String clonedPkg) {
            this.orig = orig;
            this.clonedPkg = clonedPkg;
        }

        private ActivityResult forwardExecStartActivity(
                Context who, android.os.IBinder contextThread, android.os.IBinder token,
                Object target, android.content.Intent intent, int requestCode, Bundle options,
                Class<?> targetType) {
            if (orig == null) return null;
            try {
                Method m = orig.getClass().getMethod("execStartActivity",
                        Context.class, android.os.IBinder.class, android.os.IBinder.class,
                        targetType, android.content.Intent.class, int.class, Bundle.class);
                Object r = m.invoke(orig, who, contextThread, token, target, intent, requestCode, options);
                return r instanceof ActivityResult ? (ActivityResult) r : null;
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                if (cause instanceof RuntimeException) throw (RuntimeException) cause;
                if (cause instanceof Error) throw (Error) cause;
                return null;
            } catch (Throwable ignored) {
                return null;
            }
        }

        public ActivityResult execStartActivity(
                Context who, android.os.IBinder contextThread, android.os.IBinder token,
                Activity target, android.content.Intent intent, int requestCode, Bundle options) {
            try {
                if (shouldInterceptInAppBrowser(clonedPkg, intent)) {
                    Activity host = target != null ? target
                            : (who instanceof Activity ? (Activity) who : sLatestActivity.get());
                    if (host != null && !host.isFinishing() && !host.isDestroyed()) {
                        showInAppBrowserDialog(host, intent.getData(), intent);
                        return null;
                    }
                }
            } catch (Throwable ignored) {
            }
            return forwardExecStartActivity(who, contextThread, token, target, intent,
                    requestCode, options, Activity.class);
        }

        public ActivityResult execStartActivity(
                Context who, android.os.IBinder contextThread, android.os.IBinder token,
                String target, android.content.Intent intent, int requestCode, Bundle options) {
            try {
                if (shouldInterceptInAppBrowser(clonedPkg, intent)) {
                    Activity host = who instanceof Activity ? (Activity) who : sLatestActivity.get();
                    if (host != null && !host.isFinishing() && !host.isDestroyed()) {
                        showInAppBrowserDialog(host, intent.getData(), intent);
                        return null;
                    }
                }
            } catch (Throwable ignored) {
            }
            return forwardExecStartActivity(who, contextThread, token, target, intent,
                    requestCode, options, String.class);
        }

        @Override
        public Activity newActivity(ClassLoader cl, String className, android.content.Intent intent)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            return orig != null ? orig.newActivity(cl, className, intent) : super.newActivity(cl, className, intent);
        }

        @Override
        public Application newApplication(ClassLoader cl, String className, Context context)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            return orig != null ? orig.newApplication(cl, className, context) : super.newApplication(cl, className, context);
        }

        @Override
        public void callApplicationOnCreate(Application app) {
            if (orig != null) orig.callApplicationOnCreate(app);
            else super.callApplicationOnCreate(app);
        }

        @Override
        public void callActivityOnCreate(Activity activity, Bundle icicle) {
            if (orig != null) orig.callActivityOnCreate(activity, icicle);
            else super.callActivityOnCreate(activity, icicle);
        }

        @Override
        public void callActivityOnStart(Activity activity) {
            if (orig != null) orig.callActivityOnStart(activity);
            else super.callActivityOnStart(activity);
        }

        @Override
        public void callActivityOnResume(Activity activity) {
            if (orig != null) orig.callActivityOnResume(activity);
            else super.callActivityOnResume(activity);
        }

        @Override
        public void callActivityOnPause(Activity activity) {
            if (orig != null) orig.callActivityOnPause(activity);
            else super.callActivityOnPause(activity);
        }

        @Override
        public void callActivityOnStop(Activity activity) {
            if (orig != null) orig.callActivityOnStop(activity);
            else super.callActivityOnStop(activity);
        }

        @Override
        public void callActivityOnDestroy(Activity activity) {
            if (orig != null) orig.callActivityOnDestroy(activity);
            else super.callActivityOnDestroy(activity);
        }
    }

    private static boolean isUserUnlocked(Context ctx) {
        if (Build.VERSION.SDK_INT < 24 || ctx == null) return true;
        try {
            android.os.UserManager um = (android.os.UserManager) ctx.getSystemService(Context.USER_SERVICE);
            if (um != null) {
                return um.isUserUnlocked();
            }
        } catch (Throwable ignored) {
        }
        return true;
    }

    private static void maybeRequestNotificationPermission(Activity a, String clonedPkg) {
        if (Build.VERSION.SDK_INT < 33 || a == null || a.isFinishing() || a.isDestroyed()) return;
        if (!sNotifPermRequested.compareAndSet(false, true)) return;
        try {
            if (a.checkSelfPermission("android.permission.POST_NOTIFICATIONS") == PackageManager.PERMISSION_GRANTED) {
                return;
            }
            PackageInfo pi = a.getPackageManager().getPackageInfo(clonedPkg, PackageManager.GET_PERMISSIONS);
            if (pi == null || pi.requestedPermissions == null) return;
            boolean declared = false;
            for (String p : pi.requestedPermissions) {
                if ("android.permission.POST_NOTIFICATIONS".equals(p)) {
                    declared = true;
                    break;
                }
            }
            if (declared) {
                a.requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 0x4F4E);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void scheduleExitTimerOnce(int minutes) {
        if (minutes <= 0) return;
        if (!sExitTimerScheduled.compareAndSet(false, true)) return;
        long delayMs = Math.min((long) minutes, 7L * 24L * 60L) * 60_000L;
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            try {
                Activity act = sLatestActivity.get();
                if (act != null && !act.isFinishing() && !act.isDestroyed()) {
                    act.finishAffinity();
                } else {
                    android.os.Process.killProcess(android.os.Process.myPid());
                }
            } catch (Throwable ignored) {
                try {
                    android.os.Process.killProcess(android.os.Process.myPid());
                } catch (Throwable ignored2) {
                }
            }
        }, delayMs);
    }

    private static boolean isFatalError(Throwable e) {
        Throwable cur = e;
        Set<Throwable> seen = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        int depth = 0;
        while (cur != null && depth < 32 && seen.add(cur)) {
            if (cur instanceof VirtualMachineError) return true;
            for (Class<?> c = cur.getClass(); c != null; c = c.getSuperclass()) {
                if ("android.os.DeadSystemException".equals(c.getName())) return true;
            }
            cur = cur.getCause();
            depth++;
        }
        return false;
    }

    private static String rootCauseSummary(Throwable e) {
        if (e == null) return "none";
        Throwable cur = e;
        Set<Throwable> seen = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        int depth = 0;
        while (cur.getCause() != null && depth < 32 && seen.add(cur)) {
            cur = cur.getCause();
            depth++;
        }
        String msg = cur.getMessage();
        return cur.getClass().getName() + (msg != null && !msg.isEmpty() ? (": " + msg) : "");
    }

    private static String formatCrash(String clonedPkg, Thread t, Throwable e) {
        return "openappcc crash\npkg=" + clonedPkg + "\nsdk=" + Build.VERSION.SDK_INT
                + "\nthread=" + (t != null ? t.getName() : "?")
                + "\ntime=" + System.currentTimeMillis()
                + "\nrootCause=" + rootCauseSummary(e) + "\n\n"
                + Log.getStackTraceString(e) + "\n";
    }

    private static File resolveCrashDir(Context appCtx) {
        if (appCtx == null) return null;
        if (!isUserUnlocked(appCtx)) {
            if (Build.VERSION.SDK_INT >= 24) {
                try {
                    Context deCtx = appCtx.createDeviceProtectedStorageContext();
                    if (deCtx != null) {
                        File deFiles = deCtx.getFilesDir();
                        if (deFiles != null) return deFiles;
                    }
                } catch (Throwable ignored) {
                }
            }
            return null;
        }
        try {
            File ext = appCtx.getExternalFilesDir(null);
            if (ext != null) return ext;
        } catch (Throwable ignored) {
        }
        try {
            File files = appCtx.getFilesDir();
            if (files != null) return files;
        } catch (Throwable ignored) {
        }
        if (Build.VERSION.SDK_INT >= 24) {
            try {
                Context deCtx = appCtx.createDeviceProtectedStorageContext();
                if (deCtx != null) return deCtx.getFilesDir();
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static void writeCrashLog(Context appCtx, String msg) {
        try {
            File dir = resolveCrashDir(appCtx);
            if (dir == null) return;
            if (!dir.exists()) dir.mkdirs();
            File cur = new File(dir, "openappcc_crash.txt");
            if (cur.exists() && cur.isFile()) {
                File prev = new File(dir, "openappcc_crash.prev.txt");
                try {
                    if (prev.exists()) prev.delete();
                    cur.renameTo(prev);
                } catch (Throwable ignored) {
                }
            }
            try (FileOutputStream fos = new FileOutputStream(cur, false)) {
                fos.write(msg.getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored) {
            }
        } catch (Throwable ignored) {
        }
    }

    private static void appendCrashLog(Context appCtx, String msg) {
        try {
            File dir = resolveCrashDir(appCtx);
            if (dir == null) return;
            if (!dir.exists()) dir.mkdirs();
            File cur = new File(dir, "openappcc_crash.txt");
            if (cur.exists() && cur.isFile() && cur.length() > 256L * 1024L) {
                writeCrashLog(appCtx, msg);
                return;
            }
            try (FileOutputStream fos = new FileOutputStream(cur, true)) {
                fos.write(msg.getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored) {
            }
        } catch (Throwable ignored) {
        }
    }

    private static void installCrashLogger(Context ctx, String clonedPkg, boolean ignoreCrashes) {
        try {
            if (ignoreCrashes) {
                sIgnoreCrashes = true;
            }
            Thread.UncaughtExceptionHandler cur = Thread.getDefaultUncaughtExceptionHandler();
            if (cur == sCrashWrapper && sCrashWrapper != null) return;
            final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            final Thread.UncaughtExceptionHandler prev = cur;
            Thread.UncaughtExceptionHandler wrapper = (t, e) -> {
                try {
                    String msg = formatCrash(clonedPkg, t, e);
                    Log.e("openappcc.crash", msg);
                    writeCrashLog(appCtx, msg);
                } catch (Throwable ignored) {
                }
                if (isFatalError(e)) {
                    if (prev != null) {
                        prev.uncaughtException(t, e);
                    } else if (e instanceof Error) {
                        throw (Error) e;
                    }
                    return;
                }
                if (sIgnoreCrashes) {
                    Looper mainLooper = null;
                    Thread mainThread = null;
                    try {
                        mainLooper = Looper.getMainLooper();
                        mainThread = mainLooper != null ? mainLooper.getThread() : null;
                    } catch (Throwable ignored) {
                    }
                    if (mainLooper != null && mainThread != null && mainThread.isAlive()) {
                        try {
                            new Handler(mainLooper).post(() -> {
                                try {
                                    Toast.makeText(appCtx, "Error ignored", Toast.LENGTH_SHORT).show();
                                } catch (Throwable ignored) {
                                }
                            });
                        } catch (Throwable ignored) {
                        }
                    }
                    try {
                        if (t != null && mainThread != null && t == mainThread) {
                            int count = sMainCrashCount.incrementAndGet();
                            Throwable lastErr = e;
                            while (count <= MAX_MAIN_LOOP_RECOVERIES) {
                                try {
                                    Looper.loop();
                                    return;
                                } catch (Throwable loopErr) {
                                    lastErr = loopErr;
                                    try {
                                        String nested = formatCrash(clonedPkg, t, loopErr);
                                        Log.e("openappcc.crash", nested);
                                        writeCrashLog(appCtx, nested);
                                    } catch (Throwable ignored) {
                                    }
                                    if (isFatalError(loopErr)) {
                                        if (prev != null) {
                                            prev.uncaughtException(t, loopErr);
                                        } else if (loopErr instanceof Error) {
                                            throw (Error) loopErr;
                                        }
                                        return;
                                    }
                                    count = sMainCrashCount.incrementAndGet();
                                }
                            }
                            if (prev != null) prev.uncaughtException(t, lastErr);
                        }
                    } catch (Throwable ignored) {
                    }
                    return;
                }
                if (prev != null) prev.uncaughtException(t, e);
            };
            sCrashWrapper = wrapper;
            Thread.setDefaultUncaughtExceptionHandler(wrapper);
        } catch (Throwable ignored) {
        }
    }

    private static boolean hasSymlinkComponent(File root, String cleanRel) {
        try {
            if (java.nio.file.Files.isSymbolicLink(root.toPath())) return true;
        } catch (Throwable ignored) {
        }
        File cur = root;
        for (String seg : cleanRel.split("/")) {
            if (seg.isEmpty()) continue;
            cur = new File(cur, seg);
            try {
                if (java.nio.file.Files.isSymbolicLink(cur.toPath())) return true;
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    private static void performExitCleanup(Context ctx, boolean clearCacheAndCookies,
                                           String clonedPkg, String deleteOnExitPaths,
                                           String exitBroadcastAction) {
        if (clearCacheAndCookies) {
            try {
                File cache = ctx.getCacheDir();
                if (cache != null && cache.isDirectory()) {
                    File[] kids = cache.listFiles();
                    if (kids != null) {
                        for (File k : kids) deleteRecursive(k, false);
                    }
                }
            } catch (Throwable ignored) {
            }
            try {
                Class<?> cmCls = Class.forName("android.webkit.CookieManager");
                Object cm = cmCls.getMethod("getInstance").invoke(null);
                if (cm != null) {
                    Class<?> vcCls = Class.forName("android.webkit.ValueCallback");
                    cmCls.getMethod("removeAllCookies", vcCls).invoke(cm, new Object[]{null});
                }
            } catch (Throwable ignored) {
            }
            try {
                android.app.NotificationManager nm = (android.app.NotificationManager)
                        ctx.getSystemService(Context.NOTIFICATION_SERVICE);
                if (nm != null) nm.cancelAll();
            } catch (Throwable ignored) {
            }
        }
        if (deleteOnExitPaths != null && !deleteOnExitPaths.trim().isEmpty()) {
            try {
                String dataDirPath = ctx.getApplicationInfo().dataDir;
                if (dataDirPath != null && !dataDirPath.isEmpty()) {
                    File dataDir = new File(dataDirPath);
                    String rootPrefix = dataDir.getCanonicalPath() + File.separator;
                    for (String raw : deleteOnExitPaths.split(",")) {
                        String trimmed = raw.trim();
                        if (trimmed.isEmpty()) continue;
                        try {
                            String clean = sanitizeEntryPath(trimmed);
                            if (clean.isEmpty()) continue;
                            if (hasSymlinkComponent(dataDir, clean)) continue;
                            File target = new File(dataDir, clean);
                            String canon = target.getCanonicalPath();
                            if (!canon.startsWith(rootPrefix)) continue;
                            deleteRecursive(target, false);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (exitBroadcastAction != null) {
            String actName = exitBroadcastAction.trim();
            if (!actName.isEmpty() && SAFE_ACTION_PAT.matcher(actName).matches()
                    && clonedPkg != null && !clonedPkg.isEmpty()) {
                try {
                    ctx.sendBroadcast(new android.content.Intent(actName).setPackage(clonedPkg));
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static byte[] hexToBytes(String hex) {
        if (hex == null || hex.isEmpty() || (hex.length() & 1) != 0) return null;
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static boolean verifyPinHash(String stored, String input) {
        if (stored == null || input == null) return false;
        if (stored.startsWith("pbkdf2$")) {
            String[] parts = stored.split("\\$");
            if (parts.length != 4) return false;
            try {
                int iter = Integer.parseInt(parts[1]);
                if (iter < 1000 || iter > 1_000_000) return false;
                byte[] salt = hexToBytes(parts[2]);
                byte[] expected = hexToBytes(parts[3]);
                if (salt == null || expected == null || salt.length == 0 || expected.length == 0) return false;
                PBEKeySpec spec = new PBEKeySpec(input.toCharArray(), salt, iter, expected.length * 8);
                try {
                    SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                    byte[] derived = skf.generateSecret(spec).getEncoded();
                    return MessageDigest.isEqual(expected, derived);
                } finally {
                    spec.clearPassword();
                }
            } catch (Throwable ignored) {
                return false;
            }
        }
        int colon = stored.indexOf(':');
        if (colon <= 0 || colon >= stored.length() - 1) return false;
        String salt = stored.substring(0, colon);
        String expected = stored.substring(colon + 1).toLowerCase(Locale.US);
        try {
            String actual = sha256Hex((salt + ":" + input).getBytes(StandardCharsets.UTF_8));
            return MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.US_ASCII),
                    actual.getBytes(StandardCharsets.US_ASCII));
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static long getPinCooldownRemainingMs() {
        synchronized (PIN_LOCK_STATE) {
            long now = SystemClock.elapsedRealtime();
            return sPinLockUntilMs > now ? (sPinLockUntilMs - now) : 0L;
        }
    }

    private static long recordPinFailure() {
        synchronized (PIN_LOCK_STATE) {
            sPinFailCount++;
            if (sPinFailCount >= PIN_MAX_FAILS) {
                int shift = Math.min(sPinFailCount - PIN_MAX_FAILS, 6);
                long cooldown = Math.min(PIN_BASE_COOLDOWN_MS << shift, PIN_MAX_COOLDOWN_MS);
                sPinLockUntilMs = SystemClock.elapsedRealtime() + cooldown;
                return cooldown;
            }
            return 0L;
        }
    }

    private static void resetPinFailures() {
        synchronized (PIN_LOCK_STATE) {
            sPinFailCount = 0;
            sPinLockUntilMs = 0L;
        }
    }

    private static String formatCalcNumber(double v) {
        if (Double.isNaN(v) || Double.isInfinite(v)) return "Error";
        if (v == Math.rint(v) && Math.abs(v) < 1e12) {
            return String.valueOf((long) v);
        }
        String s = String.format(Locale.US, "%.8f", v);
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '0') end--;
        if (end > 0 && s.charAt(end - 1) == '.') end--;
        return end == 0 ? "0" : s.substring(0, end);
    }

    private static double evalCalcOp(double a, double b, char op) {
        switch (op) {
            case '+': return a + b;
            case '-': return a - b;
            case '*': return a * b;
            case '/': return b == 0.0 ? Double.NaN : a / b;
            default: return b;
        }
    }

    private static void showDecoyCalcGate(Activity act, String pinHash, boolean biometricLock,
                                          boolean[] unlocked, boolean[] gateShowing) {
        boolean hasPin = pinHash != null && !pinHash.isEmpty();
        try {
            float d = act.getResources().getDisplayMetrics().density;
            int pad = (int) (16 * d);
            int gap = (int) (6 * d);

            LinearLayout root = new LinearLayout(act);
            root.setOrientation(LinearLayout.VERTICAL);
            root.setPadding(pad, pad, pad, pad);

            final TextView hintView = new TextView(act);
            hintView.setText("");
            hintView.setTextSize(13f);
            hintView.setGravity(android.view.Gravity.END);
            hintView.setTextColor(0xFF7A869A);
            hintView.setSingleLine(true);
            root.addView(hintView, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

            final TextView display = new TextView(act);
            display.setText("0");
            display.setTextSize(28f);
            display.setGravity(android.view.Gravity.END | android.view.Gravity.CENTER_VERTICAL);
            display.setPadding((int) (12 * d), (int) (10 * d), (int) (12 * d), (int) (10 * d));
            display.setBackgroundColor(0xFF1F242D);
            display.setTextColor(0xFFFFFFFF);
            display.setSingleLine(true);
            LinearLayout.LayoutParams dispLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            dispLp.bottomMargin = (int) (12 * d);
            root.addView(display, dispLp);

            final String[] curInput = {""};
            final double[] acc = {0.0};
            final char[] pendingOp = {0};
            final boolean[] justEvaluated = {false};

            final AlertDialog[] dlgRef = {null};
            final String[][] rows = {
                    {"7", "8", "9", "/"},
                    {"4", "5", "6", "*"},
                    {"1", "2", "3", "-"},
                    {"C", "0", ".", "+"}
            };

            View.OnClickListener keyClick = v -> {
                String k = String.valueOf(((Button) v).getText());
                if ("C".equals(k)) {
                    curInput[0] = "";
                    acc[0] = 0.0;
                    pendingOp[0] = 0;
                    justEvaluated[0] = false;
                    display.setText("0");
                    hintView.setText("");
                } else if ("+".equals(k) || "-".equals(k) || "*".equals(k) || "/".equals(k)) {
                    char op = k.charAt(0);
                    double val = 0.0;
                    if (!curInput[0].isEmpty()) {
                        try {
                            val = Double.parseDouble(curInput[0]);
                        } catch (Throwable ignored) {
                            val = 0.0;
                        }
                        if (pendingOp[0] != 0) {
                            acc[0] = evalCalcOp(acc[0], val, pendingOp[0]);
                        } else {
                            acc[0] = val;
                        }
                        curInput[0] = "";
                    }
                    pendingOp[0] = op;
                    justEvaluated[0] = false;
                    String formatted = formatCalcNumber(acc[0]);
                    display.setText(formatted);
                    hintView.setText(formatted + " " + op);
                } else {
                    if (justEvaluated[0]) {
                        curInput[0] = "";
                        justEvaluated[0] = false;
                    }
                    if (".".equals(k)) {
                        if (curInput[0].contains(".")) return;
                        curInput[0] = curInput[0].isEmpty() ? "0." : (curInput[0] + ".");
                    } else {
                        if ("0".equals(curInput[0])) {
                            curInput[0] = k;
                        } else if (curInput[0].length() < 24) {
                            curInput[0] += k;
                        }
                    }
                    display.setText(curInput[0]);
                }
            };

            for (String[] rowKeys : rows) {
                LinearLayout row = new LinearLayout(act);
                row.setOrientation(LinearLayout.HORIZONTAL);
                LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                rlp.bottomMargin = gap;
                for (String key : rowKeys) {
                    Button btn = new Button(act);
                    btn.setText(key);
                    btn.setTextSize(18f);
                    btn.setOnClickListener(keyClick);
                    LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                            0, (int) (50 * d), 1f);
                    blp.leftMargin = gap / 2;
                    blp.rightMargin = gap / 2;
                    row.addView(btn, blp);
                }
                root.addView(row, rlp);
            }

            Button eqBtn = new Button(act);
            eqBtn.setText("=");
            eqBtn.setTextSize(20f);
            eqBtn.setOnClickListener(v -> {
                if (pendingOp[0] != 0) {
                    double rhs = acc[0];
                    if (!curInput[0].isEmpty()) {
                        try {
                            rhs = Double.parseDouble(curInput[0]);
                        } catch (Throwable ignored) {
                            rhs = Double.NaN;
                        }
                    }
                    double res = evalCalcOp(acc[0], rhs, pendingOp[0]);
                    String out = formatCalcNumber(res);
                    display.setText(out);
                    hintView.setText("");
                    curInput[0] = "Error".equals(out) ? "" : out;
                    acc[0] = Double.isNaN(res) || Double.isInfinite(res) ? 0.0 : res;
                    pendingOp[0] = 0;
                    justEvaluated[0] = true;
                    return;
                }
                if (hasPin && !curInput[0].isEmpty() && !justEvaluated[0]) {
                    long rem = getPinCooldownRemainingMs();
                    if (rem > 0L) {
                        display.setText("0");
                        curInput[0] = "";
                        Toast.makeText(act, "Wait " + ((rem + 999L) / 1000L) + "s", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (verifyPinHash(pinHash, curInput[0])) {
                        resetPinFailures();
                        unlocked[0] = true;
                        gateShowing[0] = false;
                        if (dlgRef[0] != null) dlgRef[0].dismiss();
                        return;
                    }
                    long cd = recordPinFailure();
                    if (cd > 0L) {
                        Toast.makeText(act, "Wait " + ((cd + 999L) / 1000L) + "s", Toast.LENGTH_SHORT).show();
                    }
                    justEvaluated[0] = true;
                }
                if (curInput[0].isEmpty()) {
                    display.setText("0");
                }
            });
                if (biometricLock && !hasPin) {
                    eqBtn.setOnLongClickListener(v -> {
                        if (dlgRef[0] != null) dlgRef[0].dismiss();
                        showBiometricGate(act, sClonedPkg != null ? sClonedPkg : act.getPackageName(),
                                pinHash, null, null, false, unlocked, gateShowing);
                        return true;
                    });
                }
            LinearLayout.LayoutParams eqLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, (int) (50 * d));
            eqLp.topMargin = gap / 2;
            root.addView(eqBtn, eqLp);

            AlertDialog dlg = new AlertDialog.Builder(act)
                    .setTitle("Calculator")
                    .setView(root)
                    .setCancelable(false)
                    .create();
            dlgRef[0] = dlg;
            setDialogSecure(dlg);
            dlg.show();
        } catch (Throwable ignored) {
            gateShowing[0] = false;
            try {
                act.finishAffinity();
            } catch (Throwable ignored2) {
            }
        }
    }

    private static void setDialogSecure(AlertDialog dlg) {
        if (dlg == null) return;
        try {
            android.view.Window w = dlg.getWindow();
            if (w != null) {
                w.setFlags(
                        android.view.WindowManager.LayoutParams.FLAG_SECURE,
                        android.view.WindowManager.LayoutParams.FLAG_SECURE);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void showPinGate(Activity act, String pinHash, boolean[] unlocked, boolean[] gateShowing) {
        try {
            final android.widget.EditText et = new android.widget.EditText(act);
            et.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                    | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
            et.setHint("Enter PIN / Password");
            android.app.AlertDialog dlg = new android.app.AlertDialog.Builder(act)
                    .setTitle("Locked Clone")
                    .setMessage("Enter PIN / password to unlock.")
                    .setView(et)
                    .setCancelable(false)
                    .setPositiveButton("Unlock", null)
                    .setNegativeButton("Exit", (d, w) -> {
                        gateShowing[0] = false;
                        act.finishAffinity();
                    })
                    .create();
            dlg.setOnShowListener(di -> dlg.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                long rem = getPinCooldownRemainingMs();
                if (rem > 0L) {
                    et.setText("");
                    android.widget.Toast.makeText(
                            act,
                            "Locked. Try again in " + ((rem + 999L) / 1000L) + "s",
                            android.widget.Toast.LENGTH_SHORT).show();
                    return;
                }
                String entered = et.getText() != null ? et.getText().toString() : "";
                if (verifyPinHash(pinHash, entered)) {
                    resetPinFailures();
                    unlocked[0] = true;
                    gateShowing[0] = false;
                    dlg.dismiss();
                } else {
                    long cd = recordPinFailure();
                    et.setText("");
                    String msg = cd > 0L
                            ? ("Too many attempts. Locked for " + ((cd + 999L) / 1000L) + "s")
                            : "Incorrect PIN";
                    android.widget.Toast.makeText(act, msg, android.widget.Toast.LENGTH_SHORT).show();
                }
            }));
            setDialogSecure(dlg);
            dlg.show();
        } catch (Throwable ignored) {
            gateShowing[0] = false;
            try {
                act.finishAffinity();
            } catch (Throwable ignored2) {
            }
        }
    }

    private static byte[] decodeBase32(String input) {
        if (input == null) return null;
        StringBuilder clean = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-') continue;
            if (c == '=') break;
            clean.append(Character.toUpperCase(c));
        }
        if (clean.length() == 0) return null;
        ByteArrayOutputStream out = new ByteArrayOutputStream((clean.length() * 5) / 8 + 1);
        int buffer = 0;
        int bitsLeft = 0;
        for (int i = 0; i < clean.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(clean.charAt(i));
            if (val < 0) return null;
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                out.write((buffer >> bitsLeft) & 0xff);
            }
        }
        byte[] decoded = out.toByteArray();
        return decoded.length > 0 ? decoded : null;
    }

    public static boolean verifyTotp(String base32Secret, String code, long epochSec) {
        if (base32Secret == null || code == null) return false;
        String trimmed = code.trim();
        if (trimmed.length() != 6) return false;
        for (int i = 0; i < 6; i++) {
            char c = trimmed.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        byte[] key = decodeBase32(base32Secret);
        if (key == null || key.length == 0) return false;
        try {
            byte[] inputBytes = trimmed.getBytes(StandardCharsets.US_ASCII);
            long step = Math.floorDiv(epochSec, 30L);
            javax.crypto.spec.SecretKeySpec keySpec = new javax.crypto.spec.SecretKeySpec(key, "HmacSHA1");
            boolean matched = false;
            for (int offset = -1; offset <= 1; offset++) {
                long counter = step + offset;
                byte[] msg = new byte[8];
                for (int i = 7; i >= 0; i--) {
                    msg[i] = (byte) (counter & 0xffL);
                    counter >>>= 8;
                }
                javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA1");
                mac.init(keySpec);
                byte[] hash = mac.doFinal(msg);
                int bin;
                try {
                    int off = hash[hash.length - 1] & 0x0f;
                    bin = ((hash[off] & 0x7f) << 24)
                            | ((hash[off + 1] & 0xff) << 16)
                            | ((hash[off + 2] & 0xff) << 8)
                            | (hash[off + 3] & 0xff);
                } finally {
                    Arrays.fill(hash, (byte) 0);
                }
                String expected = String.format(Locale.US, "%06d", bin % 1_000_000);
                matched |= MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII), inputBytes);
            }
            return matched;
        } catch (Throwable ignored) {
            return false;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static void showPatternGate(Activity act, String patternHash, boolean[] unlocked, boolean[] gateShowing) {
        try {
            float d = act.getResources().getDisplayMetrics().density;
            int pad = (int) (16 * d);
            int gap = (int) (8 * d);

            LinearLayout root = new LinearLayout(act);
            root.setOrientation(LinearLayout.VERTICAL);
            root.setPadding(pad, pad, pad, pad);

            final TextView status = new TextView(act);
            status.setText("Tap pattern dots (1-9)");
            status.setTextSize(14f);
            status.setGravity(android.view.Gravity.CENTER);
            LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            slp.bottomMargin = (int) (12 * d);
            root.addView(status, slp);

            final List<String> seq = new ArrayList<>();
            final Button[] buttons = new Button[9];
            final Runnable resetSelection = () -> {
                seq.clear();
                status.setText("Tap pattern dots (1-9)");
                for (Button b : buttons) {
                    if (b != null) {
                        b.setEnabled(true);
                        b.setAlpha(1f);
                    }
                }
            };

            for (int r = 0; r < 3; r++) {
                LinearLayout row = new LinearLayout(act);
                row.setOrientation(LinearLayout.HORIZONTAL);
                LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                rlp.bottomMargin = gap;
                for (int c = 0; c < 3; c++) {
                    int idx = r * 3 + c + 1;
                    String label = String.valueOf(idx);
                    Button btn = new Button(act);
                    btn.setText(label);
                    btn.setTextSize(18f);
                    btn.setOnClickListener(v -> {
                        if (seq.contains(label)) return;
                        seq.add(label);
                        btn.setEnabled(false);
                        btn.setAlpha(0.55f);
                        status.setText("Selected: " + seq.size() + (seq.size() == 1 ? " dot" : " dots"));
                    });
                    buttons[idx - 1] = btn;
                    LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, (int) (56 * d), 1f);
                    blp.leftMargin = gap / 2;
                    blp.rightMargin = gap / 2;
                    row.addView(btn, blp);
                }
                root.addView(row, rlp);
            }

            AlertDialog dlg = new AlertDialog.Builder(act)
                    .setTitle("Locked Clone")
                    .setView(root)
                    .setCancelable(false)
                    .setPositiveButton("Unlock", null)
                    .setNeutralButton("Clear", null)
                    .setNegativeButton("Exit", (di, w) -> {
                        gateShowing[0] = false;
                        act.finishAffinity();
                    })
                    .create();
            dlg.setOnShowListener(di -> {
                dlg.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> resetSelection.run());
                dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                    long rem = getPinCooldownRemainingMs();
                    if (rem > 0L) {
                        resetSelection.run();
                        Toast.makeText(act,
                                "Locked. Try again in " + ((rem + 999L) / 1000L) + "s",
                                Toast.LENGTH_SHORT).show();
                        return;
                    }
                    StringBuilder joined = new StringBuilder();
                    for (int i = 0; i < seq.size(); i++) {
                        if (i > 0) joined.append('-');
                        joined.append(seq.get(i));
                    }
                    if (!seq.isEmpty() && verifyPinHash(patternHash, joined.toString())) {
                        resetPinFailures();
                        unlocked[0] = true;
                        gateShowing[0] = false;
                        dlg.dismiss();
                    } else {
                        long cd = recordPinFailure();
                        resetSelection.run();
                        String msg = cd > 0L
                                ? ("Too many attempts. Locked for " + ((cd + 999L) / 1000L) + "s")
                                : "Incorrect pattern";
                        Toast.makeText(act, msg, Toast.LENGTH_SHORT).show();
                    }
                });
            });
            setDialogSecure(dlg);
            dlg.show();
        } catch (Throwable ignored) {
            gateShowing[0] = false;
            try {
                act.finishAffinity();
            } catch (Throwable ignored2) {
            }
        }
    }

    static byte[] sealOtpVaultBytes(javax.crypto.SecretKey key, String aadPkg, byte[] secretUtf8) throws Exception {
        if (key == null || secretUtf8 == null || secretUtf8.length == 0 || secretUtf8.length > MAX_OTP_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Invalid OTP vault input");
        }
        byte[] plain = new byte[OTP_VAULT_MAGIC.length + secretUtf8.length];
        System.arraycopy(OTP_VAULT_MAGIC, 0, plain, 0, OTP_VAULT_MAGIC.length);
        System.arraycopy(secretUtf8, 0, plain, OTP_VAULT_MAGIC.length, secretUtf8.length);
        try {
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key);
            cipher.updateAAD((aadPkg != null ? aadPkg : "").getBytes(StandardCharsets.UTF_8));
            byte[] iv = cipher.getIV();
            if (iv == null || iv.length < 12 || iv.length > 32) {
                throw new IllegalStateException("Unexpected GCM IV length");
            }
            byte[] ct = cipher.doFinal(plain);
            ByteArrayOutputStream out = new ByteArrayOutputStream(1 + iv.length + ct.length);
            out.write(iv.length);
            out.write(iv);
            out.write(ct);
            return out.toByteArray();
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    static byte[] openOtpVaultBytes(javax.crypto.SecretKey key, String aadPkg, byte[] encBytes) throws Exception {
        if (key == null || encBytes == null || encBytes.length < 1 + 12 + 16) {
            throw new IllegalArgumentException("Invalid OTP vault bytes");
        }
        int ivLen = encBytes[0] & 0xff;
        if (ivLen < 12 || ivLen > 32 || 1 + ivLen + 16 > encBytes.length) {
            throw new IllegalStateException("Invalid OTP vault IV");
        }
        byte[] iv = Arrays.copyOfRange(encBytes, 1, 1 + ivLen);
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
        cipher.updateAAD((aadPkg != null ? aadPkg : "").getBytes(StandardCharsets.UTF_8));
        byte[] plain = cipher.doFinal(encBytes, 1 + ivLen, encBytes.length - 1 - ivLen);
        try {
            if (plain.length <= OTP_VAULT_MAGIC.length) {
                throw new IllegalStateException("OTP vault payload truncated");
            }
            for (int i = 0; i < OTP_VAULT_MAGIC.length; i++) {
                if (plain[i] != OTP_VAULT_MAGIC[i]) {
                    throw new IllegalStateException("Invalid OTP vault magic");
                }
            }
            return Arrays.copyOfRange(plain, OTP_VAULT_MAGIC.length, plain.length);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static javax.crypto.SecretKey getOrCreateCloneOtpKey() {
        try {
            java.security.KeyStore ks = java.security.KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(OTP_KEY_ALIAS)) {
                java.security.Key k = ks.getKey(OTP_KEY_ALIAS, null);
                if (k instanceof javax.crypto.SecretKey) return (javax.crypto.SecretKey) k;
            }
            javax.crypto.KeyGenerator kg = javax.crypto.KeyGenerator.getInstance(
                    android.security.keystore.KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            android.security.keystore.KeyGenParameterSpec spec =
                    new android.security.keystore.KeyGenParameterSpec.Builder(
                            OTP_KEY_ALIAS,
                            android.security.keystore.KeyProperties.PURPOSE_ENCRYPT
                                    | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
                            .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setKeySize(256)
                            .setRandomizedEncryptionRequired(true)
                            .build();
            kg.init(spec);
            return kg.generateKey();
        } catch (Throwable t) {
            Log.w("openappcc.otp", "AndroidKeyStore OTP key unavailable", t);
            return null;
        }
    }

    private static File resolveOtpVaultFile(Context ctx) {
        if (ctx == null) return null;
        try {
            File nb = ctx.getNoBackupFilesDir();
            if (nb == null) return null;
            if (!nb.exists()) nb.mkdirs();
            return new File(nb, OTP_VAULT_FILE);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean hasCloneOtpVault(Context ctx) {
        File f = resolveOtpVaultFile(ctx);
        return f != null && f.isFile() && f.length() >= 1 + 12 + 16;
    }

    private static void wipeAndDeleteFile(File f) {
        if (f == null || !f.isFile()) return;
        try {
            long rem = f.length();
            byte[] zeros = new byte[Math.min(256, (int) Math.max(1L, rem))];
            try (FileOutputStream fos = new FileOutputStream(f)) {
                while (rem > 0) {
                    int n = (int) Math.min(rem, zeros.length);
                    fos.write(zeros, 0, n);
                    rem -= n;
                }
                fos.getFD().sync();
            }
        } catch (Throwable ignored) {
        }
        f.delete();
    }

    private static boolean saveCloneOtpSecret(Context ctx, String clonedPkg, String base32Secret) {
        if (ctx == null) return false;
        File target = resolveOtpVaultFile(ctx);
        if (target == null) return false;
        if (base32Secret == null || base32Secret.trim().isEmpty() || "CLEAR".equalsIgnoreCase(base32Secret.trim())) {
            wipeAndDeleteFile(target);
            return true;
        }
        String norm = base32Secret.trim().toUpperCase(Locale.US);
        byte[] decoded = decodeBase32(norm);
        if (decoded == null || decoded.length == 0) return false;
        Arrays.fill(decoded, (byte) 0);
        javax.crypto.SecretKey mk = getOrCreateCloneOtpKey();
        if (mk == null) return false;
        byte[] secretUtf8 = norm.getBytes(StandardCharsets.UTF_8);
        try {
            byte[] sealed = sealOtpVaultBytes(mk, clonedPkg != null ? clonedPkg : ctx.getPackageName(), secretUtf8);
            File tmp = new File(target.getParentFile(), OTP_VAULT_FILE + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(sealed);
                fos.getFD().sync();
            }
            tmp.setReadable(false, false);
            tmp.setReadable(true, true);
            tmp.setWritable(false, false);
            tmp.setWritable(true, true);
            if (!tmp.renameTo(target)) {
                target.delete();
                if (!tmp.renameTo(target)) {
                    wipeAndDeleteFile(tmp);
                    return false;
                }
            }
            target.setReadable(false, false);
            target.setReadable(true, true);
            target.setWritable(false, false);
            target.setWritable(true, true);
            return true;
        } catch (Throwable t) {
            Log.w("openappcc.otp", "Failed to save OTP vault", t);
            return false;
        } finally {
            Arrays.fill(secretUtf8, (byte) 0);
        }
    }

    private static byte[] loadCloneOtpSecretBytes(Context ctx, String clonedPkg) {
        if (ctx == null) return null;
        File f = resolveOtpVaultFile(ctx);
        if (f == null || !f.isFile() || f.length() > 4096L) return null;
        javax.crypto.SecretKey mk = getOrCreateCloneOtpKey();
        if (mk == null) return null;
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] enc = readAllLimited(fis, 4096L);
            return openOtpVaultBytes(mk, clonedPkg != null ? clonedPkg : ctx.getPackageName(), enc);
        } catch (Throwable t) {
            Log.w("openappcc.otp", "Failed to open OTP vault", t);
            return null;
        }
    }

    private static void showOtpGate(Activity act, String clonedPkg, String legacyOtpSecret,
                                    boolean[] unlocked, boolean[] gateShowing) {
        try {
            boolean vaultReady = hasCloneOtpVault(act);
            boolean hasLegacy = legacyOtpSecret != null && !legacyOtpSecret.trim().isEmpty();
            if (!vaultReady && !hasLegacy) {
                AlertDialog pendingDlg = new AlertDialog.Builder(act)
                        .setTitle("Authenticator Lock Pending")
                        .setMessage("Open openappcc \u2192 Clones \u2192 \u22ee \u2192 Provision TOTP Lock to finish setup.")
                        .setCancelable(false)
                        .setPositiveButton("Retry", (d, w) -> showOtpGate(act, clonedPkg, legacyOtpSecret, unlocked, gateShowing))
                        .setNegativeButton("Exit", (d, w) -> {
                            gateShowing[0] = false;
                            act.finishAffinity();
                        })
                        .create();
                setDialogSecure(pendingDlg);
                pendingDlg.show();
                return;
            }
            final EditText et = new EditText(act);
            et.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
            et.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(6)});
            et.setSingleLine(true);
            et.setHint("6-digit code");
            AlertDialog dlg = new AlertDialog.Builder(act)
                    .setTitle("Locked Clone")
                    .setMessage("Enter 6-digit authenticator code to unlock.")
                    .setView(et)
                    .setCancelable(false)
                    .setPositiveButton("Unlock", null)
                    .setNegativeButton("Exit", (d, w) -> {
                        gateShowing[0] = false;
                        act.finishAffinity();
                    })
                    .create();
            dlg.setOnShowListener(di -> dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                long rem = getPinCooldownRemainingMs();
                if (rem > 0L) {
                    et.setText("");
                    Toast.makeText(act,
                            "Locked. Try again in " + ((rem + 999L) / 1000L) + "s",
                            Toast.LENGTH_SHORT).show();
                    return;
                }
                String entered = et.getText() != null ? et.getText().toString().trim() : "";
                boolean ok = false;
                byte[] vaultSecret = loadCloneOtpSecretBytes(act, clonedPkg);
                if (vaultSecret != null) {
                    try {
                        ok = verifyTotp(new String(vaultSecret, StandardCharsets.UTF_8),
                                entered, System.currentTimeMillis() / 1000L);
                    } finally {
                        Arrays.fill(vaultSecret, (byte) 0);
                    }
                } else if (hasLegacy) {
                    ok = verifyTotp(legacyOtpSecret.trim(), entered, System.currentTimeMillis() / 1000L);
                }
                if (ok) {
                    resetPinFailures();
                    unlocked[0] = true;
                    gateShowing[0] = false;
                    dlg.dismiss();
                } else {
                    long cd = recordPinFailure();
                    et.setText("");
                    String msg = cd > 0L
                            ? ("Too many attempts. Locked for " + ((cd + 999L) / 1000L) + "s")
                            : "Incorrect code";
                    Toast.makeText(act, msg, Toast.LENGTH_SHORT).show();
                }
            }));
            setDialogSecure(dlg);
            dlg.show();
        } catch (Throwable ignored) {
            gateShowing[0] = false;
            try {
                act.finishAffinity();
            } catch (Throwable ignored2) {
            }
        }
    }

    private static void showFallbackLockGate(
            Activity act, String clonedPkg, String pinHash, String patternHash,
            String legacyOtpSecret, boolean lockOtpEnabled,
            boolean[] unlocked, boolean[] gateShowing) {
        boolean hasOtp = lockOtpEnabled || (legacyOtpSecret != null && !legacyOtpSecret.trim().isEmpty());
        if (pinHash != null && !pinHash.isEmpty()) {
            showPinGate(act, pinHash, unlocked, gateShowing);
        } else if (patternHash != null && !patternHash.trim().isEmpty()) {
            showPatternGate(act, patternHash.trim(), unlocked, gateShowing);
        } else if (hasOtp) {
            showOtpGate(act, clonedPkg, legacyOtpSecret, unlocked, gateShowing);
        } else {
            gateShowing[0] = false;
            try {
                act.finishAffinity();
            } catch (Throwable ignored) {
            }
        }
    }

    private static void showBiometricGate(
            Activity act, String clonedPkg, String pinHash, String patternHash,
            String legacyOtpSecret, boolean lockOtpEnabled,
            boolean[] unlocked, boolean[] gateShowing) {
        boolean hasPin = pinHash != null && !pinHash.isEmpty();
        boolean hasPattern = patternHash != null && !patternHash.trim().isEmpty();
        boolean hasOtp = lockOtpEnabled || (legacyOtpSecret != null && !legacyOtpSecret.trim().isEmpty());
        boolean hasFallback = hasPin || hasPattern || hasOtp;
        String fallbackLabel = hasPin ? "Use PIN" : (hasPattern ? "Use Pattern" : "Use Code");
        if (Build.VERSION.SDK_INT < 29) {
            showFallbackLockGate(act, clonedPkg, pinHash, patternHash, legacyOtpSecret, lockOtpEnabled, unlocked, gateShowing);
            return;
        }
        try {
            android.hardware.biometrics.BiometricPrompt.Builder b =
                    new android.hardware.biometrics.BiometricPrompt.Builder(act)
                            .setTitle("Unlock Clone");
            if (hasFallback) {
                b.setNegativeButton(fallbackLabel, act.getMainExecutor(),
                        (d, w) -> showFallbackLockGate(act, clonedPkg, pinHash, patternHash, legacyOtpSecret, lockOtpEnabled, unlocked, gateShowing));
            } else {
                b.setDeviceCredentialAllowed(true);
            }
            b.build().authenticate(new android.os.CancellationSignal(), act.getMainExecutor(),
                    new android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(android.hardware.biometrics.BiometricPrompt.AuthenticationResult r) {
                            resetPinFailures();
                            unlocked[0] = true;
                            gateShowing[0] = false;
                        }
                        @Override
                        public void onAuthenticationError(int code, CharSequence msg) {
                            showFallbackLockGate(act, clonedPkg, pinHash, patternHash, legacyOtpSecret, lockOtpEnabled, unlocked, gateShowing);
                        }
                    });
        } catch (Throwable ignored) {
            showFallbackLockGate(act, clonedPkg, pinHash, patternHash, legacyOtpSecret, lockOtpEnabled, unlocked, gateShowing);
        }
    }

    private static boolean isExpired(String expiryDateStr) {
        if (expiryDateStr == null || expiryDateStr.trim().isEmpty()) return false;
        try {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
            sdf.setLenient(false);
            Date expiry = sdf.parse(expiryDateStr.trim());
            if (expiry == null) return false;
            Date today = sdf.parse(sdf.format(new Date()));
            return today != null && today.after(expiry);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void showExpiredDialog(Activity act, String expiryDateStr) {
        if (act == null || act.isFinishing() || act.isDestroyed()) return;
        try {
            new AlertDialog.Builder(act)
                    .setTitle("Clone Expired")
                    .setMessage("This clone expired on " + expiryDateStr.trim() + ".")
                    .setCancelable(false)
                    .setPositiveButton("Exit", (d, w) -> act.finishAffinity())
                    .show();
        } catch (Throwable ignored) {
        }
    }

    private static final class WindowCallbackWrapper implements Window.Callback {
        private final Window.Callback orig;
        private final WeakReference<Activity> actRef;
        private final boolean confirmExit;
        private final boolean minimizeOnBack;
        private long lastBackMs;

        WindowCallbackWrapper(Window.Callback orig, Activity act, boolean confirmExit, boolean minimizeOnBack) {
            this.orig = orig;
            this.actRef = new WeakReference<>(act);
            this.confirmExit = confirmExit;
            this.minimizeOnBack = minimizeOnBack;
        }

        @Override
        public boolean dispatchKeyEvent(KeyEvent ev) {
            if (ev != null && ev.getKeyCode() == KeyEvent.KEYCODE_BACK
                    && ev.getAction() == KeyEvent.ACTION_UP
                    && !ev.isCanceled()) {
                Activity act = actRef.get();
                if (act != null && !act.isFinishing() && !act.isDestroyed() && act.isTaskRoot()) {
                    try {
                        if (confirmExit) {
                            long now = System.currentTimeMillis();
                            if (now - lastBackMs > 2000L) {
                                lastBackMs = now;
                                Toast.makeText(act, "Press Back again to exit", Toast.LENGTH_SHORT).show();
                                return true;
                            }
                            lastBackMs = 0L;
                            if (minimizeOnBack) {
                                act.moveTaskToBack(true);
                                return true;
                            }
                        } else if (minimizeOnBack) {
                            act.moveTaskToBack(true);
                            return true;
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
            return orig.dispatchKeyEvent(ev);
        }

        @Override
        public boolean dispatchKeyShortcutEvent(KeyEvent event) {
            return orig.dispatchKeyShortcutEvent(event);
        }

        @Override
        public boolean dispatchTouchEvent(MotionEvent event) {
            return orig.dispatchTouchEvent(event);
        }

        @Override
        public boolean dispatchTrackballEvent(MotionEvent event) {
            return orig.dispatchTrackballEvent(event);
        }

        @Override
        public boolean dispatchGenericMotionEvent(MotionEvent event) {
            return orig.dispatchGenericMotionEvent(event);
        }

        @Override
        public boolean dispatchPopulateAccessibilityEvent(AccessibilityEvent event) {
            return orig.dispatchPopulateAccessibilityEvent(event);
        }

        @Override
        public View onCreatePanelView(int featureId) {
            return orig.onCreatePanelView(featureId);
        }

        @Override
        public boolean onCreatePanelMenu(int featureId, Menu menu) {
            return orig.onCreatePanelMenu(featureId, menu);
        }

        @Override
        public boolean onPreparePanel(int featureId, View view, Menu menu) {
            return orig.onPreparePanel(featureId, view, menu);
        }

        @Override
        public boolean onMenuOpened(int featureId, Menu menu) {
            return orig.onMenuOpened(featureId, menu);
        }

        @Override
        public boolean onMenuItemSelected(int featureId, MenuItem item) {
            return orig.onMenuItemSelected(featureId, item);
        }

        @Override
        public void onWindowAttributesChanged(WindowManager.LayoutParams attrs) {
            orig.onWindowAttributesChanged(attrs);
        }

        @Override
        public void onContentChanged() {
            orig.onContentChanged();
        }

        @Override
        public void onWindowFocusChanged(boolean hasFocus) {
            orig.onWindowFocusChanged(hasFocus);
        }

        @Override
        public void onAttachedToWindow() {
            orig.onAttachedToWindow();
        }

        @Override
        public void onDetachedFromWindow() {
            orig.onDetachedFromWindow();
        }

        @Override
        public void onPanelClosed(int featureId, Menu menu) {
            orig.onPanelClosed(featureId, menu);
        }

        @Override
        public boolean onSearchRequested() {
            return orig.onSearchRequested();
        }

        @Override
        public boolean onSearchRequested(SearchEvent searchEvent) {
            return orig.onSearchRequested(searchEvent);
        }

        @Override
        public ActionMode onWindowStartingActionMode(ActionMode.Callback callback) {
            return orig.onWindowStartingActionMode(callback);
        }

        @Override
        public ActionMode onWindowStartingActionMode(ActionMode.Callback callback, int type) {
            return orig.onWindowStartingActionMode(callback, type);
        }

        @Override
        public void onActionModeStarted(ActionMode mode) {
            orig.onActionModeStarted(mode);
        }

        @Override
        public void onActionModeFinished(ActionMode mode) {
            orig.onActionModeFinished(mode);
        }

        public void onProvideKeyboardShortcuts(List<KeyboardShortcutGroup> data, Menu menu, int deviceId) {
            orig.onProvideKeyboardShortcuts(data, menu, deviceId);
        }

        public void onPointerCaptureChanged(boolean hasCapture) {
            if (Build.VERSION.SDK_INT >= 26) {
                orig.onPointerCaptureChanged(hasCapture);
            }
        }
    }

    private static void installBackCallback(Activity act, boolean confirmExit, boolean minimizeOnBack) {
        if ((!confirmExit && !minimizeOnBack) || act == null) return;
        try {
            Window w = act.getWindow();
            if (w == null) return;
            Window.Callback cur = w.getCallback();
            if (cur == null || cur instanceof WindowCallbackWrapper) {
                return;
            }
            w.setCallback(new WindowCallbackWrapper(cur, act, confirmExit, minimizeOnBack));
        } catch (Throwable ignored) {
        }
    }

    private static void applyForceDarkMode(View decor, String forceDarkMode, Map<View, Boolean> invertedViews) {
        if (decor == null || forceDarkMode == null) return;
        String mode = forceDarkMode.trim().toLowerCase(Locale.US);
        if ("on".equals(mode)) {
            if (Build.VERSION.SDK_INT >= 29) {
                try {
                    Method m = View.class.getMethod("setForceDarkAllowed", boolean.class);
                    m.invoke(decor, Boolean.TRUE);
                } catch (Throwable ignored) {
                }
            }
        } else if ("invert".equals(mode)) {
            if (Boolean.TRUE.equals(invertedViews.get(decor))) return;
            try {
                android.graphics.ColorMatrix cm = new android.graphics.ColorMatrix(new float[]{
                        -1f,  0f,  0f, 0f, 255f,
                         0f, -1f,  0f, 0f, 255f,
                         0f,  0f, -1f, 0f, 255f,
                         0f,  0f,  0f, 1f,   0f
                });
                android.graphics.Paint paint = new android.graphics.Paint();
                paint.setColorFilter(new android.graphics.ColorMatrixColorFilter(cm));
                decor.setLayerType(View.LAYER_TYPE_HARDWARE, paint);
                invertedViews.put(decor, Boolean.TRUE);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void applyCutoutMode(Window w, String cutoutMode) {
        if (w == null || cutoutMode == null || Build.VERSION.SDK_INT < 28) return;
        String mode = cutoutMode.trim();
        int val;
        if ("shortEdges".equalsIgnoreCase(mode)) {
            val = 1;
        } else if ("never".equalsIgnoreCase(mode)) {
            val = 2;
        } else if ("always".equalsIgnoreCase(mode)) {
            val = Build.VERSION.SDK_INT >= 30 ? 3 : 1;
        } else {
            return;
        }
        try {
            WindowManager.LayoutParams lp = w.getAttributes();
            if (lp != null) {
                Field f = WindowManager.LayoutParams.class.getField("layoutInDisplayCutoutMode");
                if (f.getInt(lp) != val) {
                    f.setInt(lp, val);
                    w.setAttributes(lp);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void sweepForceCopy(View v) {
        if (v == null) return;
        try {
            if (v instanceof TextView && !(v instanceof EditText) && !(v instanceof Button)) {
                TextView tv = (TextView) v;
                if (!tv.isTextSelectable()) {
                    tv.setTextIsSelectable(true);
                }
            }
            if (v instanceof ViewGroup) {
                ViewGroup vg = (ViewGroup) v;
                int count = vg.getChildCount();
                for (int i = 0; i < count; i++) {
                    sweepForceCopy(vg.getChildAt(i));
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void applyNoPersonalizedLearning(View v) {
        if (Build.VERSION.SDK_INT < 26 || !(v instanceof EditText)) return;
        try {
            EditText et = (EditText) v;
            int opts = et.getImeOptions();
            if ((opts & IME_FLAG_NO_PERSONALIZED_LEARNING) == 0) {
                et.setImeOptions(opts | IME_FLAG_NO_PERSONALIZED_LEARNING);
            }
        } catch (Throwable ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    private static void applySystemBarColors(Window w, Integer statusBarColor, Integer navBarColor) {
        if (w == null || (statusBarColor == null && navBarColor == null)) return;
        try {
            w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
            if (statusBarColor != null) {
                w.clearFlags(WindowManager.LayoutParams.FLAG_TRANSLUCENT_STATUS);
                w.setStatusBarColor(statusBarColor);
            }
            if (navBarColor != null) {
                w.clearFlags(WindowManager.LayoutParams.FLAG_TRANSLUCENT_NAVIGATION);
                w.setNavigationBarColor(navBarColor);
            }
        } catch (Throwable ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    private static void applyTransitionAnim(Activity act, String anim) {
        if (act == null || anim == null) return;
        String mode = anim.trim().toLowerCase(Locale.US);
        try {
            if ("fade".equals(mode) || "zoom".equals(mode)) {
                act.overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
            } else if ("slide".equals(mode)) {
                act.overridePendingTransition(android.R.anim.slide_in_left, android.R.anim.slide_out_right);
            } else if ("none".equals(mode)) {
                act.overridePendingTransition(0, 0);
            }
        } catch (Throwable ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    private static void registerLifecycle(Application app, String clonedPkg, Locale loc, String shotMode,
                                          boolean keepScreenOn, boolean immersiveMode, boolean clearOnExit,
                                          boolean forceCloseOnExit, String lockPinHash,
                                          String lockPatternHash, String lockOtpSecret, boolean lockOtpEnabled,
                                          boolean biometricLock,
                                          boolean confirmExit, boolean minimizeOnBack,
                                          Integer statusBarColor, Integer navBarColor, int brightnessPct,
                                          float fontScale, String welcomeMsg, String expiryDate,
                                          boolean incognitoKb, boolean muteNotifs, boolean ignoreCrashes,
                                          String forceDarkMode, String cutoutMode, boolean forceCopy,
                                          boolean decoyCalc, boolean muteAudioStart,
                                          String deleteOnExitPaths, String exitBroadcastAction,
                                          String transitionAnim) {
        final int[] startedCount = {0};
        final boolean hasPin = lockPinHash != null && !lockPinHash.isEmpty();
        final boolean hasPattern = lockPatternHash != null && !lockPatternHash.trim().isEmpty();
        final boolean hasOtp = lockOtpEnabled || (lockOtpSecret != null && !lockOtpSecret.trim().isEmpty());
        final boolean needsLock = biometricLock || hasPin || hasPattern || hasOtp;
        final boolean hasTransitionAnim = transitionAnim != null && !transitionAnim.trim().isEmpty();
        final boolean[] unlocked = {false};
        final boolean[] gateShowing = {false};
        final boolean hasWelcome = welcomeMsg != null && !welcomeMsg.isEmpty();
        final boolean expired = isExpired(expiryDate);
        final boolean hasDeleteOnExit = deleteOnExitPaths != null && !deleteOnExitPaths.trim().isEmpty();
        final boolean hasExitBroadcast = exitBroadcastAction != null && !exitBroadcastAction.trim().isEmpty();
        final boolean hasForceDark = forceDarkMode != null && !forceDarkMode.trim().isEmpty();
        final boolean hasCutout = cutoutMode != null && !cutoutMode.trim().isEmpty();
        final Map<Activity, Boolean> expiredShown = Collections.synchronizedMap(new WeakHashMap<>());
        final Map<Window, Boolean> incognitoAttached = Collections.synchronizedMap(new WeakHashMap<>());
        final Map<Window, Boolean> forceCopyAttached = Collections.synchronizedMap(new WeakHashMap<>());
        final Map<View, Boolean> invertedViews = Collections.synchronizedMap(new WeakHashMap<>());

        app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            private void applyWindow(Activity act) {
                if (act == null) return;
                try {
                    installCrashLogger(act, clonedPkg, ignoreCrashes);
                } catch (Throwable ignored) {
                }
                if (loc != null) {
                    try {
                        applyLocale(act, loc);
                    } catch (Throwable ignored) {
                    }
                }
                if (fontScale > 0f) {
                    try {
                        applyFontScale(act, fontScale);
                    } catch (Throwable ignored) {
                    }
                }
                Window w = null;
                try {
                    w = act.getWindow();
                } catch (Throwable ignored) {
                }
                if (w == null) return;
                try {
                    if ("allow".equals(shotMode)) {
                        w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
                    } else if ("block".equals(shotMode)) {
                        w.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                    }
                } catch (Throwable ignored) {
                }
                if (keepScreenOn) {
                    try {
                        w.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    } catch (Throwable ignored) {
                    }
                }
                if (statusBarColor != null || navBarColor != null) {
                    try {
                        applySystemBarColors(w, statusBarColor, navBarColor);
                    } catch (Throwable ignored) {
                    }
                }
                if (brightnessPct >= 1 && brightnessPct <= 100) {
                    try {
                        WindowManager.LayoutParams lp = w.getAttributes();
                        if (lp != null) {
                            lp.screenBrightness = Math.max(0.01f, Math.min(1.0f, brightnessPct / 100f));
                            w.setAttributes(lp);
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (immersiveMode) {
                    try {
                        if (Build.VERSION.SDK_INT >= 30) {
                            android.view.WindowInsetsController ctrl = w.getInsetsController();
                            if (ctrl != null) {
                                ctrl.hide(android.view.WindowInsets.Type.statusBars()
                                        | android.view.WindowInsets.Type.navigationBars());
                                ctrl.setSystemBarsBehavior(
                                        android.view.WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
                            }
                        } else if (w.getDecorView() != null) {
                            w.getDecorView().setSystemUiVisibility(
                                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                                            | View.SYSTEM_UI_FLAG_FULLSCREEN
                                            | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                                            | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                                            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                                            | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN);
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (confirmExit || minimizeOnBack) {
                    try {
                        installBackCallback(act, confirmExit, minimizeOnBack);
                    } catch (Throwable ignored) {
                    }
                }
                if (hasForceDark) {
                    try {
                        applyForceDarkMode(w.getDecorView(), forceDarkMode, invertedViews);
                    } catch (Throwable ignored) {
                    }
                }
                if (hasCutout) {
                    try {
                        applyCutoutMode(w, cutoutMode);
                    } catch (Throwable ignored) {
                    }
                }
                if (forceCopy) {
                    try {
                        View decor = w.getDecorView();
                        if (decor != null) {
                            sweepForceCopy(decor);
                            if (!Boolean.TRUE.equals(forceCopyAttached.get(w))) {
                                ViewTreeObserver vto = decor.getViewTreeObserver();
                                if (vto != null && vto.isAlive()) {
                                    final boolean[] pending = {false};
                                    final WeakReference<View> decorRef = new WeakReference<>(decor);
                                    vto.addOnGlobalLayoutListener(() -> {
                                        if (pending[0]) return;
                                        View dView = decorRef.get();
                                        if (dView == null) return;
                                        pending[0] = true;
                                        dView.postDelayed(() -> {
                                            pending[0] = false;
                                            View target = decorRef.get();
                                            if (target != null) sweepForceCopy(target);
                                        }, 80L);
                                    });
                                    forceCopyAttached.put(w, Boolean.TRUE);
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (incognitoKb && Build.VERSION.SDK_INT >= 26) {
                    try {
                        if (!Boolean.TRUE.equals(incognitoAttached.get(w))) {
                            View decor = w.getDecorView();
                            if (decor != null) {
                                ViewTreeObserver vto = decor.getViewTreeObserver();
                                if (vto != null && vto.isAlive()) {
                                    vto.addOnGlobalFocusChangeListener((oldFocus, newFocus) ->
                                            applyNoPersonalizedLearning(newFocus));
                                    incognitoAttached.put(w, Boolean.TRUE);
                                    applyNoPersonalizedLearning(decor.findFocus());
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }

            @Override
            public void onActivityCreated(Activity a, Bundle b) {
                try {
                    sLatestActivity = new WeakReference<>(a);
                    if (muteAudioStart && Build.VERSION.SDK_INT >= 23 && a != null
                            && sAudioMutedStart.compareAndSet(false, true)) {
                        try {
                            android.media.AudioManager am = (android.media.AudioManager)
                                    a.getSystemService(Context.AUDIO_SERVICE);
                            if (am != null) {
                                am.adjustStreamVolume(
                                        android.media.AudioManager.STREAM_MUSIC,
                                        android.media.AudioManager.ADJUST_MUTE,
                                        0);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    applyWindow(a);
                    if (hasTransitionAnim) {
                        applyTransitionAnim(a, transitionAnim);
                    }
                } catch (Throwable ignored) {
                }
            }

            @Override
            public void onActivityResumed(Activity a) {
                try {
                    sLatestActivity = new WeakReference<>(a);
                } catch (Throwable ignored) {
                }
                try {
                    applyWindow(a);
                } catch (Throwable ignored) {
                }
                if (expired && a != null && !a.isFinishing() && !a.isDestroyed() && !Boolean.TRUE.equals(expiredShown.get(a))) {
                    try {
                        expiredShown.put(a, Boolean.TRUE);
                        showExpiredDialog(a, expiryDate);
                        return;
                    } catch (Throwable ignored) {
                    }
                }
                if (hasWelcome && sWelcomeShown.compareAndSet(false, true)) {
                    try {
                        Toast.makeText(a, welcomeMsg, Toast.LENGTH_LONG).show();
                    } catch (Throwable ignored) {
                    }
                }
                try {
                    if (needsLock && !unlocked[0] && !gateShowing[0] && a != null && !a.isFinishing() && !a.isDestroyed()) {
                        gateShowing[0] = true;
                        if (decoyCalc && (hasPin || biometricLock)) {
                            showDecoyCalcGate(a, lockPinHash, biometricLock, unlocked, gateShowing);
                        } else if (biometricLock) {
                            showBiometricGate(a, clonedPkg, lockPinHash, lockPatternHash, lockOtpSecret, lockOtpEnabled, unlocked, gateShowing);
                        } else if (hasPin) {
                            showPinGate(a, lockPinHash, unlocked, gateShowing);
                        } else if (hasPattern) {
                            showPatternGate(a, lockPatternHash.trim(), unlocked, gateShowing);
                        } else if (hasOtp) {
                            showOtpGate(a, clonedPkg, lockOtpSecret, unlocked, gateShowing);
                        }
                    } else if (!muteNotifs && a != null && !a.isFinishing() && !a.isDestroyed() && (!needsLock || unlocked[0])) {
                        maybeRequestNotificationPermission(a, clonedPkg);
                    }
                } catch (Throwable ignored) {
                    gateShowing[0] = false;
                    if (needsLock && !unlocked[0] && a != null) {
                        try {
                            a.finishAffinity();
                        } catch (Throwable ignored2) {
                        }
                    }
                }
            }

            @Override
            public void onActivityStarted(Activity a) {
                try {
                    startedCount[0]++;
                } catch (Throwable ignored) {
                }
            }

            @Override
            public void onActivityPaused(Activity a) {
                if (hasTransitionAnim) {
                    applyTransitionAnim(a, transitionAnim);
                }
                if (muteNotifs) {
                    try {
                        Context appCtx = a.getApplicationContext() != null ? a.getApplicationContext() : a;
                        muteNotifications(appCtx);
                    } catch (Throwable ignored) {
                    }
                }
            }

            @Override
            public void onActivityStopped(Activity a) {
                try {
                    if (muteNotifs) {
                        try {
                            Context appCtx = a.getApplicationContext() != null ? a.getApplicationContext() : a;
                            muteNotifications(appCtx);
                        } catch (Throwable ignored) {
                        }
                    }
                    startedCount[0] = Math.max(0, startedCount[0] - 1);
                    if (startedCount[0] == 0 && !a.isChangingConfigurations()) {
                        unlocked[0] = false;
                        if (clearOnExit || hasDeleteOnExit || hasExitBroadcast) {
                            try {
                                Context appCtx = a.getApplicationContext() != null ? a.getApplicationContext() : a;
                                performExitCleanup(appCtx, clearOnExit, clonedPkg, deleteOnExitPaths, exitBroadcastAction);
                            } catch (Throwable ignored) {
                            }
                        }
                        if (forceCloseOnExit) {
                            try {
                                android.os.Process.killProcess(android.os.Process.myPid());
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }

            @Override
            public void onActivitySaveInstanceState(Activity a, Bundle b) {}

            @Override
            public void onActivityDestroyed(Activity a) {
                try {
                    expiredShown.remove(a);
                } catch (Throwable ignored) {
                }
            }
        });
    }

    private static String sha256Hex(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : digest) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    @SuppressWarnings("deprecation")
    private static PackageInfo getPackageInfoReal(Context ctx, String pkg, int flags, int userId) throws Exception {
        Object real = sRealPm;
        if (real != null) {
            try {
                Method m = real.getClass().getMethod("getPackageInfo", String.class, long.class, int.class);
                Object r = m.invoke(real, pkg, (long) flags, userId);
                if (r instanceof PackageInfo) return (PackageInfo) r;
            } catch (NoSuchMethodException ignored) {
            } catch (Throwable ignored) {
            }
            try {
                Method m = real.getClass().getMethod("getPackageInfo", String.class, int.class, int.class);
                Object r = m.invoke(real, pkg, flags, userId);
                if (r instanceof PackageInfo) return (PackageInfo) r;
            } catch (Throwable ignored) {
            }
        }
        return ctx.getPackageManager().getPackageInfo(pkg, flags);
    }

    private static boolean anyCertMatches(Signature[] sigs, byte[] expectedBytes) {
        if (sigs == null || sigs.length == 0) return false;
        boolean found = false;
        for (Signature sig : sigs) {
            if (sig == null) continue;
            try {
                byte[] actual = sha256Hex(sig.toByteArray()).getBytes(StandardCharsets.UTF_8);
                found |= MessageDigest.isEqual(actual, expectedBytes);
            } catch (Throwable ignored) {
            }
        }
        return found;
    }

    @SuppressWarnings("deprecation")
    private static void verifyDataCaller(Context ctx) {
        int callingUid = Binder.getCallingUid();
        if (callingUid == android.os.Process.myUid()) return;
        String expected = sManagerCert;
        if (expected == null || expected.isEmpty()) {
            throw new SecurityException("Unauthorized data transfer caller");
        }
        try {
            PackageManager pm = ctx.getPackageManager();
            String[] pkgs = pm.getPackagesForUid(callingUid);
            boolean ownsManager = false;
            if (pkgs != null) {
                for (String p : pkgs) {
                    if (MANAGER_PKG.equals(p)) {
                        ownsManager = true;
                        break;
                    }
                }
            }
            if (!ownsManager) throw new SecurityException("Unauthorized data transfer caller");
            int flags = Build.VERSION.SDK_INT >= 28
                    ? PackageManager.GET_SIGNING_CERTIFICATES
                    : PackageManager.GET_SIGNATURES;
            PackageInfo pi = getPackageInfoReal(ctx, MANAGER_PKG, flags, callingUid / 100000);
            byte[] expectedBytes = expected.toLowerCase(Locale.US).getBytes(StandardCharsets.UTF_8);
            boolean matched = false;
            if (Build.VERSION.SDK_INT >= 28 && pi != null && pi.signingInfo != null) {
                matched |= anyCertMatches(pi.signingInfo.getApkContentsSigners(), expectedBytes);
                matched |= anyCertMatches(pi.signingInfo.getSigningCertificateHistory(), expectedBytes);
            } else if (pi != null) {
                matched |= anyCertMatches(pi.signatures, expectedBytes);
            }
            if (!matched) {
                throw new SecurityException("Unauthorized data transfer caller");
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable t) {
            throw new SecurityException("Unauthorized data transfer caller", t);
        }
    }

    private static final Pattern PKG_NAME_PAT = Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$");

    private static boolean isKnownRootPrefixSeg(String seg) {
        return "shared_prefs".equals(seg) || "databases".equals(seg) || "files".equals(seg)
                || "no_backup".equals(seg) || "datastore".equals(seg) || "mmkv".equals(seg)
                || "__de".equals(seg) || "__ext".equals(seg) || "__media".equals(seg)
                || isExcludedTop(seg) || seg.startsWith("app_");
    }

    private static boolean isExcludedTop(String seg) {
        return "cache".equals(seg) || "code_cache".equals(seg) || "lib".equals(seg) || "oat".equals(seg);
    }

    private static String joinFrom(String[] parts, int start) {
        StringBuilder rel = new StringBuilder();
        for (int j = start; j < parts.length; j++) {
            if (rel.length() > 0) rel.append('/');
            rel.append(parts[j]);
        }
        return rel.toString();
    }

    private static File getDeDataDir(Context ctx) {
        if (Build.VERSION.SDK_INT < 24) return null;
        try {
            Context deCtx = ctx.createDeviceProtectedStorageContext();
            if (deCtx == null || deCtx.getApplicationInfo() == null) return null;
            String p = deCtx.getApplicationInfo().dataDir;
            return (p != null && !p.isEmpty()) ? new File(p) : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static File getExtDataDir(Context ctx) {
        try {
            File ef = ctx.getExternalFilesDir(null);
            return ef != null ? ef.getParentFile() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static File getExtMediaDir(Context ctx) {
        try {
            File[] md = ctx.getExternalMediaDirs();
            return (md != null && md.length > 0) ? md[0] : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String sanitizeEntryPath(String raw) throws IOException {
        if (raw == null || raw.isEmpty()) throw new IOException("Empty entry path");
        if (raw.indexOf('\0') >= 0) throw new IOException("NUL byte rejected: " + raw);
        String norm = raw.replace('\\', '/');
        if (norm.startsWith("/") || (norm.length() >= 2 && norm.charAt(1) == ':')) {
            throw new IOException("Absolute entry path rejected: " + raw);
        }
        String[] parts = norm.split("/");
        StringBuilder sb = new StringBuilder(norm.length());
        for (String p : parts) {
            if (p.isEmpty() || ".".equals(p)) continue;
            if ("..".equals(p)) throw new IOException("Path traversal rejected: " + raw);
            if (sb.length() > 0) sb.append('/');
            sb.append(p);
        }
        return sb.toString();
    }

    private static String[] stripDataPrefix(String cleanPath) {
        String[] parts = cleanPath.split("/");
        if (parts.length == 0 || cleanPath.isEmpty()) return new String[]{null, null};
        String p0 = parts[0];

        if ("__ext".equals(p0) || "__de".equals(p0) || "__media".equals(p0)) {
            if (parts.length < 2 || isExcludedTop(parts[1])) return new String[]{null, null};
            return new String[]{null, cleanPath};
        }
        for (int i = 0; i + 2 < parts.length; i++) {
            if ("Android".equals(parts[i]) && ("data".equals(parts[i + 1]) || "media".equals(parts[i + 1]))) {
                String mount = "data".equals(parts[i + 1]) ? "__ext" : "__media";
                String detectedPkg = parts[i + 2];
                if (i + 3 >= parts.length || isExcludedTop(parts[i + 3])) return new String[]{detectedPkg, null};
                return new String[]{detectedPkg, mount + "/" + joinFrom(parts, i + 3)};
            }
        }
        if (parts.length >= 4 && "data".equals(p0) && "user_de".equals(parts[1]) && parts[2].matches("\\d+")) {
            String detectedPkg = parts[3];
            if (parts.length == 4 || isExcludedTop(parts[4])) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, "__de/" + joinFrom(parts, 4)};
        }
        if (parts.length >= 3 && "data".equals(p0) && "data".equals(parts[1])) {
            String detectedPkg = parts[2];
            if (parts.length == 3 || isExcludedTop(parts[3])) return new String[]{detectedPkg, null};
            String relStr = joinFrom(parts, 3);
            if (relStr.equals("no_backup/" + SEED_MARKER) || relStr.equals("no_backup/" + SEED_LOCK_FILE)) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, relStr};
        }
        if (parts.length >= 4 && "data".equals(p0) && "user".equals(parts[1]) && parts[2].matches("\\d+")) {
            String detectedPkg = parts[3];
            if (parts.length == 4 || isExcludedTop(parts[4])) return new String[]{detectedPkg, null};
            String relStr = joinFrom(parts, 4);
            if (relStr.equals("no_backup/" + SEED_MARKER) || relStr.equals("no_backup/" + SEED_LOCK_FILE)) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, relStr};
        }
        if (parts.length >= 2 && PKG_NAME_PAT.matcher(p0).matches() && isKnownRootPrefixSeg(parts[1])) {
            if (isExcludedTop(parts[1])) return new String[]{p0, null};
            String relStr = joinFrom(parts, 1);
            if (relStr.equals("no_backup/" + SEED_MARKER) || relStr.equals("no_backup/" + SEED_LOCK_FILE)) return new String[]{p0, null};
            return new String[]{p0, relStr};
        }
        if (isExcludedTop(p0) || cleanPath.equals("no_backup/" + SEED_MARKER) || cleanPath.equals("no_backup/" + SEED_LOCK_FILE)) return new String[]{null, null};
        return new String[]{null, cleanPath};
    }

    private static byte[] readAllLimited(InputStream in, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        long total = 0L;
        int r;
        while ((r = in.read(buf)) > 0) {
            total += r;
            if (total > maxBytes) {
                throw new IOException("Archive entry exceeds maximum allowed size: " + maxBytes);
            }
            out.write(buf, 0, r);
        }
        return out.toByteArray();
    }

    private static boolean isSharedPrefXml(String rel) {
        String low = rel.toLowerCase(Locale.US);
        return (rel.startsWith("shared_prefs/") || rel.startsWith("__de/shared_prefs/"))
                && low.endsWith(".xml");
    }

    private static String rebasePrefName(String rel, List<String> srcPkgs, String dstPkg) {
        if (!isSharedPrefXml(rel)) return rel;
        String dirPrefix = rel.startsWith("__de/shared_prefs/") ? "__de/shared_prefs/" : "shared_prefs/";
        String fname = rel.substring(dirPrefix.length());
        for (String src : srcPkgs) {
            if (fname.startsWith(src + "_")) return dirPrefix + dstPkg + fname.substring(src.length());
            if (fname.equals(src + ".xml")) return dirPrefix + dstPkg + ".xml";
        }
        return rel;
    }

    private static String rebasePrefText(String text, List<String> srcPkgs, String dstPkg) {
        String cur = text;
        for (String src : srcPkgs) {
            Pattern pat = Pattern.compile("(?<![A-Za-z0-9_])" + Pattern.quote(src) + "(?=[._:/\"'<>\\s;]|$)");
            Matcher m = pat.matcher(cur);
            StringBuffer sb = new StringBuffer(cur.length());
            boolean changed = false;
            while (m.find()) {
                m.appendReplacement(sb, Matcher.quoteReplacement(dstPkg));
                changed = true;
            }
            if (changed) {
                m.appendTail(sb);
                cur = sb.toString();
            }
        }
        return cur;
    }

    private static void deleteRecursive(File f, boolean keepRoot) {
        if (f == null) return;
        boolean symlink = false;
        try {
            symlink = java.nio.file.Files.isSymbolicLink(f.toPath());
        } catch (Throwable ignored) {
        }
        if (!symlink && !f.exists()) return;
        if (!symlink && f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) {
                for (File k : kids) {
                    deleteRecursive(k, false);
                }
            }
        }
        if (!keepRoot) f.delete();
    }

    private static void clearNonExcludedChildren(File root, boolean preserveSeedMarker) {
        if (root == null || !root.exists()) return;
        File[] kids = root.listFiles();
        if (kids == null) return;
        for (File k : kids) {
            String n = k.getName();
            if (isExcludedTop(n)) continue;
            if (preserveSeedMarker && "no_backup".equals(n) && k.isDirectory()) {
                File[] nbKids = k.listFiles();
                if (nbKids != null) {
                    for (File nk : nbKids) {
                        if (SEED_MARKER.equals(nk.getName()) || SEED_LOCK_FILE.equals(nk.getName())) continue;
                        deleteRecursive(nk, false);
                    }
                }
            } else {
                deleteRecursive(k, false);
            }
        }
    }

    private static boolean hasZipMagic(File f) throws IOException {
        if (!f.isFile() || f.length() < 4) return false;
        byte[] hdr = new byte[4];
        try (FileInputStream fis = new FileInputStream(f)) {
            return fis.read(hdr) == 4 && hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 0x03 && hdr[3] == 0x04;
        }
    }

    private static void extractDataZip(File zipFile, Context ctx, String clonedPkg, String origPkg) throws IOException {
        if (!hasZipMagic(zipFile)) throw new IOException("Invalid ZIP archive");
        File dataDir = new File(ctx.getApplicationInfo().dataDir);
        File deDir = getDeDataDir(ctx);
        File extDir = getExtDataDir(ctx);
        File mediaDir = getExtMediaDir(ctx);
        try (ZipFile zf = new ZipFile(zipFile)) {
            String metaPkg = null, metaOrig = null, detectedPkg = null;
            List<ZipEntry> entries = new ArrayList<>();
            List<String> rels = new ArrayList<>();
            boolean hasDe = false, hasExt = false, hasMedia = false;
            int entryCount = 0;
            Enumeration<? extends ZipEntry> it = zf.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                entryCount++;
                if (entryCount > MAX_ARCHIVE_ENTRIES) {
                    throw new IOException("Archive exceeds max entry count: " + MAX_ARCHIVE_ENTRIES);
                }
                String clean = sanitizeEntryPath(e.getName());
                if (e.isDirectory() || clean.isEmpty()) continue;
                if (META_NAME.equals(clean)) {
                    if (e.getSize() > MAX_XML_ENTRY_BYTES) {
                        throw new IOException("Metadata entry exceeds maximum allowed size");
                    }
                    try (InputStream in = zf.getInputStream(e)) {
                        String props = new String(readAllLimited(in, MAX_XML_ENTRY_BYTES), StandardCharsets.UTF_8);
                        for (String ln : props.split("\\r?\\n")) {
                            if (ln.startsWith("package=")) metaPkg = ln.substring(8).trim();
                            else if (ln.startsWith("original=")) metaOrig = ln.substring(9).trim();
                        }
                    }
                    continue;
                }
                String[] st = stripDataPrefix(clean);
                if (st[0] != null && detectedPkg == null && !st[0].isEmpty()) detectedPkg = st[0];
                if (st[1] != null) {
                    entries.add(e);
                    rels.add(st[1]);
                    if (st[1].startsWith("__de/")) hasDe = true;
                    else if (st[1].startsWith("__ext/")) hasExt = true;
                    else if (st[1].startsWith("__media/")) hasMedia = true;
                }
            }

            Set<String> srcSet = new LinkedHashSet<>();
            for (String cand : new String[]{detectedPkg, metaPkg, metaOrig, origPkg}) {
                if (cand != null && !cand.isEmpty() && !cand.equals(clonedPkg)) srcSet.add(cand);
            }
            List<String> srcPkgs = new ArrayList<>(srcSet);
            Collections.sort(srcPkgs, (a, b) -> Integer.compare(b.length(), a.length()));

            clearNonExcludedChildren(dataDir, true);
            if (hasDe && deDir != null) clearNonExcludedChildren(deDir, false);
            if (hasExt && extDir != null) clearNonExcludedChildren(extDir, false);
            if (hasMedia && mediaDir != null) clearNonExcludedChildren(mediaDir, false);

            byte[] buf = new byte[65536];
            long totalExtracted = 0L;
            Set<String> emitted = new LinkedHashSet<>();
            for (int i = 0; i < entries.size(); i++) {
                ZipEntry e = entries.get(i);
                String outRel = rebasePrefName(rels.get(i), srcPkgs, clonedPkg);
                if (!emitted.add(outRel)) continue;
                File targetRoot = dataDir;
                String subRel = outRel;
                if (outRel.startsWith("__de/")) {
                    if (deDir == null) continue;
                    targetRoot = deDir;
                    subRel = outRel.substring(5);
                } else if (outRel.startsWith("__ext/")) {
                    if (extDir == null) continue;
                    targetRoot = extDir;
                    subRel = outRel.substring(6);
                } else if (outRel.startsWith("__media/")) {
                    if (mediaDir == null) continue;
                    targetRoot = mediaDir;
                    subRel = outRel.substring(8);
                }
                if (subRel.isEmpty()) continue;
                if (!targetRoot.exists()) targetRoot.mkdirs();
                String rootPrefix = targetRoot.getCanonicalPath() + File.separator;
                File dest = new File(targetRoot, subRel);
                String destCanon = dest.getCanonicalPath();
                if (!destCanon.startsWith(rootPrefix)) throw new IOException("Path escape rejected: " + outRel);
                File parent = dest.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                try (InputStream in = zf.getInputStream(e); FileOutputStream fos = new FileOutputStream(dest)) {
                    if (!srcPkgs.isEmpty() && isSharedPrefXml(outRel) && metaPkg == null) {
                        if (e.getSize() > MAX_XML_ENTRY_BYTES) {
                            throw new IOException("XML entry exceeds maximum allowed size: " + outRel);
                        }
                        // Un-normalized archive: rebase shared_prefs XML text here too.
                        String text = rebasePrefText(
                                new String(readAllLimited(in, MAX_XML_ENTRY_BYTES), StandardCharsets.UTF_8),
                                srcPkgs, clonedPkg);
                        byte[] outBytes = text.getBytes(StandardCharsets.UTF_8);
                        if (outBytes.length > MAX_TOTAL_EXTRACT_BYTES - totalExtracted) {
                            throw new IOException("Archive exceeds max uncompressed size");
                        }
                        totalExtracted += outBytes.length;
                        fos.write(outBytes);
                    } else {
                        int r;
                        while ((r = in.read(buf)) > 0) {
                            if (r > MAX_TOTAL_EXTRACT_BYTES - totalExtracted) {
                                throw new IOException("Archive exceeds max uncompressed size");
                            }
                            totalExtracted += r;
                            fos.write(buf, 0, r);
                        }
                    }
                }
            }
        }
    }

    private static void unpackSeedIfNeeded(Context ctx, String clonedPkg, String origPkg, boolean forceEveryStart) {
        if (!isUserUnlocked(ctx)) return;
        synchronized (SEED_LOCK) {
            try {
                File noBackup = ctx.getNoBackupFilesDir();
                if (noBackup == null) return;
                if (!noBackup.exists()) noBackup.mkdirs();
                File marker = new File(noBackup, SEED_MARKER);
                boolean forceNow = forceEveryStart && !sSeedForceRestored.get();
                if (!forceNow && marker.exists()) return;
                File lockFile = new File(noBackup, SEED_LOCK_FILE);
                try (RandomAccessFile raf = new RandomAccessFile(lockFile, "rw");
                     FileChannel ch = raf.getChannel();
                     FileLock lock = ch.lock()) {
                    forceNow = forceEveryStart && !sSeedForceRestored.get();
                    if (!forceNow && marker.exists()) return;
                    InputStream assetIn;
                    try {
                        assetIn = ctx.getAssets().open(SEED_ASSET);
                    } catch (FileNotFoundException e) {
                        return;
                    }
                    File tmp = new File(ctx.getCacheDir(),
                            "openappcc_seed_tmp_" + android.os.Process.myPid() + "_" + System.nanoTime() + ".zip");
                    try {
                        try (InputStream in = assetIn; FileOutputStream fos = new FileOutputStream(tmp)) {
                            byte[] buf = new byte[65536];
                            int r;
                            while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                        }
                        extractDataZip(tmp, ctx, clonedPkg, origPkg);
                        if (forceEveryStart) {
                            sSeedForceRestored.set(true);
                        }
                        if (!noBackup.exists()) noBackup.mkdirs();
                        File markerTmp = new File(noBackup,
                                SEED_MARKER + ".tmp." + android.os.Process.myPid() + "." + System.nanoTime());
                        try {
                            try (FileOutputStream fos = new FileOutputStream(markerTmp)) {
                                fos.write('1');
                                try {
                                    fos.getFD().sync();
                                } catch (Throwable ignored) {
                                }
                            }
                            if (!markerTmp.renameTo(marker) && !marker.exists()) {
                                try (FileOutputStream fos = new FileOutputStream(marker)) {
                                    fos.write('1');
                                }
                            }
                        } finally {
                            if (markerTmp.exists()) markerTmp.delete();
                        }
                    } finally {
                        tmp.delete();
                    }
                } catch (OverlappingFileLockException ignored) {
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void addRootToZip(File root, String mountPrefix, ZipOutputStream zos, Set<String> seen, byte[] buf) throws IOException {
        if (root == null || !root.exists()) return;
        File[] kids = root.listFiles();
        if (kids == null) return;
        for (File k : kids) {
            String n = k.getName();
            if (isExcludedTop(n)) continue;
            try {
                if (java.nio.file.Files.isSymbolicLink(k.toPath())) continue;
            } catch (Throwable ignored) {
            }
            String rel = (mountPrefix == null || mountPrefix.isEmpty()) ? n : (mountPrefix + "/" + n);
            if (rel.equals("no_backup/" + SEED_MARKER) || rel.equals("no_backup/" + SEED_LOCK_FILE)) continue;
            if (k.isDirectory()) {
                addDirToZip(k, rel, zos, seen, buf);
            } else if (k.isFile()) {
                addFileToZip(k, rel, zos, seen, buf);
            }
        }
    }

    private static void addDirToZip(File dir, String prefix, ZipOutputStream zos, Set<String> seen, byte[] buf) throws IOException {
        File[] kids = dir.listFiles();
        if (kids == null) return;
        for (File k : kids) {
            try {
                if (java.nio.file.Files.isSymbolicLink(k.toPath())) continue;
            } catch (Throwable ignored) {
            }
            String rel = prefix + "/" + k.getName();
            if (rel.equals("no_backup/" + SEED_MARKER) || rel.equals("no_backup/" + SEED_LOCK_FILE)) continue;
            if (k.isDirectory()) {
                addDirToZip(k, rel, zos, seen, buf);
            } else if (k.isFile()) {
                addFileToZip(k, rel, zos, seen, buf);
            }
        }
    }

    private static void addFileToZip(File file, String rel, ZipOutputStream zos, Set<String> seen, byte[] buf) throws IOException {
        if (seen.contains(rel)) return;
        FileInputStream fis;
        try {
            fis = new FileInputStream(file);
        } catch (IOException ignored) {
            return;
        }
        try (FileInputStream in = fis) {
            if (!seen.add(rel)) return;
            zos.putNextEntry(new ZipEntry(rel));
            try {
                int r;
                while ((r = in.read(buf)) > 0) zos.write(buf, 0, r);
            } catch (IOException ignored) {
            }
            zos.closeEntry();
        }
    }

    private static final class LimitedJson {
        private final StringBuilder sb = new StringBuilder(4096);
        private final int maxBytes;
        private int usedBytes;
        private boolean truncated;

        LimitedJson(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        private static int utf8Len(String s) {
            int n = 0;
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c < 0x80) n += 1;
                else if (c < 0x800) n += 2;
                else if (Character.isHighSurrogate(c) && i + 1 < s.length()
                        && Character.isLowSurrogate(s.charAt(i + 1))) {
                    n += 4;
                    i++;
                } else {
                    n += 3;
                }
            }
            return n;
        }

        boolean appendRaw(String s) {
            if (truncated) return false;
            int len = utf8Len(s);
            if (usedBytes + len > maxBytes - 128) {
                truncated = true;
                return false;
            }
            sb.append(s);
            usedBytes += len;
            return true;
        }

        private static String escapeJson(String s) {
            if (s == null) return "null";
            StringBuilder out = new StringBuilder(s.length() + 4);
            out.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': out.append("\\\""); break;
                    case '\\': out.append("\\\\"); break;
                    case '\b': out.append("\\b"); break;
                    case '\f': out.append("\\f"); break;
                    case '\n': out.append("\\n"); break;
                    case '\r': out.append("\\r"); break;
                    case '\t': out.append("\\t"); break;
                    default:
                        if (c < 0x20) {
                            out.append(String.format(Locale.US, "\\u%04x", (int) c));
                        } else {
                            out.append(c);
                        }
                        break;
                }
            }
            out.append('"');
            return out.toString();
        }

        boolean appendStr(String s) {
            return appendRaw(escapeJson(s));
        }

        void markTruncated() {
            truncated = true;
        }

        boolean isTruncated() {
            return truncated;
        }

        int mark() {
            return sb.length();
        }

        int markBytes() {
            return usedBytes;
        }

        void rollback(int charPos, int bytePos) {
            sb.setLength(charPos);
            usedBytes = bytePos;
        }

        byte[] finish(String closing) {
            sb.append(closing);
            byte[] out = sb.toString().getBytes(StandardCharsets.UTF_8);
            if (out.length > maxBytes) {
                return "{\"truncated\":true,\"error\":\"size_cap\"}".getBytes(StandardCharsets.UTF_8);
            }
            return out;
        }
    }

    private static String truncatePreview(String s) {
        if (s == null) return "";
        return s.length() > MAX_PREFS_VALUE_CHARS ? (s.substring(0, MAX_PREFS_VALUE_CHARS) + "...") : s;
    }

    private static boolean isSymlinkQuiet(File f) {
        try {
            return java.nio.file.Files.isSymbolicLink(f.toPath());
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String parseSharedPrefXmlJson(File xmlFile, LimitedJson json) {
        if (xmlFile.length() > MAX_PREFS_JSON_BYTES) {
            return "file_too_large";
        }
        FileInputStream fis = null;
        try {
            org.xmlpull.v1.XmlPullParser xp = org.xmlpull.v1.XmlPullParserFactory.newInstance().newPullParser();
            try {
                xp.setFeature("http://xmlpull.org/v1/doc/features.html#process-docdecl", false);
            } catch (Throwable ignored) {
            }
            fis = new FileInputStream(xmlFile);
            xp.setInput(fis, "UTF-8");
            int ev = xp.getEventType();
            String curTag = null;
            String curName = null;
            StringBuilder curText = null;
            int entries = 0;
            boolean firstEntry = true;
            while (ev != org.xmlpull.v1.XmlPullParser.END_DOCUMENT && !json.isTruncated()) {
                if (ev == org.xmlpull.v1.XmlPullParser.DOCDECL) {
                    return "doctype_rejected";
                }
                if (ev == org.xmlpull.v1.XmlPullParser.START_TAG) {
                    String tag = xp.getName();
                    if ("string".equals(tag) || "int".equals(tag) || "long".equals(tag)
                            || "float".equals(tag) || "boolean".equals(tag) || "set".equals(tag)) {
                        curTag = tag;
                        curName = xp.getAttributeValue(null, "name");
                        if ("int".equals(tag) || "long".equals(tag) || "float".equals(tag) || "boolean".equals(tag)) {
                            String val = xp.getAttributeValue(null, "value");
                            if (curName != null && entries < MAX_PREFS_ENTRIES_PER_FILE) {
                                int cm = json.mark(), bm = json.markBytes();
                                boolean ok = (firstEntry || json.appendRaw(","))
                                        && json.appendRaw("{\"k\":") && json.appendStr(curName)
                                        && json.appendRaw(",\"t\":") && json.appendStr(tag)
                                        && json.appendRaw(",\"v\":") && json.appendStr(truncatePreview(val))
                                        && json.appendRaw("}");
                                if (!ok) {
                                    json.rollback(cm, bm);
                                    break;
                                }
                                firstEntry = false;
                                entries++;
                            } else if (entries >= MAX_PREFS_ENTRIES_PER_FILE) {
                                json.markTruncated();
                                break;
                            }
                            curTag = null;
                            curName = null;
                        } else {
                            curText = new StringBuilder();
                        }
                    } else if ("string".equals(curTag) && curText == null) {
                        curText = new StringBuilder();
                    }
                } else if (ev == org.xmlpull.v1.XmlPullParser.TEXT && curText != null && curText.length() <= MAX_PREFS_VALUE_CHARS) {
                    String t = xp.getText();
                    if (t != null) curText.append(t);
                } else if (ev == org.xmlpull.v1.XmlPullParser.ENTITY_REF && curText != null && curText.length() <= MAX_PREFS_VALUE_CHARS) {
                    String en = xp.getName();
                    if ("amp".equals(en)) curText.append('&');
                    else if ("lt".equals(en)) curText.append('<');
                    else if ("gt".equals(en)) curText.append('>');
                    else if ("apos".equals(en)) curText.append('\'');
                    else if ("quot".equals(en)) curText.append('"');
                } else if (ev == org.xmlpull.v1.XmlPullParser.END_TAG) {
                    String tag = xp.getName();
                    if (curTag != null && curTag.equals(tag)) {
                        if (curName != null && entries < MAX_PREFS_ENTRIES_PER_FILE) {
                            String val = curText != null ? truncatePreview(curText.toString()) : "";
                            int cm = json.mark(), bm = json.markBytes();
                            boolean ok = (firstEntry || json.appendRaw(","))
                                    && json.appendRaw("{\"k\":") && json.appendStr(curName)
                                    && json.appendRaw(",\"t\":") && json.appendStr(curTag)
                                    && json.appendRaw(",\"v\":") && json.appendStr(val)
                                    && json.appendRaw("}");
                            if (!ok) {
                                json.rollback(cm, bm);
                                break;
                            }
                            firstEntry = false;
                            entries++;
                        } else if (entries >= MAX_PREFS_ENTRIES_PER_FILE) {
                            json.markTruncated();
                            break;
                        }
                        curTag = null;
                        curName = null;
                        curText = null;
                    } else if ("set".equals(curTag) && curText != null && "string".equals(tag)) {
                        if (curText.length() > 0 && curText.length() <= MAX_PREFS_VALUE_CHARS) {
                            curText.append(';');
                        }
                    }
                }
                ev = xp.nextToken();
            }
            return null;
        } catch (Throwable t) {
            return t.getClass().getSimpleName();
        } finally {
            if (fis != null) {
                try {
                    fis.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static byte[] buildPrefsSummaryJson(File dataDir) {
        LimitedJson json = new LimitedJson(MAX_PREFS_JSON_BYTES);
        json.appendRaw("{\"shared_prefs\":[");
        File prefsDir = new File(dataDir, "shared_prefs");
        if (prefsDir.isDirectory() && !isSymlinkQuiet(prefsDir)) {
            File[] files = prefsDir.listFiles();
            if (files != null) {
                Arrays.sort(files, Comparator.comparing(File::getName));
                int count = 0;
                boolean first = true;
                for (File f : files) {
                    if (json.isTruncated()) break;
                    if (!f.isFile() || isSymlinkQuiet(f) || !f.getName().toLowerCase(Locale.US).endsWith(".xml")) continue;
                    if (count >= MAX_PREFS_FILES) {
                        json.markTruncated();
                        break;
                    }
                    int cm = json.mark(), bm = json.markBytes();
                    if (!(first || json.appendRaw(","))
                            || !json.appendRaw("{\"file\":") || !json.appendStr(f.getName())
                            || !json.appendRaw(",\"size\":" + f.length() + ",\"entries\":[")) {
                        json.rollback(cm, bm);
                        break;
                    }
                    String err = parseSharedPrefXmlJson(f, json);
                    if (!json.appendRaw("]")) {
                        json.rollback(cm, bm);
                        break;
                    }
                    if (err != null) {
                        int em = json.mark(), ebm = json.markBytes();
                        if (!json.appendRaw(",\"error\":") || !json.appendStr(err)) {
                            json.rollback(em, ebm);
                        }
                    }
                    if (!json.appendRaw("}")) {
                        json.rollback(cm, bm);
                        break;
                    }
                    first = false;
                    count++;
                }
            }
        }
        if (!json.isTruncated()) {
            json.appendRaw("],\"databases\":[");
        } else {
            return json.finish("],\"databases\":[],\"truncated\":true}");
        }
        File dbDir = new File(dataDir, "databases");
        if (!json.isTruncated() && dbDir.isDirectory() && !isSymlinkQuiet(dbDir)) {
            File[] files = dbDir.listFiles();
            if (files != null) {
                Arrays.sort(files, Comparator.comparing(File::getName));
                int count = 0;
                boolean first = true;
                for (File f : files) {
                    if (json.isTruncated()) break;
                    if (!f.isFile() || isSymlinkQuiet(f) || !f.getName().toLowerCase(Locale.US).endsWith(".db")) continue;
                    if (count >= MAX_DB_FILES) {
                        json.markTruncated();
                        break;
                    }
                    int cm = json.mark(), bm = json.markBytes();
                    if (!(first || json.appendRaw(","))
                            || !json.appendRaw("{\"file\":") || !json.appendStr(f.getName())
                            || !json.appendRaw(",\"size\":" + f.length() + ",\"tables\":[")) {
                        json.rollback(cm, bm);
                        break;
                    }
                    String dbErr = null;
                    android.database.sqlite.SQLiteDatabase db = null;
                    Cursor tc = null;
                    try {
                        db = android.database.sqlite.SQLiteDatabase.openDatabase(
                                f.getAbsolutePath(),
                                null,
                                android.database.sqlite.SQLiteDatabase.OPEN_READONLY
                                        | android.database.sqlite.SQLiteDatabase.NO_LOCALIZED_COLLATORS);
                        tc = db.rawQuery("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name", null);
                        int tCount = 0;
                        boolean firstTbl = true;
                        while (tc != null && tc.moveToNext() && !json.isTruncated()) {
                            if (tCount >= MAX_DB_TABLES_PER_FILE) {
                                json.markTruncated();
                                break;
                            }
                            String tbl = tc.getString(0);
                            if (tbl == null) continue;
                            long rows = -1L;
                            Cursor rc = null;
                            try {
                                String quoted = "\"" + tbl.replace("\"", "\"\"") + "\"";
                                rc = db.rawQuery("SELECT COUNT(*) FROM " + quoted, null);
                                if (rc != null && rc.moveToFirst()) rows = rc.getLong(0);
                            } catch (Throwable ignored) {
                            } finally {
                                if (rc != null) {
                                    try {
                                        rc.close();
                                    } catch (Throwable ignored) {
                                    }
                                }
                            }
                            int tm = json.mark(), tbm = json.markBytes();
                            boolean ok = (firstTbl || json.appendRaw(","))
                                    && json.appendRaw("{\"name\":") && json.appendStr(tbl)
                                    && json.appendRaw(",\"rows\":" + rows + "}");
                            if (!ok) {
                                json.rollback(tm, tbm);
                                break;
                            }
                            firstTbl = false;
                            tCount++;
                        }
                    } catch (Throwable t) {
                        dbErr = t.getClass().getSimpleName();
                    } finally {
                        if (tc != null) {
                            try {
                                tc.close();
                            } catch (Throwable ignored) {
                            }
                        }
                        if (db != null) {
                            try {
                                db.close();
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                    if (!json.appendRaw("]")) {
                        json.rollback(cm, bm);
                        break;
                    }
                    if (dbErr != null) {
                        int em = json.mark(), ebm = json.markBytes();
                        if (!json.appendRaw(",\"error\":") || !json.appendStr(dbErr)) {
                            json.rollback(em, ebm);
                        }
                    }
                    if (!json.appendRaw("}")) {
                        json.rollback(cm, bm);
                        break;
                    }
                    first = false;
                    count++;
                }
            }
        }
        return json.finish(json.isTruncated() ? "],\"truncated\":true}" : "]}");
    }

    static byte[] buildCapabilitiesJson(Context ctx, String clonedPkg, String origPkg) {
        LimitedJson json = new LimitedJson(4096);
        boolean unlocked = false;
        if (ctx != null) {
            try {
                unlocked = isUserUnlocked(ctx);
            } catch (Throwable ignored) {
            }
        }
        json.appendRaw("{\"protocol\":" + IPC_PROTOCOL_VERSION + ",\"pkg\":");
        json.appendStr(clonedPkg != null ? clonedPkg : "");
        json.appendRaw(",\"origPkg\":");
        json.appendStr(origPkg != null ? origPkg : "");
        json.appendRaw(",\"endpoints\":[\"/capabilities\",\"/crash\",\"/export\",\"/import\",\"/logcat\",\"/otp\",\"/prefs\"]");
        json.appendRaw(",\"prefsInspector\":" + (sPrefsInspectorEnabled ? "true" : "false"));
        json.appendRaw(",\"otpProvisioned\":" + ((ctx != null && hasCloneOtpVault(ctx)) ? "true" : "false"));
        json.appendRaw(",\"userUnlocked\":" + (unlocked ? "true" : "false"));
        return json.finish("}");
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        Context ctx = getContext();
        if (ctx == null) throw new FileNotFoundException("No context");
        verifyDataCaller(ctx);
        String path = uri != null ? uri.getPath() : null;
        final String clonedPkg = sClonedPkg != null ? sClonedPkg : ctx.getPackageName();
        final String origPkg = sOrigPkg != null ? sOrigPkg : clonedPkg;
        final File dataDir = new File(ctx.getApplicationInfo().dataDir);

        try {
            if ("/capabilities".equals(path) && "r".equals(mode)) {
                final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                new Thread(() -> {
                    try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                        os.write(buildCapabilitiesJson(ctx, clonedPkg, origPkg));
                    } catch (Throwable t) {
                        Log.e("openappcc.data", "capabilities read failed", t);
                        try {
                            pipe[1].closeWithError(t.getMessage() != null ? t.getMessage() : "capabilities failed");
                        } catch (Throwable ignored2) {
                        }
                    }
                }, "openappcc-caps").start();
                return pipe[0];
            } else if ("/crash".equals(path) && "r".equals(mode)) {
                File dir = resolveCrashDir(ctx);
                if (dir == null) throw new FileNotFoundException("Crash log dir unavailable");
                File crash = new File(dir, "openappcc_crash.txt");
                if (!crash.exists() || !crash.isFile()) throw new FileNotFoundException("No crash log recorded");
                return ParcelFileDescriptor.open(crash, ParcelFileDescriptor.MODE_READ_ONLY);
            } else if ("/prefs".equals(path) && "r".equals(mode)) {
                if (!sPrefsInspectorEnabled) {
                    throw new SecurityException("Prefs inspector disabled");
                }
                if (!isUserUnlocked(ctx)) {
                    throw new FileNotFoundException("Credential-encrypted storage locked");
                }
                final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                new Thread(() -> {
                    try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                        os.write(buildPrefsSummaryJson(dataDir));
                    } catch (Throwable t) {
                        Log.e("openappcc.data", "prefs inspect failed", t);
                        try {
                            pipe[1].closeWithError(t.getMessage() != null ? t.getMessage() : "prefs failed");
                        } catch (Throwable ignored2) {
                        }
                    }
                }, "openappcc-prefs").start();
                return pipe[0];
            } else if ("/logcat".equals(path) && "r".equals(mode)) {
                final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                new Thread(() -> {
                    Process p = null;
                    try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                        p = new ProcessBuilder("logcat", "-d", "-t", "400", "--pid=" + android.os.Process.myPid())
                                .redirectErrorStream(true)
                                .start();
                        try (InputStream in = p.getInputStream()) {
                            byte[] buf = new byte[8192];
                            int total = 0;
                            int r;
                            while (total < MAX_LOGCAT_BYTES
                                    && (r = in.read(buf, 0, Math.min(buf.length, MAX_LOGCAT_BYTES - total))) > 0) {
                                os.write(buf, 0, r);
                                total += r;
                            }
                        }
                    } catch (Throwable t) {
                        Log.e("openappcc.data", "logcat read failed", t);
                        try {
                            pipe[1].closeWithError(t.getMessage() != null ? t.getMessage() : "logcat failed");
                        } catch (Throwable ignored2) {
                        }
                    } finally {
                        if (p != null) {
                            try {
                                p.destroy();
                            } catch (Throwable ignored2) {
                            }
                        }
                    }
                }, "openappcc-logcat").start();
                return pipe[0];
            } else if ("/export".equals(path) && "r".equals(mode)) {
                final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                new Thread(() -> {
                    try (OutputStream os = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]);
                         ZipOutputStream zos = new ZipOutputStream(os)) {
                        byte[] buf = new byte[65536];
                        Set<String> seen = new LinkedHashSet<>();
                        addRootToZip(dataDir, "", zos, seen, buf);
                        addRootToZip(getDeDataDir(ctx), "__de", zos, seen, buf);
                        addRootToZip(getExtDataDir(ctx), "__ext", zos, seen, buf);
                        addRootToZip(getExtMediaDir(ctx), "__media", zos, seen, buf);
                        if (seen.add(META_NAME)) {
                            zos.putNextEntry(new ZipEntry(META_NAME));
                            zos.write(("package=" + clonedPkg + "\noriginal=" + origPkg + "\n").getBytes(StandardCharsets.UTF_8));
                            zos.closeEntry();
                        }
                    } catch (Throwable t) {
                        android.util.Log.e("openappcc.data", "data export failed", t);
                        try {
                            pipe[1].closeWithError(t.getMessage() != null ? t.getMessage() : "export failed");
                        } catch (Throwable ignored2) {
                        }
                    }
                }, "openappcc-export").start();
                return pipe[0];
            } else if ("/otp".equals(path) && "w".equals(mode)) {
                final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                new Thread(() -> {
                    byte[] raw = null;
                    try (InputStream is = new ParcelFileDescriptor.AutoCloseInputStream(pipe[0])) {
                        raw = readAllLimited(is, MAX_OTP_PAYLOAD_BYTES);
                        String secret = new String(raw, StandardCharsets.UTF_8).trim();
                        if (!saveCloneOtpSecret(ctx, clonedPkg, secret)) {
                            pipe[0].closeWithError("Failed to seal OTP secret");
                        }
                    } catch (Throwable t) {
                        Log.e("openappcc.otp", "OTP provisioning failed", t);
                        try {
                            pipe[0].closeWithError(t.getMessage() != null ? t.getMessage() : "otp failed");
                        } catch (Throwable ignored2) {
                        }
                    } finally {
                        if (raw != null) Arrays.fill(raw, (byte) 0);
                    }
                }, "openappcc-otp").start();
                return pipe[1];
            } else if ("/import".equals(path) && "w".equals(mode)) {
                final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                final File tmp = new File(ctx.getCacheDir(), "openappcc_import_" + System.currentTimeMillis() + ".zip");
                new Thread(() -> {
                    boolean ok = false;
                    try {
                        try (InputStream is = new ParcelFileDescriptor.AutoCloseInputStream(pipe[0]);
                             FileOutputStream fos = new FileOutputStream(tmp)) {
                            byte[] buf = new byte[65536];
                            long totalWritten = 0L;
                            int r;
                            while ((r = is.read(buf)) > 0) {
                                if (r > MAX_IMPORT_ZIP_BYTES - totalWritten) {
                                    throw new IOException("Import archive exceeds max size");
                                }
                                totalWritten += r;
                                fos.write(buf, 0, r);
                            }
                        }
                        extractDataZip(tmp, ctx, clonedPkg, origPkg);
                        ok = true;
                    } catch (Throwable t) {
                        android.util.Log.e("openappcc.data", "data import failed", t);
                        try {
                            pipe[0].closeWithError(t.getMessage() != null ? t.getMessage() : "import failed");
                        } catch (Throwable ignored2) {
                        }
                    } finally {
                        tmp.delete();
                    }
                    if (ok) {
                        try {
                            Thread.sleep(200);
                        } catch (InterruptedException ignored) {
                        }
                        android.os.Process.killProcess(android.os.Process.myPid());
                    }
                }, "openappcc-import").start();
                return pipe[1];
            }
        } catch (IOException ex) {
            FileNotFoundException fnf = new FileNotFoundException(ex.getMessage());
            fnf.initCause(ex);
            throw fnf;
        }
        throw new FileNotFoundException("Unknown data path: " + path);
    }

    @Override public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
    @Override public String getType(Uri u) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int delete(Uri u, String s, String[] a) { return 0; }
    @Override public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }

    public static final class BootReceiver extends android.content.BroadcastReceiver {
        @Override
        public void onReceive(Context context, android.content.Intent intent) {
            if (context == null || intent == null) return;
            if (!android.content.Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
            try {
                android.content.Intent launch = context.getPackageManager()
                        .getLaunchIntentForPackage(context.getPackageName());
                if (launch != null) {
                    launch.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
                    context.startActivity(launch);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    public static final class LaunchTileService extends android.service.quicksettings.TileService {
        @Override
        public void onStartListening() {
            try {
                android.service.quicksettings.Tile tile = getQsTile();
                if (tile == null) return;
                CharSequence lbl = getApplicationInfo() != null
                        ? getApplicationInfo().loadLabel(getPackageManager()) : null;
                tile.setLabel(lbl != null && lbl.length() > 0 ? lbl : getPackageName());
                tile.setState(android.service.quicksettings.Tile.STATE_INACTIVE);
                tile.updateTile();
            } catch (Throwable ignored) {
            }
        }

        @SuppressWarnings("deprecation")
        @Override
        public void onClick() {
            try {
                android.content.Intent launch = getPackageManager()
                        .getLaunchIntentForPackage(getPackageName());
                if (launch == null) return;
                launch.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
                if (Build.VERSION.SDK_INT >= 34) {
                    android.app.PendingIntent pi = android.app.PendingIntent.getActivity(
                            this, 0, launch,
                            android.app.PendingIntent.FLAG_UPDATE_CURRENT
                                    | android.app.PendingIntent.FLAG_IMMUTABLE);
                    startActivityAndCollapse(pi);
                } else {
                    startActivityAndCollapse(launch);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * Opt-in DocumentsProvider exposing the clone's internal/external app data directories
     * to the system Files app (guarded by android.permission.MANAGE_DOCUMENTS).
     */
    public static final class DocsProvider extends DocumentsProvider {
        private static final String ROOT_INTERNAL = "internal";
        private static final String ROOT_EXTERNAL = "external";

        private static final String[] DEFAULT_ROOT_PROJECTION = {
                Root.COLUMN_ROOT_ID,
                Root.COLUMN_FLAGS,
                Root.COLUMN_TITLE,
                Root.COLUMN_SUMMARY,
                Root.COLUMN_DOCUMENT_ID
        };

        private static final String[] DEFAULT_DOCUMENT_PROJECTION = {
                Document.COLUMN_DOCUMENT_ID,
                Document.COLUMN_MIME_TYPE,
                Document.COLUMN_DISPLAY_NAME,
                Document.COLUMN_LAST_MODIFIED,
                Document.COLUMN_FLAGS,
                Document.COLUMN_SIZE
        };

        @Override
        public boolean onCreate() {
            return true;
        }

        private File resolveRoot(Context ctx, String rootKey) throws FileNotFoundException {
            if (ROOT_INTERNAL.equals(rootKey)) {
                String dir = ctx.getApplicationInfo().dataDir;
                if (dir == null || dir.isEmpty()) throw new FileNotFoundException("Internal data dir unavailable");
                return new File(dir);
            }
            if (ROOT_EXTERNAL.equals(rootKey)) {
                File ext = getExtDataDir(ctx);
                if (ext == null || !ext.exists()) throw new FileNotFoundException("External data dir unavailable");
                return ext;
            }
            throw new FileNotFoundException("Unknown root: " + rootKey);
        }

        private String[] parseDocId(String documentId) throws FileNotFoundException {
            if (documentId == null) throw new FileNotFoundException("Null document ID");
            if (documentId.indexOf('\0') >= 0) throw new SecurityException("NUL byte rejected");
            int colon = documentId.indexOf(':');
            if (colon <= 0) throw new FileNotFoundException("Invalid document ID: " + documentId);
            String rootKey = documentId.substring(0, colon);
            String rel = documentId.substring(colon + 1).replace('\\', '/');
            if (rel.indexOf('\0') >= 0) throw new SecurityException("NUL byte rejected");
            if (rel.startsWith("/")) throw new SecurityException("Absolute path rejected");
            if (!rel.isEmpty()) {
                for (String seg : rel.split("/")) {
                    if ("..".equals(seg)) throw new SecurityException("Path traversal rejected");
                }
            }
            return new String[]{rootKey, rel};
        }

        private File resolveFile(Context ctx, String rootKey, String rel) throws FileNotFoundException {
            if (rel != null && rel.indexOf('\0') >= 0) throw new SecurityException("NUL byte rejected");
            File root = resolveRoot(ctx, rootKey);
            try {
                String rootCanon = root.getCanonicalPath();
                File target = rel.isEmpty() ? root : new File(root, rel);
                String targetCanon = target.getCanonicalPath();
                if (!targetCanon.equals(rootCanon) && !targetCanon.startsWith(rootCanon + File.separator)) {
                    throw new SecurityException("Path escape rejected");
                }
                return target;
            } catch (IOException e) {
                FileNotFoundException fnf = new FileNotFoundException(e.getMessage());
                fnf.initCause(e);
                throw fnf;
            }
        }

        private static String mimeTypeFor(File f) {
            if (f.isDirectory()) return Document.MIME_TYPE_DIR;
            String name = f.getName();
            int dot = name.lastIndexOf('.');
            if (dot >= 0 && dot + 1 < name.length()) {
                String ext = name.substring(dot + 1).toLowerCase(Locale.US);
                String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
                if (mime != null && !mime.isEmpty()) return mime;
            }
            return "application/octet-stream";
        }

        private void addDocRow(MatrixCursor cursor, String rootKey, String rel, File f) {
            boolean isRoot = rel.isEmpty();
            boolean isDir = f.isDirectory();
            int flags = 0;
            if (isDir) {
                flags |= Document.FLAG_DIR_SUPPORTS_CREATE;
                if (!isRoot) flags |= Document.FLAG_SUPPORTS_DELETE;
            } else {
                flags |= Document.FLAG_SUPPORTS_WRITE | Document.FLAG_SUPPORTS_DELETE;
            }
            String displayName = isRoot ? (ROOT_INTERNAL.equals(rootKey) ? "Internal Data" : "External Data") : f.getName();
            MatrixCursor.RowBuilder row = cursor.newRow();
            row.add(Document.COLUMN_DOCUMENT_ID, rootKey + ":" + rel);
            row.add(Document.COLUMN_MIME_TYPE, mimeTypeFor(f));
            row.add(Document.COLUMN_DISPLAY_NAME, displayName);
            row.add(Document.COLUMN_LAST_MODIFIED, f.lastModified());
            row.add(Document.COLUMN_FLAGS, flags);
            row.add(Document.COLUMN_SIZE, isDir ? 0L : f.length());
        }

        @Override
        public Cursor queryRoots(String[] projection) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_ROOT_PROJECTION);
            CharSequence appLabelCs = ctx.getApplicationInfo().loadLabel(ctx.getPackageManager());
            String appLabel = (appLabelCs != null && appLabelCs.length() > 0) ? appLabelCs.toString() : ctx.getPackageName();
            int rootFlags = Root.FLAG_SUPPORTS_CREATE | Root.FLAG_LOCAL_ONLY;

            String dataDir = ctx.getApplicationInfo().dataDir;
            if (dataDir != null && !dataDir.isEmpty()) {
                MatrixCursor.RowBuilder r = result.newRow();
                r.add(Root.COLUMN_ROOT_ID, ROOT_INTERNAL);
                r.add(Root.COLUMN_FLAGS, rootFlags);
                r.add(Root.COLUMN_TITLE, appLabel + " (Internal)");
                r.add(Root.COLUMN_SUMMARY, ctx.getPackageName());
                r.add(Root.COLUMN_DOCUMENT_ID, ROOT_INTERNAL + ":");
            }

            File ext = getExtDataDir(ctx);
            if (ext != null && ext.exists()) {
                MatrixCursor.RowBuilder r = result.newRow();
                r.add(Root.COLUMN_ROOT_ID, ROOT_EXTERNAL);
                r.add(Root.COLUMN_FLAGS, rootFlags);
                r.add(Root.COLUMN_TITLE, appLabel + " (External)");
                r.add(Root.COLUMN_SUMMARY, ctx.getPackageName());
                r.add(Root.COLUMN_DOCUMENT_ID, ROOT_EXTERNAL + ":");
            }
            return result;
        }

        @Override
        public Cursor queryDocument(String documentId, String[] projection) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            String[] parsed = parseDocId(documentId);
            File f = resolveFile(ctx, parsed[0], parsed[1]);
            if (!f.exists()) throw new FileNotFoundException("Document not found: " + documentId);
            MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
            addDocRow(result, parsed[0], parsed[1], f);
            return result;
        }

        @Override
        public Cursor queryChildDocuments(String parentDocumentId, String[] projection, String sortOrder) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            String[] parsed = parseDocId(parentDocumentId);
            File dir = resolveFile(ctx, parsed[0], parsed[1]);
            if (!dir.exists() || !dir.isDirectory()) throw new FileNotFoundException("Not a directory: " + parentDocumentId);
            MatrixCursor result = new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION);
            File[] children = dir.listFiles();
            if (children != null) {
                for (File child : children) {
                    try {
                        String childRel = parsed[1].isEmpty() ? child.getName() : (parsed[1] + "/" + child.getName());
                        resolveFile(ctx, parsed[0], childRel);
                        addDocRow(result, parsed[0], childRel, child);
                    } catch (Throwable ignored) {
                    }
                }
            }
            return result;
        }

        @Override
        public String getDocumentType(String documentId) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            String[] parsed = parseDocId(documentId);
            File f = resolveFile(ctx, parsed[0], parsed[1]);
            if (!f.exists()) throw new FileNotFoundException("Document not found: " + documentId);
            return mimeTypeFor(f);
        }

        @Override
        public ParcelFileDescriptor openDocument(String documentId, String mode, CancellationSignal signal) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            String[] parsed = parseDocId(documentId);
            File f = resolveFile(ctx, parsed[0], parsed[1]);
            int pfdMode = ParcelFileDescriptor.parseMode(mode != null ? mode : "r");
            return ParcelFileDescriptor.open(f, pfdMode);
        }

        private static boolean isValidDisplayName(String displayName) {
            return displayName != null
                    && !displayName.trim().isEmpty()
                    && !".".equals(displayName)
                    && !"..".equals(displayName)
                    && displayName.indexOf('/') < 0
                    && displayName.indexOf('\\') < 0
                    && displayName.indexOf('\0') < 0;
        }

        @Override
        public String createDocument(String parentDocumentId, String mimeType, String displayName) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            if (!isValidDisplayName(displayName)) {
                throw new FileNotFoundException("Invalid display name");
            }
            String[] parsed = parseDocId(parentDocumentId);
            File parent = resolveFile(ctx, parsed[0], parsed[1]);
            if (!parent.isDirectory()) throw new FileNotFoundException("Parent is not a directory");
            String childRel = parsed[1].isEmpty() ? displayName : (parsed[1] + "/" + displayName);
            File child = resolveFile(ctx, parsed[0], childRel);
            try {
                boolean ok = Document.MIME_TYPE_DIR.equals(mimeType) ? child.mkdir() : child.createNewFile();
                if (!ok) throw new FileNotFoundException("Failed to create " + displayName);
            } catch (IOException e) {
                FileNotFoundException fnf = new FileNotFoundException(e.getMessage());
                fnf.initCause(e);
                throw fnf;
            }
            return parsed[0] + ":" + childRel;
        }

        @Override
        public boolean isChildDocument(String parentDocumentId, String documentId) {
            Context ctx = getContext();
            if (ctx == null || parentDocumentId == null || documentId == null) return false;
            try {
                String[] parentParsed = parseDocId(parentDocumentId);
                String[] childParsed = parseDocId(documentId);
                if (!parentParsed[0].equals(childParsed[0])) return false;
                File parent = resolveFile(ctx, parentParsed[0], parentParsed[1]);
                File child = resolveFile(ctx, childParsed[0], childParsed[1]);
                String parentCanon = parent.getCanonicalPath();
                String childCanon = child.getCanonicalPath();
                return childCanon.startsWith(parentCanon + File.separator);
            } catch (Throwable ignored) {
                return false;
            }
        }

        @Override
        public String renameDocument(String documentId, String displayName) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            if (!isValidDisplayName(displayName)) {
                throw new FileNotFoundException("Invalid display name");
            }
            String[] parsed = parseDocId(documentId);
            if (parsed[1].isEmpty()) throw new SecurityException("Cannot rename root directory");
            File src = resolveFile(ctx, parsed[0], parsed[1]);
            if (!src.exists()) throw new FileNotFoundException("Document not found: " + documentId);
            try {
                if (java.nio.file.Files.isSymbolicLink(src.toPath())) {
                    throw new SecurityException("Cannot rename symbolic link");
                }
            } catch (SecurityException se) {
                throw se;
            } catch (Throwable ignored) {
            }
            int slash = parsed[1].lastIndexOf('/');
            String parentRel = slash >= 0 ? parsed[1].substring(0, slash) : "";
            String newRel = parentRel.isEmpty() ? displayName : (parentRel + "/" + displayName);
            File dst = resolveFile(ctx, parsed[0], newRel);
            try {
                File parentFile = src.getParentFile();
                if (parentFile == null) throw new FileNotFoundException("Invalid parent directory");
                if (!dst.getCanonicalPath().startsWith(parentFile.getCanonicalPath() + File.separator)) {
                    throw new SecurityException("Path escape rejected");
                }
            } catch (SecurityException se) {
                throw se;
            } catch (IOException e) {
                FileNotFoundException fnf = new FileNotFoundException(e.getMessage());
                fnf.initCause(e);
                throw fnf;
            }
            if (dst.exists()) throw new FileNotFoundException("Destination already exists: " + displayName);
            if (!src.renameTo(dst)) throw new FileNotFoundException("Failed to rename: " + displayName);
            return parsed[0] + ":" + newRel;
        }

        @Override
        public void deleteDocument(String documentId) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            String[] parsed = parseDocId(documentId);
            if (parsed[1].isEmpty()) throw new SecurityException("Cannot delete root directory");
            File target = resolveFile(ctx, parsed[0], parsed[1]);
            if (!target.exists()) throw new FileNotFoundException("Document not found: " + documentId);
            deleteRecursive(target, false);
            if (target.exists()) throw new FileNotFoundException("Failed to delete: " + documentId);
        }
    }

    /**
     * Opt-in delegating AppComponentFactory (API 28+) that unseals hidden APIs before
     * Application creation and forwards instantiation to the target's original factory.
     */
    public static final class BootstrapAppComponentFactory extends android.app.AppComponentFactory {
        private volatile android.app.AppComponentFactory mOrig;
        private volatile boolean mResolved;

        private android.app.AppComponentFactory resolveOrig(ClassLoader cl, android.content.pm.ApplicationInfo ai) {
            if (mResolved) return mOrig;
            synchronized (this) {
                if (mResolved) return mOrig;
                try {
                    unsealHiddenApis();
                } catch (Throwable ignored) {
                }
                if (ai != null && ai.metaData != null && cl != null) {
                    try {
                        String origName = ai.metaData.getString("io.openappcc.ORIG_APP_COMPONENT_FACTORY");
                        if (origName != null && !origName.trim().isEmpty()
                                && !BootstrapAppComponentFactory.class.getName().equals(origName.trim())) {
                            Object inst = Class.forName(origName.trim(), true, cl).getDeclaredConstructor().newInstance();
                            if (inst instanceof android.app.AppComponentFactory) {
                                mOrig = (android.app.AppComponentFactory) inst;
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
                mResolved = true;
                return mOrig;
            }
        }

        @Override
        public ClassLoader instantiateClassLoader(ClassLoader cl, android.content.pm.ApplicationInfo aInfo) {
            android.app.AppComponentFactory orig = resolveOrig(cl, aInfo);
            if (orig != null && Build.VERSION.SDK_INT >= 29) {
                return orig.instantiateClassLoader(cl, aInfo);
            }
            return super.instantiateClassLoader(cl, aInfo);
        }

        @Override
        public Application instantiateApplication(ClassLoader cl, String className)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            android.app.AppComponentFactory orig = resolveOrig(cl, null);
            return orig != null ? orig.instantiateApplication(cl, className) : super.instantiateApplication(cl, className);
        }

        @Override
        public Activity instantiateActivity(ClassLoader cl, String className, android.content.Intent intent)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            android.app.AppComponentFactory orig = resolveOrig(cl, null);
            return orig != null ? orig.instantiateActivity(cl, className, intent) : super.instantiateActivity(cl, className, intent);
        }

        @Override
        public android.content.BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, android.content.Intent intent)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            android.app.AppComponentFactory orig = resolveOrig(cl, null);
            return orig != null ? orig.instantiateReceiver(cl, className, intent) : super.instantiateReceiver(cl, className, intent);
        }

        @Override
        public android.app.Service instantiateService(ClassLoader cl, String className, android.content.Intent intent)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            android.app.AppComponentFactory orig = resolveOrig(cl, null);
            return orig != null ? orig.instantiateService(cl, className, intent) : super.instantiateService(cl, className, intent);
        }

        @Override
        public ContentProvider instantiateProvider(ClassLoader cl, String className)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            android.app.AppComponentFactory orig = resolveOrig(cl, null);
            return orig != null ? orig.instantiateProvider(cl, className) : super.instantiateProvider(cl, className);
        }
    }
}
