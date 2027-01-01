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
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.provider.Settings;
import android.util.Base64;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.MimeTypeMap;
import android.widget.EditText;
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

    private static final Object SEED_LOCK = new Object();
    private static final AtomicBoolean sWelcomeShown = new AtomicBoolean(false);
    private static final AtomicBoolean sExitTimerScheduled = new AtomicBoolean(false);
    private static final AtomicBoolean sNotifPermRequested = new AtomicBoolean(false);
    private static final AtomicInteger sMainCrashCount = new AtomicInteger(0);

    private static volatile Thread.UncaughtExceptionHandler sCrashWrapper;
    private static volatile boolean sIgnoreCrashes;
    private static volatile Object sRealPm;
    private static volatile Object sRealNm;
    private static volatile Object sRealAm;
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

    @Override
    public boolean onCreate() {
        try {
            if (Build.VERSION.SDK_INT >= 28 && android.os.Process.isIsolated()) {
                return true;
            }
        } catch (Throwable ignored) {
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

        try {
            unpackSeedIfNeeded(ctx, clonedPkg, origPkg);
        } catch (Throwable ignored) {
        }

        String sigB64 = null;
        String fakeAndroidId = null;
        try {
            sigB64 = getMetaString(meta, "io.openappcc.ORIGINAL_SIG");
            fakeAndroidId = getMetaString(meta, "io.openappcc.ANDROID_ID");
        } catch (Throwable ignored) {
        }

        try {
            if ((sigB64 != null && !sigB64.isEmpty()) || (fakeAndroidId != null && !fakeAndroidId.isEmpty())) {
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
                installAndroidIdHook(fakeAndroidId);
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

        boolean muteNotifs = false;
        try {
            muteNotifs = getMetaBool(meta, "io.openappcc.MUTE_NOTIFS");
            if (muteNotifs) {
                muteNotifications(ctx);
            } else if (origPkg != null && !origPkg.isEmpty() && !origPkg.equals(clonedPkg)) {
                installNotificationHook(ctx, clonedPkg, origPkg);
            }
        } catch (Throwable ignored) {
        }
        if (!muteNotifs && origPkg != null && !origPkg.isEmpty() && !origPkg.equals(clonedPkg)) {
            try {
                installForegroundNotificationHook(ctx, clonedPkg, origPkg);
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

        try {
            String shotMode = getMetaString(meta, "io.openappcc.SCREENSHOTS");
            boolean keepScreenOn = getMetaBool(meta, "io.openappcc.KEEP_SCREEN_ON");
            boolean immersiveMode = getMetaBool(meta, "io.openappcc.IMMERSIVE");
            boolean clearOnExit = getMetaBool(meta, "io.openappcc.CLEAR_ON_EXIT");
            boolean forceCloseOnExit = getMetaBool(meta, "io.openappcc.FORCE_CLOSE_EXIT");
            String lockPinHash = getMetaString(meta, "io.openappcc.LOCK_PIN_HASH");
            boolean biometricLock = getMetaBool(meta, "io.openappcc.BIOMETRIC_LOCK");
            boolean confirmExit = getMetaBool(meta, "io.openappcc.CONFIRM_EXIT");
            boolean minimizeOnBack = getMetaBool(meta, "io.openappcc.MINIMIZE_BACK");
            Integer statusBarColor = parseColorMeta(meta, "io.openappcc.STATUS_BAR_COLOR");
            Integer navBarColor = parseColorMeta(meta, "io.openappcc.NAV_BAR_COLOR");
            int brightnessPct = getMetaInt(meta, "io.openappcc.BRIGHTNESS", -1);
            String welcomeMsg = getMetaString(meta, "io.openappcc.WELCOME_MSG");
            String expiryDate = getMetaString(meta, "io.openappcc.EXPIRY_DATE");
            boolean incognitoKb = getMetaBool(meta, "io.openappcc.INCOGNITO_KB");

            Context appCtx = ctx.getApplicationContext();
            if (appCtx instanceof Application) {
                registerLifecycle((Application) appCtx, clonedPkg, customLocale, shotMode,
                        keepScreenOn, immersiveMode, clearOnExit, forceCloseOnExit,
                        lockPinHash, biometricLock, confirmExit, minimizeOnBack,
                        statusBarColor, navBarColor, brightnessPct, fontScale,
                        welcomeMsg, expiryDate, incognitoKb, muteNotifs, ignoreCrashes);
            }
        } catch (Throwable ignored) {
        }
        return true;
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
        if (realPm == null || Proxy.isProxyClass(realPm.getClass())) return;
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

    private static SigningInfo patchSigningInfoParcel(SigningInfo orig, Signature fakeSig) {
        if (Build.VERSION.SDK_INT < 28) return null;
        try {
            Signature[] realSigs = orig.getApkContentsSigners();
            if (realSigs == null || realSigs.length == 0) return null;
            byte[] realBytes = realSigs[0].toByteArray();
            byte[] fakeBytes = fakeSig.toByteArray();
            if (Arrays.equals(realBytes, fakeBytes)) return orig;

            byte[] raw;
            Parcel p = Parcel.obtain();
            try {
                orig.writeToParcel(p, 0);
                raw = p.marshall();
            } finally {
                p.recycle();
            }
            if (raw == null || raw.length == 0) return null;

            byte[] patched = replaceParcelByteArray(raw, realBytes, fakeBytes);
            if (patched == raw) return null;

            Parcel out = Parcel.obtain();
            try {
                out.unmarshall(patched, 0, patched.length);
                out.setDataPosition(0);
                SigningInfo rebuilt = SigningInfo.CREATOR.createFromParcel(out);
                if (rebuilt == null) return null;
                Signature[] check = rebuilt.getApkContentsSigners();
                if (check != null && check.length > 0 && fakeSig.equals(check[0])) {
                    return rebuilt;
                }
                return null;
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

    @SuppressWarnings("unchecked")
    private static void installAndroidIdHook(String fakeId) {
        try {
            Field cacheField = Settings.Secure.class.getDeclaredField("sNameValueCache");
            cacheField.setAccessible(true);
            Object cache = cacheField.get(null);
            if (cache == null) return;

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

            try {
                Field holderField = cache.getClass().getDeclaredField("mProviderHolder");
                holderField.setAccessible(true);
                Object holder = holderField.get(cache);
                if (holder == null) return;
                Field cpField = holder.getClass().getDeclaredField("mContentProvider");
                cpField.setAccessible(true);
                Object realCp = cpField.get(holder);
                if (realCp == null) return;
                Class<?> iCpClass = Class.forName("android.content.IContentProvider");
                Object proxy = Proxy.newProxyInstance(
                        iCpClass.getClassLoader(),
                        new Class<?>[]{iCpClass},
                        (p, m, args) -> {
                            Object res;
                            try {
                                res = m.invoke(realCp, args);
                            } catch (java.lang.reflect.InvocationTargetException ite) {
                                Throwable cause = ite.getTargetException();
                                throw cause != null ? cause : ite;
                            }
                            if ("call".equals(m.getName()) && res instanceof Bundle && args != null) {
                                for (Object a : args) {
                                    if (Settings.Secure.ANDROID_ID.equals(a)) {
                                        Bundle b = new Bundle((Bundle) res);
                                        b.putString("value", fakeId);
                                        return b;
                                    }
                                }
                            }
                            return res;
                        });
                cpField.set(holder, proxy);
            } catch (Throwable ignored) {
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
            String s = spec.trim();
            boolean isSocks = false;
            if (s.regionMatches(true, 0, "socks://", 0, 8) || s.regionMatches(true, 0, "socks5://", 0, 9)) {
                isSocks = true;
                s = s.substring(s.indexOf("://") + 3);
            } else if (s.regionMatches(true, 0, "http://", 0, 7) || s.regionMatches(true, 0, "https://", 0, 8)) {
                s = s.substring(s.indexOf("://") + 3);
            }
            int slash = s.indexOf('/');
            if (slash > 0) s = s.substring(0, slash);
            int colon = s.lastIndexOf(':');
            if (colon <= 0 || colon >= s.length() - 1) return;
            String host = s.substring(0, colon).trim();
            String port = s.substring(colon + 1).trim();
            if (host.isEmpty() || port.isEmpty()) return;
            int portNum = Integer.parseInt(port);
            if (portNum <= 0 || portNum > 65535) return;
            if (isSocks) {
                System.setProperty("socksProxyHost", host);
                System.setProperty("socksProxyPort", String.valueOf(portNum));
            } else {
                System.setProperty("http.proxyHost", host);
                System.setProperty("http.proxyPort", String.valueOf(portNum));
                System.setProperty("https.proxyHost", host);
                System.setProperty("https.proxyPort", String.valueOf(portNum));
            }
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
    private static android.app.Notification patchNotificationObj(
            android.app.Notification n, Context appCtx, String origPkg, String clonedPkg, int depth) {
        if (n == null || origPkg == null || clonedPkg == null || origPkg.equals(clonedPkg)) return n;
        android.app.Notification cur = n;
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
            try {
                android.graphics.drawable.Icon checkSmall = cur.getSmallIcon();
                boolean stillOrig = checkSmall != null
                        && checkSmall.getType() == android.graphics.drawable.Icon.TYPE_RESOURCE
                        && origPkg.equals(checkSmall.getResPackage());
                if (stillOrig && appCtx != null) {
                    android.graphics.drawable.Icon rebuiltSmall = rebaseIcon(checkSmall, origPkg, clonedPkg);
                    if (rebuiltSmall != null) {
                        android.app.Notification.Builder b =
                                android.app.Notification.Builder.recoverBuilder(appCtx, cur);
                        b.setSmallIcon(rebuiltSmall);
                        android.graphics.drawable.Icon large = cur.getLargeIcon();
                        android.graphics.drawable.Icon rebuiltLarge = rebaseIcon(large, origPkg, clonedPkg);
                        if (rebuiltLarge != null) {
                            b.setLargeIcon(rebuiltLarge);
                        }
                        cur = b.build();
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        try {
            if (cur.actions != null && Build.VERSION.SDK_INT >= 28) {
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
                if (Build.VERSION.SDK_INT >= 28) {
                    for (String key : new String[]{"android.largeIcon.big", "android.pictureIcon"}) {
                        try {
                            Object val = cur.extras.getParcelable(key);
                            if (val instanceof android.graphics.drawable.Icon) {
                                android.graphics.drawable.Icon rebased =
                                        rebaseIcon((android.graphics.drawable.Icon) val, origPkg, clonedPkg);
                                if (rebased != null) {
                                    cur.extras.putParcelable(key, rebased);
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    for (String key : new String[]{"android.messagingUser", "android.callPerson"}) {
                        try {
                            Object val = cur.extras.getParcelable(key);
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

        if (depth < 1) {
            try {
                if (cur.publicVersion != null) {
                    cur.publicVersion = patchNotificationObj(
                            cur.publicVersion, appCtx, origPkg, clonedPkg, depth + 1);
                }
            } catch (Throwable ignored) {
            }
        }

        return cur;
    }

    private static void patchNotificationChannelObj(Object obj, String origPkg, String clonedPkg) {
        if (Build.VERSION.SDK_INT < 26 || obj == null) return;
        if (!(obj instanceof NotificationChannel)) return;
        try {
            NotificationChannel ch = (NotificationChannel) obj;
            Uri s = ch.getSound();
            if (s != null) {
                Uri rebased = rebasePkgUri(s, origPkg, clonedPkg);
                if (rebased != null) {
                    ch.setSound(rebased, ch.getAudioAttributes());
                }
            }
        } catch (Throwable ignored) {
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

    private static void installNotificationHook(Context ctx, String clonedPkg, String origPkg) {
        try {
            Method getSvc = NotificationManager.class.getDeclaredMethod("getService");
            getSvc.setAccessible(true);
            getSvc.invoke(null);
            Field sSvcField = NotificationManager.class.getDeclaredField("sService");
            sSvcField.setAccessible(true);
            Object realNm = sSvcField.get(null);
            if (realNm == null || Proxy.isProxyClass(realNm.getClass())) return;
            sRealNm = realNm;
            Context appCtx = ctx != null && ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            Class<?> iNmClass = Class.forName("android.app.INotificationManager");
            Object proxy = Proxy.newProxyInstance(
                    iNmClass.getClassLoader(),
                    new Class<?>[]{iNmClass},
                    new NmHandler(realNm, appCtx, clonedPkg, origPkg));
            sSvcField.set(null, proxy);
        } catch (Throwable ignored) {
        }
    }

    private static final class NmHandler implements InvocationHandler {
        private final Object real;
        private final Context appCtx;
        private final String clonedPkg;
        private final String origPkg;

        NmHandler(Object real, Context appCtx, String clonedPkg, String origPkg) {
            this.real = real;
            this.appCtx = appCtx;
            this.clonedPkg = clonedPkg;
            this.origPkg = origPkg;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object[] callArgs = args;
            try {
                if (args != null && args.length > 0) {
                    String mName = method.getName();
                    for (int i = 0; i < args.length; i++) {
                        Object a = args[i];
                        if (a instanceof String && origPkg.equals(a) && isPkgArgPosition(mName, args, i)) {
                            if (callArgs == args) callArgs = args.clone();
                            callArgs[i] = clonedPkg;
                        } else if (a instanceof android.app.Notification) {
                            android.app.Notification origN = (android.app.Notification) a;
                            android.app.Notification patched =
                                    patchNotificationObj(origN, appCtx, origPkg, clonedPkg, 0);
                            if (patched != origN) {
                                if (callArgs == args) callArgs = args.clone();
                                callArgs[i] = patched;
                            }
                        } else if (Build.VERSION.SDK_INT >= 26 && a instanceof NotificationChannel) {
                            patchNotificationChannelObj(a, origPkg, clonedPkg);
                        } else if (Build.VERSION.SDK_INT >= 26 && a instanceof List) {
                            for (Object item : (List<?>) a) {
                                patchNotificationChannelObj(item, origPkg, clonedPkg);
                            }
                        } else if (Build.VERSION.SDK_INT >= 26 && a != null
                                && "android.content.pm.ParceledListSlice".equals(a.getClass().getName())) {
                            try {
                                Object list = a.getClass().getMethod("getList").invoke(a);
                                if (list instanceof List) {
                                    for (Object item : (List<?>) list) {
                                        patchNotificationChannelObj(item, origPkg, clonedPkg);
                                    }
                                }
                            } catch (Throwable ignored) {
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
                throw cause != null ? cause : ite;
            }
        }
    }

    private static void installForegroundNotificationHook(Context ctx, String clonedPkg, String origPkg) {
        try {
            Class<?> amClass = Class.forName("android.app.ActivityManager");
            Field singletonField = amClass.getDeclaredField("IActivityManagerSingleton");
            singletonField.setAccessible(true);
            Object singleton = singletonField.get(null);
            if (singleton == null) return;
            Method getMethod = singleton.getClass().getMethod("get");
            Object realAm = getMethod.invoke(singleton);
            if (realAm == null || Proxy.isProxyClass(realAm.getClass())) return;
            Field instField = null;
            for (Class<?> c = singleton.getClass(); c != null; c = c.getSuperclass()) {
                try {
                    instField = c.getDeclaredField("mInstance");
                    break;
                } catch (NoSuchFieldException ignored) {
                }
            }
            if (instField == null) return;
            instField.setAccessible(true);
            sRealAm = realAm;
            Context appCtx = ctx != null && ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            Class<?> iAmClass = Class.forName("android.app.IActivityManager");
            Object proxy = Proxy.newProxyInstance(
                    iAmClass.getClassLoader(),
                    new Class<?>[]{iAmClass},
                    new AmFgHandler(realAm, appCtx, clonedPkg, origPkg));
            instField.set(singleton, proxy);
        } catch (Throwable ignored) {
        }
    }

    private static final class AmFgHandler implements InvocationHandler {
        private final Object real;
        private final Context appCtx;
        private final String clonedPkg;
        private final String origPkg;

        AmFgHandler(Object real, Context appCtx, String clonedPkg, String origPkg) {
            this.real = real;
            this.appCtx = appCtx;
            this.clonedPkg = clonedPkg;
            this.origPkg = origPkg;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object[] callArgs = args;
            try {
                if ("setServiceForeground".equals(method.getName()) && args != null && args.length > 0) {
                    for (int i = 0; i < args.length; i++) {
                        if (args[i] instanceof android.app.Notification) {
                            android.app.Notification origN = (android.app.Notification) args[i];
                            android.app.Notification patched =
                                    patchNotificationObj(origN, appCtx, origPkg, clonedPkg, 0);
                            if (patched != origN) {
                                if (callArgs == args) callArgs = args.clone();
                                callArgs[i] = patched;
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
                throw cause != null ? cause : ite;
            }
        }
    }

    private static void maybeRequestNotificationPermission(Activity a, String clonedPkg) {
        if (Build.VERSION.SDK_INT < 33 || a == null || a.isFinishing()) return;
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
                if (act != null && !act.isFinishing()) {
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

    private static String formatCrash(String clonedPkg, Thread t, Throwable e) {
        return "openappcc crash\npkg=" + clonedPkg + "\nsdk=" + Build.VERSION.SDK_INT
                + "\nthread=" + (t != null ? t.getName() : "?")
                + "\ntime=" + System.currentTimeMillis() + "\n\n"
                + Log.getStackTraceString(e) + "\n";
    }

    private static void writeCrashLog(Context appCtx, String msg) {
        try {
            File ext = appCtx.getExternalFilesDir(null);
            if (ext != null) {
                try (FileOutputStream fos = new FileOutputStream(new File(ext, "openappcc_crash.txt"))) {
                    fos.write(msg.getBytes(StandardCharsets.UTF_8));
                } catch (Throwable ignored) {
                }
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
                if (sIgnoreCrashes) {
                    try {
                        new Handler(Looper.getMainLooper()).post(() -> {
                            try {
                                Toast.makeText(appCtx, "Error ignored", Toast.LENGTH_SHORT).show();
                            } catch (Throwable ignored) {
                            }
                        });
                    } catch (Throwable ignored) {
                    }
                    try {
                        if (t != null && t == Looper.getMainLooper().getThread()) {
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

    private static void performExitCleanup(Context ctx) {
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

    private static boolean verifyPinHash(String stored, String input) {
        if (stored == null || input == null) return false;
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
                String entered = et.getText() != null ? et.getText().toString() : "";
                if (verifyPinHash(pinHash, entered)) {
                    unlocked[0] = true;
                    gateShowing[0] = false;
                    dlg.dismiss();
                } else {
                    et.setText("");
                    android.widget.Toast.makeText(act, "Incorrect PIN", android.widget.Toast.LENGTH_SHORT).show();
                }
            }));
            dlg.show();
        } catch (Throwable ignored) {
            gateShowing[0] = false;
        }
    }

    private static void showBiometricGate(Activity act, String pinHash, boolean[] unlocked, boolean[] gateShowing) {
        boolean hasPin = pinHash != null && !pinHash.isEmpty();
        if (Build.VERSION.SDK_INT < 29) {
            if (hasPin) showPinGate(act, pinHash, unlocked, gateShowing);
            else gateShowing[0] = false;
            return;
        }
        try {
            android.hardware.biometrics.BiometricPrompt.Builder b =
                    new android.hardware.biometrics.BiometricPrompt.Builder(act)
                            .setTitle("Unlock Clone");
            if (hasPin) {
                b.setNegativeButton("Use PIN", act.getMainExecutor(),
                        (d, w) -> showPinGate(act, pinHash, unlocked, gateShowing));
            } else {
                b.setDeviceCredentialAllowed(true);
            }
            b.build().authenticate(new android.os.CancellationSignal(), act.getMainExecutor(),
                    new android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(android.hardware.biometrics.BiometricPrompt.AuthenticationResult r) {
                            unlocked[0] = true;
                            gateShowing[0] = false;
                        }
                        @Override
                        public void onAuthenticationError(int code, CharSequence msg) {
                            if (hasPin) {
                                showPinGate(act, pinHash, unlocked, gateShowing);
                            } else {
                                gateShowing[0] = false;
                                act.finishAffinity();
                            }
                        }
                    });
        } catch (Throwable ignored) {
            if (hasPin) showPinGate(act, pinHash, unlocked, gateShowing);
            else gateShowing[0] = false;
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
        if (act == null || act.isFinishing()) return;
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

    private static final class BackKeyHandler implements InvocationHandler {
        private final Window.Callback orig;
        private final WeakReference<Activity> actRef;
        private final boolean confirmExit;
        private final boolean minimizeOnBack;
        private long lastBackMs;

        BackKeyHandler(Window.Callback orig, Activity act, boolean confirmExit, boolean minimizeOnBack) {
            this.orig = orig;
            this.actRef = new WeakReference<>(act);
            this.confirmExit = confirmExit;
            this.minimizeOnBack = minimizeOnBack;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if ("dispatchKeyEvent".equals(method.getName()) && args != null && args.length == 1
                    && args[0] instanceof KeyEvent) {
                KeyEvent ev = (KeyEvent) args[0];
                if (ev.getKeyCode() == KeyEvent.KEYCODE_BACK
                        && ev.getAction() == KeyEvent.ACTION_UP
                        && !ev.isCanceled()) {
                    Activity act = actRef.get();
                    if (act != null && !act.isFinishing() && act.isTaskRoot()) {
                        try {
                            if (confirmExit) {
                                long now = System.currentTimeMillis();
                                if (now - lastBackMs > 2000L) {
                                    lastBackMs = now;
                                    Toast.makeText(act, "Press Back again to exit", Toast.LENGTH_SHORT).show();
                                    return Boolean.TRUE;
                                }
                                lastBackMs = 0L;
                                if (minimizeOnBack) {
                                    act.moveTaskToBack(true);
                                    return Boolean.TRUE;
                                }
                            } else if (minimizeOnBack) {
                                act.moveTaskToBack(true);
                                return Boolean.TRUE;
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
            try {
                return method.invoke(orig, args);
            } catch (InvocationTargetException ite) {
                Throwable cause = ite.getTargetException();
                throw cause != null ? cause : ite;
            }
        }
    }

    private static void installBackCallback(Activity act, boolean confirmExit, boolean minimizeOnBack) {
        if ((!confirmExit && !minimizeOnBack) || act == null) return;
        try {
            Window w = act.getWindow();
            if (w == null) return;
            Window.Callback cur = w.getCallback();
            if (cur == null) return;
            if (Proxy.isProxyClass(cur.getClass())
                    && Proxy.getInvocationHandler(cur) instanceof BackKeyHandler) {
                return;
            }
            Object wrapped = Proxy.newProxyInstance(
                    Window.Callback.class.getClassLoader(),
                    new Class<?>[]{Window.Callback.class},
                    new BackKeyHandler(cur, act, confirmExit, minimizeOnBack));
            w.setCallback((Window.Callback) wrapped);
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
    private static void registerLifecycle(Application app, String clonedPkg, Locale loc, String shotMode,
                                          boolean keepScreenOn, boolean immersiveMode, boolean clearOnExit,
                                          boolean forceCloseOnExit, String lockPinHash, boolean biometricLock,
                                          boolean confirmExit, boolean minimizeOnBack,
                                          Integer statusBarColor, Integer navBarColor, int brightnessPct,
                                          float fontScale, String welcomeMsg, String expiryDate,
                                          boolean incognitoKb, boolean muteNotifs, boolean ignoreCrashes) {
        final int[] startedCount = {0};
        final boolean hasPin = lockPinHash != null && !lockPinHash.isEmpty();
        final boolean needsLock = biometricLock || hasPin;
        final boolean[] unlocked = {false};
        final boolean[] gateShowing = {false};
        final boolean hasWelcome = welcomeMsg != null && !welcomeMsg.isEmpty();
        final boolean expired = isExpired(expiryDate);
        final Map<Activity, Boolean> expiredShown = Collections.synchronizedMap(new WeakHashMap<>());
        final Map<Window, Boolean> incognitoAttached = Collections.synchronizedMap(new WeakHashMap<>());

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
                    applyWindow(a);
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
                if (expired && a != null && !a.isFinishing() && !Boolean.TRUE.equals(expiredShown.get(a))) {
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
                    if (needsLock && !unlocked[0] && !gateShowing[0] && !a.isFinishing()) {
                        gateShowing[0] = true;
                        if (biometricLock) {
                            showBiometricGate(a, lockPinHash, unlocked, gateShowing);
                        } else {
                            showPinGate(a, lockPinHash, unlocked, gateShowing);
                        }
                    } else if (!muteNotifs && !a.isFinishing() && (!needsLock || unlocked[0])) {
                        maybeRequestNotificationPermission(a, clonedPkg);
                    }
                } catch (Throwable ignored) {
                    gateShowing[0] = false;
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
                        if (clearOnExit) {
                            try {
                                performExitCleanup(a.getApplicationContext() != null ? a.getApplicationContext() : a);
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
            Signature[] sigs = (Build.VERSION.SDK_INT >= 28 && pi != null && pi.signingInfo != null)
                    ? pi.signingInfo.getApkContentsSigners()
                    : (pi != null ? pi.signatures : null);
            if (sigs == null || sigs.length == 0) {
                throw new SecurityException("Unauthorized data transfer caller");
            }
            String actual = sha256Hex(sigs[0].toByteArray());
            if (!MessageDigest.isEqual(
                    actual.getBytes(StandardCharsets.UTF_8),
                    expected.toLowerCase(Locale.US).getBytes(StandardCharsets.UTF_8))) {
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

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int r;
        while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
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
            Enumeration<? extends ZipEntry> it = zf.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                String clean = sanitizeEntryPath(e.getName());
                if (e.isDirectory() || clean.isEmpty()) continue;
                if (META_NAME.equals(clean)) {
                    try (InputStream in = zf.getInputStream(e)) {
                        String props = new String(readAll(in), StandardCharsets.UTF_8);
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
                        // Un-normalized archive: rebase shared_prefs XML text here too.
                        String text = rebasePrefText(new String(readAll(in), StandardCharsets.UTF_8), srcPkgs, clonedPkg);
                        fos.write(text.getBytes(StandardCharsets.UTF_8));
                    } else {
                        int r;
                        while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                    }
                }
            }
        }
    }

    private static void unpackSeedIfNeeded(Context ctx, String clonedPkg, String origPkg) {
        synchronized (SEED_LOCK) {
            try {
                File noBackup = ctx.getNoBackupFilesDir();
                if (noBackup == null) return;
                if (!noBackup.exists()) noBackup.mkdirs();
                File marker = new File(noBackup, SEED_MARKER);
                if (marker.exists()) return;
                File lockFile = new File(noBackup, SEED_LOCK_FILE);
                try (RandomAccessFile raf = new RandomAccessFile(lockFile, "rw");
                     FileChannel ch = raf.getChannel();
                     FileLock lock = ch.lock()) {
                    if (marker.exists()) return;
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
            if ("/crash".equals(path) && mode != null && mode.startsWith("r")) {
                File ext = ctx.getExternalFilesDir(null);
                if (ext == null) throw new FileNotFoundException("External files dir unavailable");
                File crash = new File(ext, "openappcc_crash.txt");
                if (!crash.exists() || !crash.isFile()) throw new FileNotFoundException("No crash log recorded");
                return ParcelFileDescriptor.open(crash, ParcelFileDescriptor.MODE_READ_ONLY);
            } else if ("/export".equals(path) && mode != null && mode.startsWith("r")) {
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
            } else if ("/import".equals(path) && mode != null && mode.startsWith("w")) {
                final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
                final File tmp = new File(ctx.getCacheDir(), "openappcc_import_" + System.currentTimeMillis() + ".zip");
                new Thread(() -> {
                    boolean ok = false;
                    try {
                        try (InputStream is = new ParcelFileDescriptor.AutoCloseInputStream(pipe[0]);
                             FileOutputStream fos = new FileOutputStream(tmp)) {
                            byte[] buf = new byte[65536];
                            int r;
                            while ((r = is.read(buf)) > 0) fos.write(buf, 0, r);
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
            int colon = documentId.indexOf(':');
            if (colon <= 0) throw new FileNotFoundException("Invalid document ID: " + documentId);
            String rootKey = documentId.substring(0, colon);
            String rel = documentId.substring(colon + 1).replace('\\', '/');
            if (rel.startsWith("/")) throw new SecurityException("Absolute path rejected");
            if (!rel.isEmpty()) {
                for (String seg : rel.split("/")) {
                    if ("..".equals(seg)) throw new SecurityException("Path traversal rejected");
                }
            }
            return new String[]{rootKey, rel};
        }

        private File resolveFile(Context ctx, String rootKey, String rel) throws FileNotFoundException {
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
        public ParcelFileDescriptor openDocument(String documentId, String mode, CancellationSignal signal) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            String[] parsed = parseDocId(documentId);
            File f = resolveFile(ctx, parsed[0], parsed[1]);
            int pfdMode = ParcelFileDescriptor.parseMode(mode != null ? mode : "r");
            return ParcelFileDescriptor.open(f, pfdMode);
        }

        @Override
        public String createDocument(String parentDocumentId, String mimeType, String displayName) throws FileNotFoundException {
            Context ctx = getContext();
            if (ctx == null) throw new FileNotFoundException("No context");
            if (displayName == null || displayName.isEmpty() || ".".equals(displayName) || "..".equals(displayName)
                    || displayName.indexOf('/') >= 0 || displayName.indexOf('\\') >= 0) {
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
}
