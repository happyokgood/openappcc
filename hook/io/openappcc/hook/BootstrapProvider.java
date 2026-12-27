package io.openappcc.hook;

import android.app.Activity;
import android.app.Application;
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
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Parcelable;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.provider.Settings;
import android.util.Base64;
import android.util.Log;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.MimeTypeMap;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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

    private static volatile Thread.UncaughtExceptionHandler sCrashWrapper;
    private static volatile Object sRealPm;
    private static volatile String sManagerCert;
    private static volatile String sOrigPkg;
    private static volatile String sClonedPkg;

    @Override
    public boolean onCreate() {
        Context ctx = getContext();
        if (ctx == null) return true;
        try {
            String clonedPkg = ctx.getPackageName();
            sClonedPkg = clonedPkg;
            installCrashLogger(ctx, clonedPkg);
            ApplicationInfo ai = ctx.getPackageManager()
                    .getApplicationInfo(clonedPkg, PackageManager.GET_META_DATA);
            Bundle meta = ai != null ? ai.metaData : null;
            if (meta != null) {
                String origPkg = meta.getString("io.openappcc.ORIGINAL");
                String mgrCert = meta.getString("io.openappcc.MANAGER_CERT");
                sOrigPkg = origPkg;
                sManagerCert = (mgrCert != null && !mgrCert.isEmpty()) ? mgrCert.toLowerCase(Locale.US) : null;

                unpackSeedIfNeeded(ctx, clonedPkg, origPkg);

                String sigB64 = meta.getString("io.openappcc.ORIGINAL_SIG");
                String fakeAndroidId = meta.getString("io.openappcc.ANDROID_ID");
                if ((sigB64 != null && !sigB64.isEmpty()) || (fakeAndroidId != null && !fakeAndroidId.isEmpty())) {
                    unsealHiddenApis();
                }
                if (sigB64 != null && !sigB64.isEmpty()) {
                    byte[] sigBytes = Base64.decode(sigB64, Base64.DEFAULT);
                    installPmHook(ctx, clonedPkg, origPkg, new Signature[]{new Signature(sigBytes)});
                }

                if (fakeAndroidId != null && !fakeAndroidId.isEmpty()) {
                    installAndroidIdHook(fakeAndroidId);
                }

                String customModel = meta.getString("io.openappcc.BUILD_MODEL");
                if (customModel != null && !customModel.isEmpty()) {
                    applyBuildModel(customModel);
                }

                String buildProps = meta.getString("io.openappcc.BUILD_PROPS");
                if (buildProps != null && !buildProps.isEmpty()) {
                    applyBuildProps(buildProps);
                }

                String jvmProxy = meta.getString("io.openappcc.JVM_PROXY");
                if (jvmProxy != null && !jvmProxy.isEmpty()) {
                    applyJvmProxy(jvmProxy);
                }

                if ("true".equalsIgnoreCase(meta.getString("io.openappcc.WEBVIEW_DEBUG"))) {
                    enableWebViewDebug();
                }

                String localeTag = meta.getString("io.openappcc.LOCALE");
                Locale customLocale = (localeTag != null && !localeTag.isEmpty())
                        ? Locale.forLanguageTag(localeTag.replace('_', '-')) : null;
                if (customLocale != null) {
                    applyLocale(ctx, customLocale);
                }

                String shotMode = meta.getString("io.openappcc.SCREENSHOTS");
                boolean keepScreenOn = "true".equalsIgnoreCase(meta.getString("io.openappcc.KEEP_SCREEN_ON"));
                boolean immersiveMode = "true".equalsIgnoreCase(meta.getString("io.openappcc.IMMERSIVE"));
                boolean clearOnExit = "true".equalsIgnoreCase(meta.getString("io.openappcc.CLEAR_ON_EXIT"));
                boolean forceCloseOnExit = "true".equalsIgnoreCase(meta.getString("io.openappcc.FORCE_CLOSE_EXIT"));
                String lockPinHash = meta.getString("io.openappcc.LOCK_PIN_HASH");
                boolean biometricLock = "true".equalsIgnoreCase(meta.getString("io.openappcc.BIOMETRIC_LOCK"));
                Context appCtx = ctx.getApplicationContext();
                if (appCtx instanceof Application) {
                    registerLifecycle((Application) appCtx, clonedPkg, customLocale, shotMode,
                            keepScreenOn, immersiveMode, clearOnExit, forceCloseOnExit,
                            lockPinHash, biometricLock);
                }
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
        if (realPm == null) return;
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
            } catch (java.lang.reflect.InvocationTargetException ite) {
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
            String name = method.getName();
            boolean isPkgInfo = "getPackageInfo".equals(name) || "getPackageInfoVersioned".equals(name);
            boolean isAppInfo = "getApplicationInfo".equals(name);
            boolean isInstaller = "getInstallerPackageName".equals(name) || "getInstallSourceInfo".equals(name);
            if ((isPkgInfo || isAppInfo || isInstaller) && args != null && args.length > 0) {
                String reqPkg = extractPkg(args[0]);
                if (clonedPkg.equals(reqPkg)) {
                    Object res = invokeReal(method, args);
                    return postProcess(name, isPkgInfo, res);
                }
                if (origPkg != null && origPkg.equals(reqPkg) && !origPkg.equals(clonedPkg)) {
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
            } else if ("checkSignatures".equals(name) && args != null && args.length >= 2) {
                Object a0 = args[0], a1 = args[1];
                int myUid = android.os.Process.myUid();
                boolean bothTargetPkgs = matchesTarget(a0, clonedPkg, origPkg) && matchesTarget(a1, clonedPkg, origPkg);
                boolean bothMyUid = (a0 instanceof Integer) && (a1 instanceof Integer)
                        && ((Integer) a0) == myUid && ((Integer) a1) == myUid;
                if (bothTargetPkgs || bothMyUid) {
                    return PackageManager.SIGNATURE_MATCH;
                }
            } else if ("hasSigningCertificate".equals(name) && args != null && args.length >= 2
                    && args[0] instanceof String && args[1] instanceof byte[]
                    && matchesTarget(args[0], clonedPkg, origPkg)
                    && matchesFakeCert(fakeSigs, (byte[]) args[1])) {
                return true;
            } else if ("hasUidSigningCertificate".equals(name) && args != null && args.length >= 2
                    && args[0] instanceof Integer && ((Integer) args[0]) == android.os.Process.myUid()
                    && args[1] instanceof byte[]
                    && matchesFakeCert(fakeSigs, (byte[]) args[1])) {
                return true;
            }
            return res;
        }
    }

    private static boolean matchesTarget(Object pkg, String clonedPkg, String origPkg) {
        return clonedPkg.equals(pkg) || (origPkg != null && origPkg.equals(pkg));
    }

    private static boolean matchesFakeCert(Signature[] fakeSigs, byte[] target) {
        for (Signature s : fakeSigs) {
            if (java.util.Arrays.equals(s.toByteArray(), target)) return true;
            try {
                byte[] sha = java.security.MessageDigest.getInstance("SHA-256").digest(s.toByteArray());
                if (java.util.Arrays.equals(sha, target)) return true;
            } catch (Throwable ignored) {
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
            Configuration cfg = new Configuration(res.getConfiguration());
            cfg.setLocale(loc);
            res.updateConfiguration(cfg, res.getDisplayMetrics());
        }
    }

    private static void installCrashLogger(Context ctx, String clonedPkg) {
        try {
            Thread.UncaughtExceptionHandler cur = Thread.getDefaultUncaughtExceptionHandler();
            if (cur == sCrashWrapper && sCrashWrapper != null) return;
            final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            final Thread.UncaughtExceptionHandler prev = cur;
            Thread.UncaughtExceptionHandler wrapper = (t, e) -> {
                try {
                    String msg = "openappcc crash\npkg=" + clonedPkg + "\nsdk=" + Build.VERSION.SDK_INT
                            + "\nthread=" + (t != null ? t.getName() : "?")
                            + "\ntime=" + System.currentTimeMillis() + "\n\n"
                            + Log.getStackTraceString(e) + "\n";
                    Log.e("openappcc.crash", msg);
                    File ext = appCtx.getExternalFilesDir(null);
                    if (ext != null) {
                        try (FileOutputStream fos = new FileOutputStream(new File(ext, "openappcc_crash.txt"))) {
                            fos.write(msg.getBytes(StandardCharsets.UTF_8));
                        } catch (Throwable ignored) {
                        }
                    }
                } catch (Throwable ignored) {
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

    @SuppressWarnings("deprecation")
    private static void registerLifecycle(Application app, String clonedPkg, Locale loc, String shotMode,
                                          boolean keepScreenOn, boolean immersiveMode, boolean clearOnExit,
                                          boolean forceCloseOnExit, String lockPinHash, boolean biometricLock) {
        final int[] startedCount = {0};
        final boolean hasPin = lockPinHash != null && !lockPinHash.isEmpty();
        final boolean needsLock = biometricLock || hasPin;
        final boolean[] unlocked = {false};
        final boolean[] gateShowing = {false};
        app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            private void applyWindow(Activity act) {
                installCrashLogger(act, clonedPkg);
                if (loc != null) applyLocale(act, loc);
                Window w = act.getWindow();
                if (w == null) return;
                if ("allow".equals(shotMode)) {
                    w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
                } else if ("block".equals(shotMode)) {
                    w.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                }
                if (keepScreenOn) {
                    w.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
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
                                    android.view.View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                                            | android.view.View.SYSTEM_UI_FLAG_FULLSCREEN
                                            | android.view.View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                                            | android.view.View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                                            | android.view.View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                                            | android.view.View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
            @Override public void onActivityCreated(Activity a, Bundle b) { applyWindow(a); }
            @Override public void onActivityResumed(Activity a) {
                applyWindow(a);
                if (needsLock && !unlocked[0] && !gateShowing[0] && !a.isFinishing()) {
                    gateShowing[0] = true;
                    if (biometricLock) {
                        showBiometricGate(a, lockPinHash, unlocked, gateShowing);
                    } else {
                        showPinGate(a, lockPinHash, unlocked, gateShowing);
                    }
                }
            }
            @Override public void onActivityStarted(Activity a) { startedCount[0]++; }
            @Override public void onActivityPaused(Activity a) {}
            @Override public void onActivityStopped(Activity a) {
                startedCount[0] = Math.max(0, startedCount[0] - 1);
                if (startedCount[0] == 0 && !a.isChangingConfigurations()) {
                    unlocked[0] = false;
                    if (clearOnExit) {
                        performExitCleanup(a.getApplicationContext() != null ? a.getApplicationContext() : a);
                    }
                    if (forceCloseOnExit) {
                        android.os.Process.killProcess(android.os.Process.myPid());
                    }
                }
            }
            @Override public void onActivitySaveInstanceState(Activity a, Bundle b) {}
            @Override public void onActivityDestroyed(Activity a) {}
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
            if (relStr.equals("no_backup/" + SEED_MARKER)) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, relStr};
        }
        if (parts.length >= 4 && "data".equals(p0) && "user".equals(parts[1]) && parts[2].matches("\\d+")) {
            String detectedPkg = parts[3];
            if (parts.length == 4 || isExcludedTop(parts[4])) return new String[]{detectedPkg, null};
            String relStr = joinFrom(parts, 4);
            if (relStr.equals("no_backup/" + SEED_MARKER)) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, relStr};
        }
        if (parts.length >= 2 && PKG_NAME_PAT.matcher(p0).matches() && isKnownRootPrefixSeg(parts[1])) {
            if (isExcludedTop(parts[1])) return new String[]{p0, null};
            String relStr = joinFrom(parts, 1);
            if (relStr.equals("no_backup/" + SEED_MARKER)) return new String[]{p0, null};
            return new String[]{p0, relStr};
        }
        if (isExcludedTop(p0) || cleanPath.equals("no_backup/" + SEED_MARKER)) return new String[]{null, null};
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
                        if (SEED_MARKER.equals(nk.getName())) continue;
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
        try {
            File noBackup = ctx.getNoBackupFilesDir();
            if (noBackup == null) return;
            File marker = new File(noBackup, SEED_MARKER);
            if (marker.exists()) return;
            InputStream assetIn;
            try {
                assetIn = ctx.getAssets().open(SEED_ASSET);
            } catch (FileNotFoundException e) {
                return;
            }
            File tmp = new File(ctx.getCacheDir(), "openappcc_seed_tmp.zip");
            try {
                try (InputStream in = assetIn; FileOutputStream fos = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[65536];
                    int r;
                    while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                }
                extractDataZip(tmp, ctx, clonedPkg, origPkg);
                if (!noBackup.exists()) noBackup.mkdirs();
                try (FileOutputStream fos = new FileOutputStream(marker)) {
                    fos.write('1');
                }
            } finally {
                tmp.delete();
            }
        } catch (Throwable ignored) {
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
            if (rel.equals("no_backup/" + SEED_MARKER)) continue;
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
            if (rel.equals("no_backup/" + SEED_MARKER)) continue;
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
                    } catch (Throwable ignored) {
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
