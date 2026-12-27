package io.openappcc;

import android.content.Context;
import android.util.Log;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * APK cloning pipeline: AST manifest rewrite, resources.arsc rename, icon tint/badge,
 * in-place DEX rebase, streaming aligned ZIP repack, and V1/V2/V3 apksig signing.
 */
public final class Cloner {
    static final int ICON_STRENGTH = 210;
    static final String KS_ASSET = "openappcc.p12";
    static final String ANDROID_NS = Axml.ANDROID_NS;
    private static final String SAME_LEN_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789_";

    private Cloner() {
    }

    public static final class Options {
        public int cloneNumber = 1;
        public String customLabel;
        public boolean sameLength = true;
        public boolean tintIcon = true;
        public boolean badgeIcon = true;
        public int badgeScale = Icon.DEFAULT_BADGE_SCALE;
        public boolean multiColor = true;
        public boolean flipIcon = false;
        public int rotateIcon = 0;
        public String badgeText;
        public String customVersionName;
        public boolean patchDex = true;
        public boolean renameClasses = false;
        public boolean spoofSignature = true;
        public boolean spoofAndroidId = false;
        public String screenshotMode; // null, "allow", "block"
        public String customLocale;
        public String customModel;
        public boolean keepDeviceAbiOnly = false;
        public boolean compressNativeLibs = false;
        public String keepAbi;
        public byte[] hookDex;
        public String managerCertSha256;
        public java.io.File seedDataFile;
        public boolean standalone = false;
        public boolean stripSharedUid = false;
        public int minTargetSdk = 0;
        public boolean noAutostart = false;
        public boolean noWidgets = false;
        public boolean noAppDefaults = false;
        public boolean noWearable = false;
        public boolean noCrashReporters = false;
        public String rotationLock; // null, "portrait", "landscape"
        public boolean excludeRecents = false;
        public boolean debuggable = false;
        public boolean noBackup = false;
        public boolean isSplit = false;
        public String overridePackage;
        public Map<String, String> iconRoles;
    }

    public static final class Result {
        public String oldPackage, newPackage, oldLabel;
        public int targetSdkFrom, targetSdkTo;
        public int renamedAttributes;
        public int absolutizedClassNames;
        public int dexStringsPatched, dexStringsSkipped;
        public int iconFiles;
        public final List<String[]> forcedPairs = new ArrayList<>();
        public final List<String> warnings = new ArrayList<>();
        public final Map<String, String> iconRoles = new LinkedHashMap<>();
        public File file;
        public static volatile String stage = "start";
    }

    static final class Counting extends OutputStream {
        long count;
        final OutputStream target;

        Counting(OutputStream target) {
            this.target = target;
        }

        @Override
        public void write(int b) throws java.io.IOException {
            target.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws java.io.IOException {
            target.write(b, off, len);
            count += len;
        }

        @Override
        public void flush() throws java.io.IOException {
            target.flush();
        }

        @Override
        public void close() throws java.io.IOException {
            target.close();
        }
    }

    public static String generatePackage(String oldPkg, int cloneIndex, boolean sameLength) {
        if (!sameLength) return oldPkg + ".clone" + cloneIndex;
        int dot = oldPkg.lastIndexOf('.');
        String prefix = dot >= 0 ? oldPkg.substring(0, dot + 1) : "";
        String tail = dot >= 0 ? oldPkg.substring(dot + 1) : oldPkg;
        if (tail.length() < 2) throw new IllegalArgumentException("Package tail too short: " + tail);

        char[] mut = tail.substring(1).toCharArray();
        int base = SAME_LEN_ALPHABET.length();
        int idx = Math.max(1, cloneIndex);
        // Shift into a disjoint bank so same-length IDs do not overlap other cloner tools' last-char clones.
        int carry;
        if (mut.length >= 2) {
            int bankPos = mut.length - 2;
            int bankCur = SAME_LEN_ALPHABET.indexOf(Character.toLowerCase(mut[bankPos]));
            if (bankCur < 0) bankCur = 0;
            mut[bankPos] = SAME_LEN_ALPHABET.charAt((bankCur + 7) % base);
            carry = idx;
        } else {
            carry = 18 + idx;
        }
        for (int pos = mut.length - 1; pos >= 0 && carry > 0; pos--) {
            int cur = SAME_LEN_ALPHABET.indexOf(Character.toLowerCase(mut[pos]));
            if (cur < 0) cur = 0;
            int total = cur + carry;
            mut[pos] = SAME_LEN_ALPHABET.charAt(total % base);
            carry = total / base;
        }
        String candidate = tail.charAt(0) + new String(mut);
        if (candidate.equals(tail)) {
            throw new IllegalArgumentException("Same-length namespace exhausted at #" + cloneIndex);
        }
        return prefix + candidate;
    }

    static Object[] loadKey(Context ctx) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] ksPass = SigningConfig.KS_PASS.toCharArray();
        try (InputStream in = ctx.getAssets().open(KS_ASSET)) {
            ks.load(in, ksPass);
        }
        PrivateKey key = (PrivateKey) ks.getKey(SigningConfig.KS_ALIAS, ksPass);
        Certificate cert = ks.getCertificate(SigningConfig.KS_ALIAS);
        Arrays.fill(ksPass, '\0');
        return new Object[]{key, cert};
    }

    static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        return out.toByteArray();
    }

    static boolean isSignatureFile(String name) {
        if ("stamp-cert-sha256".equalsIgnoreCase(name)) return true;
        if (!name.startsWith("META-INF/")) return false;
        String rest = name.substring(9);
        if (rest.contains("/")) return false;
        String upper = rest.toUpperCase(Locale.US);
        return upper.equals("MANIFEST.MF") || upper.endsWith(".SF") || upper.endsWith(".RSA")
                || upper.endsWith(".DSA") || upper.endsWith(".EC");
    }

    public static String packageOf(File apk) throws Exception {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry man = zip.getEntry("AndroidManifest.xml");
            if (man == null) throw new IllegalStateException("AndroidManifest.xml missing");
            Axml ax;
            try (InputStream in = zip.getInputStream(man)) {
                ax = Axml.parse(readAll(in));
            }
            Axml.Node manifest = ax.element("manifest");
            Axml.Attr pkg = manifest == null ? null : Axml.attr(manifest, "package");
            if (pkg == null || pkg.raw == null) throw new IllegalStateException("manifest has no package");
            return pkg.raw;
        }
    }

    public static Set<String> queriedPackagesOf(File apk) {
        if (apk == null || !apk.isFile()) return Collections.emptySet();
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry man = zip.getEntry("AndroidManifest.xml");
            if (man == null) return Collections.emptySet();
            Axml ax;
            try (InputStream in = zip.getInputStream(man)) {
                ax = Axml.parse(readAll(in));
            }
            Axml.Node manifest = ax.element("manifest");
            Axml.Attr pkg = manifest == null ? null : Axml.attr(manifest, "package");
            String oldPkg = (pkg != null && pkg.raw != null) ? pkg.raw : "";
            Set<String> out = collectQueriedPackages(ax, oldPkg);
            Axml.Node origMeta = findMetaNode(ax, "io.openappcc.ORIGINAL");
            Axml.Attr origVal = origMeta != null ? Axml.attr(origMeta, "value") : null;
            if (origVal != null && origVal.raw != null && !origVal.raw.isEmpty()) {
                out.remove(origVal.raw);
            }
            return out;
        } catch (Throwable ignored) {
            return Collections.emptySet();
        }
    }

    public static boolean isSplitApk(File apk) throws Exception {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry man = zip.getEntry("AndroidManifest.xml");
            if (man == null) throw new IllegalStateException("AndroidManifest.xml missing");
            Axml ax;
            try (InputStream in = zip.getInputStream(man)) {
                ax = Axml.parse(readAll(in));
            }
            Axml.Node manifest = ax.element("manifest");
            Axml.Attr sp = manifest == null ? null : Axml.attr(manifest, "split");
            return sp != null && sp.raw != null && !sp.raw.isEmpty();
        }
    }

    public static File[] unpackApkOrBundle(File pickedFile, File destDir) throws Exception {
        try (ZipFile zip = new ZipFile(pickedFile)) {
            if (zip.getEntry("AndroidManifest.xml") != null) {
                return new File[]{pickedFile};
            }
            destDir.mkdirs();
            List<File> innerApks = new ArrayList<>();
            Set<String> seenNames = new HashSet<>();
            byte[] buf = new byte[65536];
            Enumeration<? extends ZipEntry> entries = zip.entries();
            int idx = 0;
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                if (e.isDirectory()) continue;
                String entryName = e.getName();
                if (!entryName.toLowerCase(Locale.US).endsWith(".apk")) continue;
                idx++;
                int slash = Math.max(entryName.lastIndexOf('/'), entryName.lastIndexOf('\\'));
                String baseName = slash >= 0 ? entryName.substring(slash + 1) : entryName;
                if (baseName.isEmpty() || !seenNames.add(baseName)) {
                    baseName = idx + "_" + (baseName.isEmpty() ? "part.apk" : baseName);
                    seenNames.add(baseName);
                }
                File out = new File(destDir, baseName);
                try (InputStream in = zip.getInputStream(e);
                     FileOutputStream fos = new FileOutputStream(out)) {
                    int r;
                    while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                }
                innerApks.add(out);
            }
            if (innerApks.isEmpty()) {
                throw new IllegalStateException("AndroidManifest.xml missing (no inner .apk in bundle)");
            }
            File baseApk = null;
            List<File> splits = new ArrayList<>();
            for (File f : innerApks) {
                if (baseApk == null && !isSplitApk(f)) {
                    baseApk = f;
                } else {
                    splits.add(f);
                }
            }
            if (baseApk == null) {
                throw new IllegalStateException("Bundle has no base APK (all inner APKs have split attribute)");
            }
            List<File> ordered = new ArrayList<>(1 + splits.size());
            ordered.add(baseApk);
            ordered.addAll(splits);
            return ordered.toArray(new File[0]);
        }
    }

    static int absolutizeClassNames(Axml ax, String oldPkg) {
        int fixed = 0;
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START || n.name == null) continue;
            String allowed;
            switch (n.name) {
                case "application":
                    allowed = ",name,backupAgent,manageSpaceActivity,settingsActivity,zygotePreloadName,appComponentFactory,backupService,";
                    break;
                case "activity":
                case "activity-alias":
                    allowed = ",name,parentActivityName,targetActivity,";
                    break;
                case "service":
                case "receiver":
                case "provider":
                case "instrumentation":
                    allowed = ",name,";
                    break;
                default:
                    continue;
            }
            for (Axml.Attr a : n.attrs) {
                if (a.type != 0x03 || a.raw == null || !a.raw.startsWith(".")) continue;
                if (!allowed.contains("," + a.name + ",")) continue;
                a.raw = oldPkg + a.raw;
                a.data = 0;
                fixed++;
            }
        }
        return fixed;
    }

    static void renameManifestClasses(Axml ax, String oldPkg, String newPkg) {
        if (oldPkg.length() != newPkg.length() || oldPkg.equals(newPkg)) return;
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START || n.name == null) continue;
            String allowed;
            switch (n.name) {
                case "application":
                    allowed = ",name,backupAgent,manageSpaceActivity,settingsActivity,zygotePreloadName,appComponentFactory,backupService,";
                    break;
                case "activity":
                case "activity-alias":
                    allowed = ",name,parentActivityName,targetActivity,";
                    break;
                case "service":
                case "receiver":
                case "provider":
                case "instrumentation":
                    allowed = ",name,";
                    break;
                default:
                    continue;
            }
            for (Axml.Attr a : n.attrs) {
                if (a.type != 0x03 || a.raw == null || !allowed.contains("," + a.name + ",")) continue;
                if (a.raw.equals(oldPkg) || a.raw.startsWith(oldPkg + ".")) {
                    a.raw = newPkg + a.raw.substring(oldPkg.length());
                    a.data = 0;
                }
            }
        }
    }

    static String identifierAttrs(String tag) {
        switch (tag) {
            case "manifest": return "package,sharedUserId";
            case "provider": return "authorities,permission,readPermission,writePermission,process";
            case "permission":
            case "permission-group":
            case "permission-tree":
            case "uses-permission":
            case "uses-permission-sdk-23":
            case "action":
            case "category": return "name";
            case "instrumentation": return "targetPackage";
            case "data": return "scheme,mimeType";
            case "application":
            case "activity":
            case "activity-alias": return "taskAffinity,process,sharedUserId,permission";
            case "service":
            case "receiver": return "process,permission";
            default: return null;
        }
    }

    static String rebaseMimeType(String value, String oldPkg, String newPkg) {
        String vndOld = "vnd." + oldPkg + ".";
        if (value.contains(vndOld)) {
            return value.replace(vndOld, "vnd." + newPkg + ".");
        }
        String appOld = "application/" + oldPkg;
        if (value.equals(appOld) || value.startsWith(appOld + ".")) {
            return "application/" + newPkg + value.substring(appOld.length());
        }
        return value;
    }

    static String rebaseIdentity(String value, String oldPkg, String newPkg) {
        if (value.equals(oldPkg)) return newPkg;
        if (value.startsWith(oldPkg + ".") || value.startsWith(oldPkg + ":")) {
            return newPkg + value.substring(oldPkg.length());
        }
        int dot = oldPkg.lastIndexOf('.');
        String seg = dot >= 0 ? oldPkg.substring(dot + 1) : oldPkg;
        if (seg.length() < 4) return null;
        int i = value.indexOf("." + seg);
        if (i < 0) return null;
        String rest = value.substring(i + 1 + seg.length());
        if (!rest.isEmpty() && !rest.startsWith(".") && !rest.startsWith(":")) return null;
        return newPkg + rest;
    }

    static int renameIdentity(Axml ax, String oldPkg, String newPkg) {
        int changed = 0;
        int queriesDepth = 0;
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("queries".equals(n.name)) {
                    queriesDepth++;
                    continue;
                }
                if (queriesDepth > 0 || n.name == null) continue;
            } else if (n.kind == Axml.END) {
                if ("queries".equals(n.name) && queriesDepth > 0) queriesDepth--;
                continue;
            } else {
                continue;
            }
            String allowed = identifierAttrs(n.name);
            if (allowed == null) continue;
            List<String> names = Arrays.asList(allowed.split(","));
            for (Axml.Attr a : n.attrs) {
                if (a.type != 0x03 || a.raw == null) continue;
                if (a.ns != null && !a.ns.isEmpty() && !ANDROID_NS.equals(a.ns)) continue;
                if (!names.contains(a.name)) continue;
                String next;
                if ("mimeType".equals(a.name)) {
                    next = rebaseMimeType(a.raw, oldPkg, newPkg);
                } else if ("authorities".equals(a.name) && a.raw.indexOf(';') >= 0) {
                    StringBuilder sb = new StringBuilder();
                    for (String part : a.raw.split(";", -1)) {
                        if (sb.length() > 0) sb.append(';');
                        String r = rebaseIdentity(part, oldPkg, newPkg);
                        sb.append(r == null ? part : r);
                    }
                    next = sb.toString();
                } else {
                    String r = rebaseIdentity(a.raw, oldPkg, newPkg);
                    next = r == null ? a.raw : r;
                }
                if (next.equals(a.raw)) continue;
                a.raw = next;
                a.data = 0;
                changed++;
            }
        }
        return changed;
    }

    private static boolean containsBytes(byte[] hay, byte[] needle) {
        if (needle.length == 0 || hay.length < needle.length) return false;
        outer:
        for (int i = 0; i <= hay.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    static Set<String> collectQueriedPackages(Axml ax, String oldPkg) {
        Set<String> out = new HashSet<>();
        int queriesDepth = 0;
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("queries".equals(n.name)) {
                    queriesDepth++;
                } else if (queriesDepth > 0 && "package".equals(n.name)) {
                    Axml.Attr a = Axml.attr(n, "name");
                    if (a != null && a.raw != null && !a.raw.isEmpty() && !a.raw.equals(oldPkg)) {
                        out.add(a.raw);
                    }
                }
            } else if (n.kind == Axml.END && "queries".equals(n.name) && queriesDepth > 0) {
                queriesDepth--;
            }
        }
        return out;
    }

    static void collectManifestClassesAndAuthorities(Axml ax, Set<String> outClasses, Set<String> outAuthorities) {
        int queriesDepth = 0;
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("queries".equals(n.name)) {
                    queriesDepth++;
                    continue;
                }
                if (queriesDepth > 0 || n.name == null) continue;
            } else if (n.kind == Axml.END) {
                if ("queries".equals(n.name) && queriesDepth > 0) queriesDepth--;
                continue;
            } else {
                continue;
            }
            String allowed = null;
            switch (n.name) {
                case "application":
                    allowed = ",name,backupAgent,manageSpaceActivity,settingsActivity,zygotePreloadName,appComponentFactory,backupService,";
                    break;
                case "activity":
                case "activity-alias":
                    allowed = ",name,parentActivityName,targetActivity,";
                    break;
                case "service":
                case "receiver":
                case "provider":
                case "instrumentation":
                    allowed = ",name,";
                    break;
            }
            if (allowed != null) {
                for (Axml.Attr a : n.attrs) {
                    if (a.type == 0x03 && a.raw != null && allowed.contains("," + a.name + ",")) {
                        outClasses.add(a.raw);
                    }
                }
            }
            if ("provider".equals(n.name)) {
                for (Axml.Attr a : n.attrs) {
                    if (a.type == 0x03 && a.raw != null && "authorities".equals(a.name)) {
                        for (String part : a.raw.split(";", -1)) {
                            if (!part.isEmpty()) outAuthorities.add(part);
                        }
                    }
                }
            }
        }
    }

    static byte[] patchResXml(byte[] raw, String oldPkg, String newPkg, boolean renameClasses) {
        if (raw == null || raw.length < 8 || oldPkg.equals(newPkg)) return raw;
        if (raw[0] != 0x03 || raw[1] != 0x00 || raw[2] != 0x08 || raw[3] != 0x00) return raw;
        if (!containsBytes(raw, oldPkg.getBytes(StandardCharsets.UTF_8))
                && !containsBytes(raw, oldPkg.getBytes(StandardCharsets.UTF_16LE))) {
            return raw;
        }
        try {
            Axml ax = Axml.parse(raw);
            boolean changed = false;
            boolean doClasses = renameClasses && oldPkg.length() == newPkg.length();
            String vndOld = "vnd." + oldPkg + ".";
            String vndNew = "vnd." + newPkg + ".";
            for (Axml.Node n : ax.nodes) {
                if (n.kind != Axml.START) continue;
                String tag = n.name == null ? "" : n.name;
                for (Axml.Attr a : n.attrs) {
                    if (a.type != 0x03 || a.raw == null) continue;
                    String aname = a.name == null ? "" : a.name;
                    if (!doClasses) {
                        if ("targetClass".equals(aname) || "fragment".equals(aname)
                                || "settingsActivity".equals(aname) || "configure".equals(aname)) {
                            continue;
                        }
                        boolean isIdAttr = "accountType".equals(aname) || "contentAuthority".equals(aname)
                                || "targetPackage".equals(aname) || "action".equals(aname)
                                || "mimeType".equals(aname) || "authority".equals(aname)
                                || ("name".equals(aname) && ("action".equals(tag) || "category".equals(tag)));
                        if (!isIdAttr) continue;
                    }
                    String val = a.raw;
                    String nxt = val;
                    if (val.equals(oldPkg)) {
                        nxt = newPkg;
                    } else if (val.startsWith(oldPkg + ".") || val.startsWith(oldPkg + ":")) {
                        nxt = newPkg + val.substring(oldPkg.length());
                    } else if (val.contains(vndOld)) {
                        nxt = val.replace(vndOld, vndNew);
                    }
                    if (!nxt.equals(val)) {
                        a.raw = nxt;
                        a.data = 0;
                        changed = true;
                    }
                }
            }
            return changed ? ax.toBytes() : raw;
        } catch (Throwable ignored) {
            return raw;
        }
    }

    static void resolveAuthorityRefs(Axml ax, byte[] arscBytes) {
        if (arscBytes == null) return;
        ArrayDeque<String> stack = new ArrayDeque<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                String parent = stack.isEmpty() ? "" : stack.peek();
                String tag = n.name == null ? "" : n.name;
                stack.push(tag);
                if ("provider".equals(tag) && "application".equals(parent)) {
                    for (Axml.Attr a : n.attrs) {
                        if ("authorities".equals(a.name) && a.type == 0x01 && a.data != 0) {
                            List<String> vals = Arsc.paths(arscBytes, a.data);
                            if (!vals.isEmpty() && vals.get(0) != null && !vals.get(0).isEmpty()) {
                                a.raw = vals.get(0);
                                a.type = 0x03;
                                a.data = 0;
                            }
                        }
                    }
                }
            } else if (n.kind == Axml.END && !stack.isEmpty()) {
                stack.pop();
            }
        }
    }

    static void setLauncherLabels(Axml ax, String label) {
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind != Axml.START) continue;
            if (!"activity".equals(n.name) && !"activity-alias".equals(n.name)) continue;
            if (Axml.attr(n, "label") == null) continue;
            boolean hasMain = false, hasLauncher = false;
            int depth = 1;
            for (int j = i + 1; j < ax.nodes.size() && depth > 0; j++) {
                Axml.Node c = ax.nodes.get(j);
                if (c.kind == Axml.START) {
                    depth++;
                    if ("action".equals(c.name)) {
                        Axml.Attr an = Axml.attr(c, "name");
                        if (an != null && "android.intent.action.MAIN".equals(an.raw)) hasMain = true;
                    } else if ("category".equals(c.name)) {
                        Axml.Attr cn = Axml.attr(c, "name");
                        if (cn != null && "android.intent.category.LAUNCHER".equals(cn.raw)) hasLauncher = true;
                    }
                } else if (c.kind == Axml.END) {
                    depth--;
                }
            }
            if (hasMain && hasLauncher) Axml.setAttr(n, "label", label);
        }
    }

    static void forceRebase(Axml ax, String newPkg, List<String> warnings, List<String[]> pairs) {
        ArrayDeque<String> stack = new ArrayDeque<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                String parent = stack.isEmpty() ? "" : stack.peek();
                String tag = n.name == null ? "" : n.name;
                stack.push(tag);
                if ("provider".equals(tag) && "application".equals(parent)) {
                    for (Axml.Attr a : n.attrs) {
                        if (!"authorities".equals(a.name) || a.raw == null) continue;
                        StringBuilder sb = new StringBuilder();
                        boolean changed = false;
                        for (String part : a.raw.split(";", -1)) {
                            if (sb.length() > 0) sb.append(';');
                            if (part.equals(newPkg) || part.startsWith(newPkg + ".")) {
                                sb.append(part);
                            } else {
                                sb.append(newPkg).append('.').append(part);
                                changed = true;
                            }
                        }
                        if (!changed) continue;
                        String next = sb.toString();
                        warnings.add("authority renamed: " + a.raw + " -> " + next);
                        pairs.add(new String[]{a.raw, next});
                        a.raw = next;
                        a.data = 0;
                    }
                } else if (("permission".equals(tag) || "permission-tree".equals(tag) || "permission-group".equals(tag))
                        && "manifest".equals(parent)) {
                    for (Axml.Attr a : n.attrs) {
                        if (!"name".equals(a.name) || a.raw == null) continue;
                        if (a.raw.startsWith("android.") || a.raw.startsWith(newPkg + ".")) continue;
                        String next = newPkg + "." + a.raw;
                        warnings.add("permission renamed: " + a.raw + " -> " + next);
                        pairs.add(new String[]{a.raw, next});
                        a.raw = next;
                        a.data = 0;
                    }
                }
            } else if (n.kind == Axml.END && !stack.isEmpty()) {
                stack.pop();
            }
        }
    }

    static void stripSharedUid(Axml ax) {
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START) continue;
            if ("manifest".equals(n.name) || "application".equals(n.name)) {
                n.attrs.removeIf(a -> "sharedUserId".equals(a.name)
                        || "sharedUserLabel".equals(a.name)
                        || "sharedUserMaxSdkVersion".equals(a.name));
            }
        }
    }

    static void stampClone(Axml ax, int index, String originalPackage) {
        int appEnd = -1;
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind == Axml.END && "application".equals(n.name)) {
                appEnd = i;
                break;
            }
        }
        if (appEnd < 0) return;

        upsertMetaInt(ax, "io.openappcc.CLONE", index);
        if (originalPackage != null) upsertMetaStr(ax, "io.openappcc.ORIGINAL", originalPackage);
        upsertMetaStr(ax, "io.openappcc.CREATED_BY", "openappcc");
    }

    static Axml.Node findMetaNode(Axml ax, String key) {
        int depth = 0;
        String parent = "";
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("meta-data".equals(n.name) && depth == 2 && "application".equals(parent)) {
                    Axml.Attr name = Axml.attr(n, "name");
                    if (name != null && key.equals(name.raw)) return n;
                }
                if (depth == 1) parent = n.name == null ? "" : n.name;
                depth++;
            } else if (n.kind == Axml.END) {
                depth--;
            }
        }
        return null;
    }

    static int appEndIndex(Axml ax) {
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind == Axml.END && "application".equals(n.name)) return i;
        }
        return -1;
    }

    static void upsertMetaStr(Axml ax, String key, String value) {
        Axml.Node existing = findMetaNode(ax, key);
        if (existing != null) {
            Axml.setAttr(existing, "value", value);
            return;
        }
        int at = appEndIndex(ax);
        if (at < 0) return;
        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.name = "meta-data";
        start.line = 1;
        Axml.setAttr(start, "name", key);
        Axml.setAttr(start, "value", value);
        Axml.Node stop = new Axml.Node();
        stop.kind = Axml.END;
        stop.name = "meta-data";
        stop.line = 1;
        ax.nodes.add(at, stop);
        ax.nodes.add(at, start);
    }

    static void upsertMetaInt(Axml ax, String key, int value) {
        Axml.Node existing = findMetaNode(ax, key);
        if (existing != null) {
            Axml.setInt(existing, "value", value);
            return;
        }
        int at = appEndIndex(ax);
        if (at < 0) return;
        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.name = "meta-data";
        start.line = 1;
        Axml.setAttr(start, "name", key);
        Axml.setInt(start, "value", value);
        Axml.Node stop = new Axml.Node();
        stop.kind = Axml.END;
        stop.name = "meta-data";
        stop.line = 1;
        ax.nodes.add(at, stop);
        ax.nodes.add(at, start);
    }

    static void addExportedForFilters(Axml ax) {
        Set<String> exportable = new HashSet<>(Arrays.asList("activity", "activity-alias", "service", "receiver", "provider"));
        ArrayDeque<Axml.Node> open = new ArrayDeque<>();
        ArrayDeque<Boolean> filtered = new ArrayDeque<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("intent-filter".equals(n.name) && !filtered.isEmpty()) {
                    filtered.pop();
                    filtered.push(Boolean.TRUE);
                }
                open.push(n);
                filtered.push(Boolean.FALSE);
            } else if (n.kind == Axml.END && !open.isEmpty()) {
                Axml.Node start = open.pop();
                boolean hasFilter = filtered.pop();
                if (!hasFilter || !exportable.contains(start.name)) continue;
                if (Axml.attr(start, "exported") == null) Axml.setBool(start, "exported", true);
            }
        }
    }

    static void neutralizeCloudInit(Axml ax) {
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START) continue;
            if ("provider".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && "com.google.firebase.provider.FirebaseInitProvider".equals(a.raw)) {
                    // shortcut: redirect init provider to base class to prevent startup crash, upgrade to full tag removal if manifest schema enforces
                    a.raw = "android.content.ContentProvider";
                    a.data = 0;
                }
            } else if ("meta-data".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && "com.google.android.gms.version".equals(a.raw)) {
                    a.raw = "disabled.gms.version";
                    a.data = 0;
                }
            }
        }
    }

    static void disableReceivers(Axml ax, boolean autostart, boolean widgets) {
        if (!autostart && !widgets) return;
        Set<String> bootActions = new HashSet<>(Arrays.asList(
                "android.intent.action.BOOT_COMPLETED",
                "android.intent.action.LOCKED_BOOT_COMPLETED",
                "android.intent.action.QUICKBOOT_POWERON"
        ));
        ArrayDeque<Axml.Node> rxStack = new ArrayDeque<>();
        ArrayDeque<Set<String>> actStack = new ArrayDeque<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START && "receiver".equals(n.name)) {
                rxStack.push(n);
                actStack.push(new HashSet<>());
            } else if (n.kind == Axml.START && "action".equals(n.name) && !actStack.isEmpty()) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && a.raw != null) actStack.peek().add(a.raw);
            } else if (n.kind == Axml.END && "receiver".equals(n.name) && !rxStack.isEmpty()) {
                Axml.Node rx = rxStack.pop();
                Set<String> actions = actStack.pop();
                boolean boot = autostart && !Collections.disjoint(actions, bootActions);
                boolean wid = widgets && actions.contains("android.appwidget.action.APPWIDGET_UPDATE");
                if (boot || wid) Axml.setBool(rx, "enabled", false);
            }
        }
    }

    static void disableAppDefaults(Axml ax) {
        Set<String> shared = new HashSet<>(Arrays.asList(
                "android.intent.action.VIEW",
                "android.intent.action.SEND",
                "android.intent.action.SEND_MULTIPLE"
        ));
        List<Axml.Node> filters = new ArrayList<>();
        for (Axml.Node n : ax.nodes) if (n.kind == Axml.START && "intent-filter".equals(n.name)) filters.add(n);
        for (Axml.Node f : filters) {
            List<Axml.Node> sub = ax.subtree(f);
            boolean hasMain = false, hasLauncher = false, hasShared = false;
            for (Axml.Node n : sub) {
                if (n.kind != Axml.START) continue;
                Axml.Attr a = Axml.attr(n, "name");
                String v = a != null ? a.raw : null;
                if ("action".equals(n.name) && v != null) {
                    if ("android.intent.action.MAIN".equals(v)) hasMain = true;
                    if (shared.contains(v)) hasShared = true;
                } else if ("category".equals(n.name) && "android.intent.category.LAUNCHER".equals(v)) {
                    hasLauncher = true;
                }
            }
            if (!(hasMain && hasLauncher) && hasShared) ax.removeElement(f);
        }
    }

    static void disableWearable(Axml ax) {
        List<Axml.Node> snapshot = new ArrayList<>();
        for (Axml.Node n : ax.nodes) if (n.kind == Axml.START) snapshot.add(n);
        for (Axml.Node n : snapshot) {
            if ("uses-feature".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && ("android.hardware.type.watch".equals(a.raw) || "android.software.leanback".equals(a.raw))) {
                    ax.removeElement(n);
                }
            } else if ("meta-data".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && a.raw != null && a.raw.startsWith("com.google.android.wearable.")) {
                    ax.removeElement(n);
                }
            } else if ("intent-filter".equals(n.name)) {
                for (Axml.Node c : ax.subtree(n)) {
                    if (c.kind == Axml.START && "category".equals(c.name)) {
                        Axml.Attr a = Axml.attr(c, "name");
                        if (a != null && "android.intent.category.LEANBACK_LAUNCHER".equals(a.raw)) {
                            ax.removeElement(n);
                            break;
                        }
                    }
                }
            } else if ("service".equals(n.name)) {
                for (Axml.Node c : ax.subtree(n)) {
                    if (c.kind == Axml.START && "action".equals(c.name)) {
                        Axml.Attr a = Axml.attr(c, "name");
                        if (a != null && a.raw != null && a.raw.startsWith("com.google.android.gms.wearable.")) {
                            Axml.setBool(n, "enabled", false);
                            break;
                        }
                    }
                }
            }
        }
    }

    static boolean isCrashName(String s) {
        if (s == null) return false;
        String low = s.toLowerCase(Locale.US);
        return low.contains("crashlytics") || low.contains("crashreport") || low.contains("acra")
                || low.contains("bugsnag") || low.contains("sentry") || low.contains("instabug")
                || low.contains("apteligent") || low.contains("newrelic") || low.contains("counteragent");
    }

    static void disableCrashReporters(Axml ax) {
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START) continue;
            if ("meta-data".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && ("firebase_crashlytics_collection_enabled".equals(a.raw) || isCrashName(a.raw))) {
                    Axml.setBool(n, "value", false);
                }
            } else if ("service".equals(n.name) || "provider".equals(n.name) || "receiver".equals(n.name)) {
                Axml.Attr cls = Axml.attr(n, "name");
                Axml.Attr auth = Axml.attr(n, "authorities");
                if (isCrashName(cls != null ? cls.raw : null) || isCrashName(auth != null ? auth.raw : null)) {
                    Axml.setBool(n, "enabled", false);
                }
            }
        }
    }

    static void patchIcons(ZipFile zip, Axml ax, byte[] arsc, Options opts, Map<String, byte[]> out,
                           Map<String, String> discoveredRoles) throws Exception {
        LinkedHashMap<String, String> wanted = new LinkedHashMap<>();
        if (opts.iconRoles != null) wanted.putAll(opts.iconRoles);
        if (!opts.isSplit && arsc != null) {
            Axml.Node app = ax.element("application");
            if (app != null) {
                for (String attribute : new String[]{"icon", "roundIcon", "logo"}) {
                    Axml.Attr at = Axml.attr(app, attribute);
                    if (at == null || at.type != 0x01) continue;
                    for (String path : Arsc.paths(arsc, at.data)) {
                        if (path == null) continue;
                        if (Icon.isRaster(path)) wanted.putIfAbsent(path, "icon");
                        else if (path.toLowerCase(Locale.US).endsWith(".xml")) addLayers(zip, arsc, path, wanted);
                    }
                }
            }
            for (Axml.Node n : ax.nodes) {
                if (n.kind != Axml.START) continue;
                if (!"activity".equals(n.name) && !"activity-alias".equals(n.name)) continue;
                for (String attribute : new String[]{"icon", "roundIcon"}) {
                    Axml.Attr at = Axml.attr(n, attribute);
                    if (at == null || at.type != 0x01) continue;
                    for (String path : Arsc.paths(arsc, at.data)) {
                        if (path == null) continue;
                        if (Icon.isRaster(path)) wanted.putIfAbsent(path, "icon");
                        else if (path.toLowerCase(Locale.US).endsWith(".xml")) addLayers(zip, arsc, path, wanted);
                    }
                }
            }
        }
        if (discoveredRoles != null) discoveredRoles.putAll(wanted);
        boolean hasBadgeText = opts.badgeText != null && !opts.badgeText.trim().isEmpty();
        boolean drawBadge = opts.badgeIcon || hasBadgeText;
        for (Map.Entry<String, String> e : wanted.entrySet()) {
            String path = e.getKey();
            String role = e.getValue();
            if ("monochrome".equals(role)) continue;
            ZipEntry entry = zip.getEntry(path);
            if (entry == null) continue;
            byte[] bytes;
            try (InputStream in = zip.getInputStream(entry)) {
                bytes = readAll(in);
            }
            boolean tintOnly = "background".equals(role);
            boolean layer = "foreground".equals(role);
            byte[] painted = Icon.paint(bytes, opts.cloneNumber, ICON_STRENGTH,
                    drawBadge && !tintOnly, layer, opts.tintIcon, opts.flipIcon, opts.rotateIcon,
                    opts.badgeText, opts.multiColor, opts.badgeScale);
            if (painted != bytes) out.put(path, painted);
        }
        Log.i("openappcc", "icons painted=" + out.size() + "/" + wanted.size());
    }

    static void addLayers(ZipFile zip, byte[] arsc, String xmlPath, Map<String, String> wanted) {
        ZipEntry entry = zip.getEntry(xmlPath);
        if (entry == null) return;
        try (InputStream in = zip.getInputStream(entry)) {
            Axml doc = Axml.parse(readAll(in));
            for (Axml.Node n : doc.nodes) {
                String role = n.name;
                if (!"background".equals(role) && !"foreground".equals(role) && !"monochrome".equals(role)) continue;
                Axml.Attr d = Axml.attr(n, "drawable");
                if (d == null) continue;
                if (d.type == 0x01 && arsc != null) {
                    for (String sub : Arsc.paths(arsc, d.data)) {
                        if (sub != null && Icon.isRaster(sub)) wanted.putIfAbsent(sub, role);
                    }
                } else if (d.type == 0x03 && d.raw != null && Icon.isRaster(d.raw)) {
                    wanted.putIfAbsent(d.raw, role);
                }
            }
        } catch (Exception ignored) {
        }
    }

    static String extractOriginalCertBase64(File srcApk) {
        try (ZipFile zf = new ZipFile(srcApk)) {
            Enumeration<? extends ZipEntry> entries = zf.entries();
            java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                String low = e.getName().toLowerCase(Locale.US);
                if (low.startsWith("meta-inf/") && (low.endsWith(".rsa") || low.endsWith(".dsa") || low.endsWith(".ec"))) {
                    try (InputStream in = zf.getInputStream(e)) {
                        java.util.Collection<? extends Certificate> certs = cf.generateCertificates(in);
                        if (certs != null && !certs.isEmpty()) {
                            return java.util.Base64.getEncoder().encodeToString(certs.iterator().next().getEncoded());
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            com.android.apksig.ApkVerifier.Result vr = new com.android.apksig.ApkVerifier.Builder(srcApk).build().verify();
            List<X509Certificate> certs = vr.getSignerCertificates();
            if (certs != null && !certs.isEmpty()) {
                return java.util.Base64.getEncoder().encodeToString(certs.get(0).getEncoded());
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    static boolean hasBootstrapProvider(Axml ax) {
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START && "provider".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && "io.openappcc.hook.BootstrapProvider".equals(nm.raw)) return true;
            }
        }
        return false;
    }

    static void removeBootstrapProvider(Axml ax) {
        List<Axml.Node> toRemove = new ArrayList<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START && "provider".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && "io.openappcc.hook.BootstrapProvider".equals(nm.raw)) {
                    toRemove.add(n);
                }
            }
        }
        for (Axml.Node n : toRemove) ax.removeElement(n);
    }

    static void injectBootstrapProvider(Axml ax, String newPackage, boolean exported) {
        int appEnd = -1;
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind == Axml.START && "provider".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && "io.openappcc.hook.BootstrapProvider".equals(nm.raw)) {
                    Axml.setAttr(n, "authorities", newPackage + ".openappcc.bootstrap");
                    Axml.setBool(n, "exported", exported);
                    return;
                }
            }
            if (n.kind == Axml.END && "application".equals(n.name)) {
                appEnd = i;
                break;
            }
        }
        if (appEnd < 0) return;

        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.line = 1;
        start.name = "provider";
        Axml.setAttr(start, "name", "io.openappcc.hook.BootstrapProvider");
        Axml.setAttr(start, "authorities", newPackage + ".openappcc.bootstrap");
        Axml.setBool(start, "exported", exported);
        Axml.setBool(start, "multiprocess", true);
        Axml.setInt(start, "initOrder", Integer.MAX_VALUE);

        Axml.Node end = new Axml.Node();
        end.kind = Axml.END;
        end.line = 1;
        end.name = "provider";

        ax.nodes.add(appEnd, end);
        ax.nodes.add(appEnd, start);
    }

    static boolean needsBootstrapHook(Options opts) {
        return opts != null && !opts.isSplit && (
                opts.spoofSignature
                || opts.spoofAndroidId
                || opts.seedDataFile != null
                || (opts.managerCertSha256 != null && !opts.managerCertSha256.isEmpty())
                || (opts.screenshotMode != null && !opts.screenshotMode.isEmpty())
                || (opts.customLocale != null && !opts.customLocale.isEmpty())
                || (opts.customModel != null && !opts.customModel.isEmpty())
        );
    }

    static String randomAndroidIdHex() {
        byte[] buf = new byte[8];
        new java.security.SecureRandom().nextBytes(buf);
        StringBuilder sb = new StringBuilder(16);
        for (byte b : buf) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    static String sha256Hex(byte[] data) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : digest) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    private static String ownCertSha256(Context ctx) {
        try {
            android.content.pm.PackageInfo pi = ctx.getPackageManager().getPackageInfo(
                    ctx.getPackageName(), android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
            if (pi != null && pi.signingInfo != null) {
                android.content.pm.Signature[] sigs = pi.signingInfo.getApkContentsSigners();
                if (sigs != null && sigs.length > 0) return sha256Hex(sigs[0].toByteArray());
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public static Result clone(Context ctx, File srcApk, File outFile, Options opts) throws Exception {
        Object[] ks = loadKey(ctx);
        if (opts != null && !opts.isSplit && (opts.managerCertSha256 == null || opts.managerCertSha256.isEmpty())) {
            opts.managerCertSha256 = ownCertSha256(ctx);
        }
        if (needsBootstrapHook(opts) && opts.hookDex == null) {
            try (InputStream in = ctx.getAssets().open("hook.dex")) {
                opts.hookDex = readAll(in);
            }
        }
        return cloneWith(srcApk, outFile, (PrivateKey) ks[0], (X509Certificate) ks[1], opts);
    }

    public static Result cloneWith(File srcApk, File outFile, PrivateKey key, X509Certificate cert, Options opts)
            throws Exception {
        if (opts == null) opts = new Options();
        Result result = new Result();
        Result.stage = "open zip";
        ZipFile zip = new ZipFile(srcApk);
        File unsignedFile = null;
        File seedTempFile = null;
        ZipOutputStream out = null;
        try {
            ZipEntry manEntry = zip.getEntry("AndroidManifest.xml");
            if (manEntry == null) throw new IllegalStateException("AndroidManifest.xml missing");
            byte[] manBytes;
            try (InputStream in = zip.getInputStream(manEntry)) {
                manBytes = readAll(in);
            }

            Result.stage = "parse manifest";
            Axml ax = Axml.parse(manBytes);
            Axml.Node manifest = ax.element("manifest");
            if (manifest == null) throw new IllegalStateException("manifest element missing");
            Axml.Attr pkgAttr = Axml.attr(manifest, "package");
            if (pkgAttr == null || pkgAttr.raw == null) throw new IllegalStateException("manifest has no package");

            String oldPackage = pkgAttr.raw;
            Axml.Node prevOrigMeta = findMetaNode(ax, "io.openappcc.ORIGINAL");
            Axml.Attr prevOrigVal = prevOrigMeta != null ? Axml.attr(prevOrigMeta, "value") : null;
            String baseOrigPackage = (prevOrigVal != null && prevOrigVal.raw != null && !prevOrigVal.raw.isEmpty())
                    ? prevOrigVal.raw : oldPackage;
            String newPackage = opts.overridePackage != null && !opts.overridePackage.isEmpty()
                    ? opts.overridePackage
                    : generatePackage(baseOrigPackage, opts.cloneNumber, opts.sameLength);
            result.oldPackage = oldPackage;
            result.newPackage = newPackage;

            ZipEntry arscEntry = zip.getEntry("resources.arsc");
            byte[] arscBytes = null;
            if (arscEntry != null) {
                try (InputStream in = zip.getInputStream(arscEntry)) {
                    arscBytes = readAll(in);
                }
            }

            result.absolutizedClassNames = absolutizeClassNames(ax, oldPackage);
            if (opts.renameClasses) renameManifestClasses(ax, oldPackage, newPackage);
            resolveAuthorityRefs(ax, arscBytes);
            Set<String> protectedClasses = new HashSet<>();
            Set<String> authorityNames = new HashSet<>();
            Set<String> queriedPackages = collectQueriedPackages(ax, oldPackage);
            collectManifestClassesAndAuthorities(ax, protectedClasses, authorityNames);
            if (opts.patchDex && !opts.renameClasses) {
                Enumeration<? extends ZipEntry> dexScan = zip.entries();
                while (dexScan.hasMoreElements()) {
                    ZipEntry de = dexScan.nextElement();
                    if (de.getName().matches("classes\\d*\\.dex")) {
                        try (InputStream din = zip.getInputStream(de)) {
                            Dex.collectTypeClasses(readAll(din), protectedClasses);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
            protectedClasses.removeAll(authorityNames);
            result.renamedAttributes = renameIdentity(ax, oldPackage, newPackage);
            if (opts.stripSharedUid) stripSharedUid(ax);

            boolean hookReady = false;
            boolean hasSeedData = false;
            if (!opts.isSplit) {
                forceRebase(ax, newPackage, result.warnings, result.forcedPairs);
                stampClone(ax, opts.cloneNumber, baseOrigPackage);
                Axml.Node prevSig = findMetaNode(ax, "io.openappcc.ORIGINAL_SIG");
                Axml.Attr prevSigVal = prevSig != null ? Axml.attr(prevSig, "value") : null;
                String savedOrigSig = (prevSigVal != null && prevSigVal.raw != null && !prevSigVal.raw.isEmpty())
                        ? prevSigVal.raw : null;
                for (String hk : new String[]{
                        "io.openappcc.ORIGINAL_SIG", "io.openappcc.ANDROID_ID",
                        "io.openappcc.SCREENSHOTS", "io.openappcc.LOCALE",
                        "io.openappcc.BUILD_MODEL", "io.openappcc.MANAGER_CERT"}) {
                    Axml.Node hn = findMetaNode(ax, hk);
                    if (hn != null) Axml.setAttr(hn, "value", "");
                }
                boolean hasMgrCert = opts.managerCertSha256 != null && !opts.managerCertSha256.isEmpty();
                if (opts.seedDataFile != null) {
                    Result.stage = "normalize seed data";
                    File seedParent = outFile.getParentFile();
                    if (seedParent != null && !seedParent.exists()) seedParent.mkdirs();
                    seedTempFile = new File(seedParent, "seed_norm_" + System.nanoTime() + ".zip");
                    AppData.normalizeZip(opts.seedDataFile, seedTempFile, baseOrigPackage, newPackage, queriedPackages);
                    hasSeedData = true;
                }
                if (needsBootstrapHook(opts) && opts.hookDex != null) {
                    if (opts.spoofSignature) {
                        String sigB64 = savedOrigSig != null ? savedOrigSig : extractOriginalCertBase64(srcApk);
                        if (sigB64 != null) {
                            upsertMetaStr(ax, "io.openappcc.ORIGINAL_SIG", sigB64);
                            hookReady = true;
                        } else {
                            result.warnings.add("spoofSignature skipped: could not read original signer cert");
                        }
                    }
                    if (opts.spoofAndroidId) {
                        upsertMetaStr(ax, "io.openappcc.ANDROID_ID", randomAndroidIdHex());
                        hookReady = true;
                    }
                    if (opts.screenshotMode != null && !opts.screenshotMode.isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.SCREENSHOTS", opts.screenshotMode);
                        hookReady = true;
                    }
                    if (opts.customLocale != null && !opts.customLocale.isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.LOCALE", opts.customLocale);
                        hookReady = true;
                    }
                    if (opts.customModel != null && !opts.customModel.isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.BUILD_MODEL", opts.customModel);
                        hookReady = true;
                    }
                    if (hasMgrCert) {
                        upsertMetaStr(ax, "io.openappcc.MANAGER_CERT", opts.managerCertSha256.toLowerCase(Locale.US));
                        hookReady = true;
                    }
                    if (hasSeedData) {
                        hookReady = true;
                    }
                    if (hookReady) {
                        injectBootstrapProvider(ax, newPackage, hasMgrCert);
                    } else {
                        removeBootstrapProvider(ax);
                    }
                } else {
                    removeBootstrapProvider(ax);
                }

                if (opts.customLabel != null && !opts.customLabel.isEmpty()) {
                    Axml.Node app = ax.element("application");
                    if (app != null) {
                        Axml.Attr before = Axml.attr(app, "label");
                        result.oldLabel = before == null ? null : before.raw;
                        Axml.setAttr(app, "label", opts.customLabel);
                    }
                    setLauncherLabels(ax, opts.customLabel);
                }
                if (opts.customVersionName != null && !opts.customVersionName.isEmpty()) {
                    Axml.setAttr(manifest, "versionName", opts.customVersionName);
                }

                Axml.Node sdk = ax.element("uses-sdk");
                Axml.Attr sdkAttr = sdk == null ? null : Axml.attr(sdk, "targetSdkVersion");
                int effectiveSdk = sdkAttr != null ? sdkAttr.data : 0;
                result.targetSdkFrom = effectiveSdk;
                result.targetSdkTo = effectiveSdk;
                if (opts.minTargetSdk > 0 && effectiveSdk > 0 && effectiveSdk < opts.minTargetSdk && sdk != null) {
                    Axml.setInt(sdk, "targetSdkVersion", opts.minTargetSdk);
                    effectiveSdk = opts.minTargetSdk;
                    result.targetSdkTo = effectiveSdk;
                }
                if (effectiveSdk >= 31) addExportedForFilters(ax);
                if (opts.standalone) neutralizeCloudInit(ax);
                disableReceivers(ax, opts.noAutostart, opts.noWidgets);
                if (opts.rotationLock != null) {
                    int orient = "landscape".equals(opts.rotationLock) ? 0 : 1;
                    for (Axml.Node n : ax.nodes) {
                        if (n.kind == Axml.START && ("activity".equals(n.name) || "activity-alias".equals(n.name))) {
                            Axml.setInt(n, "screenOrientation", orient);
                        }
                    }
                }
                if (opts.excludeRecents) {
                    for (Axml.Node n : ax.nodes) {
                        if (n.kind == Axml.START && ("activity".equals(n.name) || "activity-alias".equals(n.name))) {
                            Axml.setBool(n, "excludeFromRecents", true);
                        }
                    }
                }
                Axml.Node app = ax.element("application");
                if (app != null) {
                    app.attrs.removeIf(a -> "testOnly".equals(a.name));
                    if (opts.debuggable) Axml.setBool(app, "debuggable", true);
                    if (opts.noBackup) Axml.setBool(app, "allowBackup", false);
                    if (opts.compressNativeLibs) Axml.setBool(app, "extractNativeLibs", true);
                }
                for (Axml.Node n : ax.nodes) {
                    if (n.kind == Axml.START && "meta-data".equals(n.name)) {
                        Axml.Attr na = Axml.attr(n, "name");
                        if (na != null && na.raw != null && na.raw.startsWith("io.openappcc.")) continue;
                        Axml.Attr va = Axml.attr(n, "value");
                        if (va != null && va.type == 0x03 && oldPackage.equals(va.raw)) {
                            va.raw = newPackage;
                            va.data = 0;
                        }
                    }
                }
                if (opts.noAppDefaults) disableAppDefaults(ax);
                if (opts.noWearable) disableWearable(ax);
                if (opts.noCrashReporters) disableCrashReporters(ax);
            }

            Result.stage = "serialize manifest";
            byte[] newManifest = ax.toBytes();

            Map<String, byte[]> iconPatches = new LinkedHashMap<>();
            boolean wantsIconEdit = opts.tintIcon || opts.badgeIcon || opts.flipIcon || (opts.rotateIcon % 360 != 0)
                    || (opts.badgeText != null && !opts.badgeText.trim().isEmpty());
            if (wantsIconEdit && ((!opts.isSplit && arscBytes != null) || (opts.iconRoles != null && !opts.iconRoles.isEmpty()))) {
                Result.stage = "paint icons";
                patchIcons(zip, ax, arscBytes, opts, iconPatches, result.iconRoles);
                result.iconFiles = iconPatches.size();
            }

            if (outFile.getParentFile() != null && !outFile.getParentFile().exists()) {
                outFile.getParentFile().mkdirs();
            }
            unsignedFile = new File(outFile.getParentFile(), outFile.getName() + ".unsigned");
            Counting counting = new Counting(new BufferedOutputStream(new FileOutputStream(unsignedFile), 1 << 16));
            out = new ZipOutputStream(counting);
            out.setLevel(9);

            byte[] copyBuf = new byte[65536];
            int maxDexIdx = 0;
            boolean replacedHookDex = false;
            boolean sawNativeLibs = false;
            boolean hasDexMeta = zip.getEntry("assets/secondary-program-dex-jars/metadata.txt") != null;
            String targetAbi = opts.keepAbi;
            if ((targetAbi == null || targetAbi.isEmpty()) && opts.keepDeviceAbiOnly) {
                String[] abis = android.os.Build.SUPPORTED_ABIS;
                if (abis != null && abis.length > 0) targetAbi = abis[0];
            }
            boolean filterAbi = false;
            if (targetAbi != null && !targetAbi.isEmpty()) {
                String wantPrefix = "lib/" + targetAbi + "/";
                Enumeration<? extends ZipEntry> scan = zip.entries();
                while (scan.hasMoreElements()) {
                    if (scan.nextElement().getName().startsWith(wantPrefix)) {
                        filterAbi = true;
                        break;
                    }
                }
            }
            String keepAbiPrefix = filterAbi ? "lib/" + targetAbi + "/" : null;
            Map<String, String> dexFileSha1 = new LinkedHashMap<>();
            byte[] deferredDexMetaRaw = null;
            Enumeration<? extends ZipEntry> it = zip.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                String name = e.getName();
                if (name.endsWith("/") || isSignatureFile(name)) continue;
                if (hasSeedData && ("assets/" + AppData.SEED_ASSET).equals(name)) continue;
                if ((opts.patchDex || hookReady)
                        && ("assets/dexopt/baseline.prof".equals(name) || "assets/dexopt/baseline.profm".equals(name))) {
                    continue;
                }
                if (keepAbiPrefix != null && name.startsWith("lib/") && !name.startsWith(keepAbiPrefix)) {
                    continue;
                }
                if (name.startsWith("lib/") && name.endsWith(".so")) {
                    sawNativeLibs = true;
                }
                if (opts.patchDex && "assets/secondary-program-dex-jars/metadata.txt".equals(name)) {
                    try (InputStream in = zip.getInputStream(e)) {
                        deferredDexMetaRaw = readAll(in);
                    }
                    continue;
                }
                boolean isDexFile = name.matches("classes\\d*\\.dex");
                if (isDexFile) {
                    String num = name.substring(7, name.length() - 4);
                    int idx = num.isEmpty() ? 1 : Integer.parseInt(num);
                    if (idx > maxDexIdx) maxDexIdx = idx;
                }

                boolean isManifest = "AndroidManifest.xml".equals(name);
                boolean isArsc = "resources.arsc".equals(name);
                boolean isDex = opts.patchDex && isDexFile;
                boolean isResXml = name.startsWith("res/") && name.endsWith(".xml");
                boolean deflateSo = opts.compressNativeLibs && name.startsWith("lib/") && name.endsWith(".so");
                boolean store = isArsc || (!deflateSo && e.getMethod() == ZipEntry.STORED);

                byte[] data = null;
                if (isManifest) {
                    data = newManifest;
                } else if (isArsc) {
                    Result.stage = "resources.arsc";
                    data = Arsc.renamePackage(arscBytes, oldPackage, newPackage, protectedClasses, opts.renameClasses, queriedPackages);
                } else if (isDexFile && (e.getSize() < 262144 || e.getSize() < 0)) {
                    try (InputStream in = zip.getInputStream(e)) {
                        data = readAll(in);
                    }
                    if (Dex.isBootstrapHookDex(data)) {
                        if (hookReady && opts.hookDex != null) {
                            data = opts.hookDex;
                            replacedHookDex = true;
                        }
                        if (hasDexMeta) {
                            java.security.MessageDigest sha1 = java.security.MessageDigest.getInstance("SHA-1");
                            byte[] dg = sha1.digest(data);
                            StringBuilder hex = new StringBuilder(40);
                            for (byte b : dg) hex.append(String.format(Locale.US, "%02x", b & 0xff));
                            dexFileSha1.put(name, hex.toString());
                        }
                    } else if (isDex) {
                        Result.stage = "dex " + name;
                        Dex.Result dr = Dex.patch(data, oldPackage, newPackage, result.forcedPairs,
                                opts.renameClasses, protectedClasses, authorityNames, queriedPackages);
                        data = dr.bytes;
                        result.dexStringsPatched += dr.replaced;
                        result.dexStringsSkipped += dr.skipped;
                        if (hasDexMeta) {
                            java.security.MessageDigest sha1 = java.security.MessageDigest.getInstance("SHA-1");
                            byte[] dg = sha1.digest(data);
                            StringBuilder hex = new StringBuilder(40);
                            for (byte b : dg) hex.append(String.format(Locale.US, "%02x", b & 0xff));
                            dexFileSha1.put(name, hex.toString());
                        }
                    }
                } else if (isDex) {
                    Result.stage = "dex " + name;
                    try (InputStream in = zip.getInputStream(e)) {
                        data = readAll(in);
                    }
                    Dex.Result dr = Dex.patch(data, oldPackage, newPackage, result.forcedPairs,
                            opts.renameClasses, protectedClasses, authorityNames, queriedPackages);
                    data = dr.bytes;
                    result.dexStringsPatched += dr.replaced;
                    result.dexStringsSkipped += dr.skipped;
                    if (hasDexMeta) {
                        java.security.MessageDigest sha1 = java.security.MessageDigest.getInstance("SHA-1");
                        byte[] dg = sha1.digest(data);
                        StringBuilder hex = new StringBuilder(40);
                        for (byte b : dg) hex.append(String.format(Locale.US, "%02x", b & 0xff));
                        dexFileSha1.put(name, hex.toString());
                    }
                } else if (isResXml) {
                    try (InputStream in = zip.getInputStream(e)) {
                        data = patchResXml(readAll(in), oldPackage, newPackage, opts.renameClasses);
                    }
                }

                byte[] iconPatch = iconPatches.get(name);
                if (iconPatch != null) data = iconPatch;

                ZipEntry ne = new ZipEntry(name);
                Result.stage = "zip " + name;
                if (store) {
                    long size;
                    CRC32 crc = new CRC32();
                    if (data != null) {
                        size = data.length;
                        crc.update(data);
                    } else {
                        size = 0;
                        try (InputStream in = zip.getInputStream(e)) {
                            int r;
                            while ((r = in.read(copyBuf)) > 0) {
                                crc.update(copyBuf, 0, r);
                                size += r;
                            }
                        }
                    }
                    ne.setMethod(ZipEntry.STORED);
                    ne.setSize(size);
                    ne.setCompressedSize(size);
                    ne.setCrc(crc.getValue());
                    int align = name.endsWith(".so") ? 16384 : 4;
                    long base = counting.count + 30 + name.getBytes(StandardCharsets.UTF_8).length;
                    int pad = (int) ((align - (base % align)) % align);
                    if (pad > 0 && pad < 4) pad += align;
                    if (pad >= 4) {
                        byte[] extra = new byte[pad];
                        int len = pad - 4;
                        extra[2] = (byte) (len & 0xff);
                        extra[3] = (byte) ((len >>> 8) & 0xff);
                        ne.setExtra(extra);
                    }
                }
                out.putNextEntry(ne);
                if (data != null) {
                    out.write(data);
                } else {
                    try (InputStream in = zip.getInputStream(e)) {
                        int r;
                        while ((r = in.read(copyBuf)) > 0) out.write(copyBuf, 0, r);
                    }
                }
                out.closeEntry();
            }
            if (deferredDexMetaRaw != null) {
                String metaText = new String(deferredDexMetaRaw, StandardCharsets.UTF_8);
                StringBuilder updatedMeta = new StringBuilder(metaText.length());
                for (String line : metaText.split("\n", -1)) {
                    String trimmed = line.trim();
                    String[] parts = trimmed.isEmpty() ? new String[0] : trimmed.split("\\s+");
                    if (parts.length >= 3 && dexFileSha1.containsKey(parts[0])) {
                        boolean cr = line.endsWith("\r");
                        updatedMeta.append(parts[0]).append(' ').append(dexFileSha1.get(parts[0]));
                        for (int k = 2; k < parts.length; k++) updatedMeta.append(' ').append(parts[k]);
                        if (cr) updatedMeta.append('\r');
                    } else {
                        updatedMeta.append(line);
                    }
                    updatedMeta.append('\n');
                }
                if (!metaText.endsWith("\n") && updatedMeta.length() > 0) {
                    updatedMeta.setLength(updatedMeta.length() - 1);
                }
                out.putNextEntry(new ZipEntry("assets/secondary-program-dex-jars/metadata.txt"));
                out.write(updatedMeta.toString().getBytes(StandardCharsets.UTF_8));
                out.closeEntry();
            }
            if (hasSeedData && seedTempFile != null) {
                Result.stage = "zip assets/" + AppData.SEED_ASSET;
                out.putNextEntry(new ZipEntry("assets/" + AppData.SEED_ASSET));
                try (FileInputStream sIn = new FileInputStream(seedTempFile)) {
                    byte[] sBuf = new byte[65536];
                    int sr;
                    while ((sr = sIn.read(sBuf)) > 0) out.write(sBuf, 0, sr);
                }
                out.closeEntry();
            }
            if (opts.renameClasses && sawNativeLibs) {
                result.warnings.add("renameClasses enabled with native .so libraries: JNI symbols may fail with UnsatisfiedLinkError");
            }
            if (hookReady && opts.hookDex != null && !replacedHookDex) {
                String hookName = "classes" + (maxDexIdx + 1) + ".dex";
                Result.stage = "zip " + hookName;
                out.putNextEntry(new ZipEntry(hookName));
                out.write(opts.hookDex);
                out.closeEntry();
            }
            out.finish();
            out.flush();
            out.close();
            out = null;
            zip.close();
            zip = null;
            arscBytes = null;
            newManifest = null;
            iconPatches.clear();
            protectedClasses.clear();
            authorityNames.clear();
            dexFileSha1.clear();

            Result.stage = "sign";
            com.android.apksig.ApkSigner.SignerConfig signerConfig =
                    new com.android.apksig.ApkSigner.SignerConfig.Builder(SigningConfig.KS_ALIAS, key, Collections.singletonList(cert))
                            .build();
            new com.android.apksig.ApkSigner.Builder(Collections.singletonList(signerConfig))
                    .setInputApk(unsignedFile)
                    .setOutputApk(outFile)
                    .setV1SigningEnabled(true)
                    .setV2SigningEnabled(true)
                    .setV3SigningEnabled(true)
                    .build()
                    .sign();
            Result.stage = "signed";
            if (!unsignedFile.delete()) unsignedFile.deleteOnExit();

            result.file = outFile;
            return result;
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (Exception ignored) {
                }
            }
            if (zip != null) {
                try {
                    zip.close();
                } catch (Exception ignored) {
                }
            }
            if (unsignedFile != null && unsignedFile.exists() && !unsignedFile.delete()) {
                unsignedFile.deleteOnExit();
            }
            if (seedTempFile != null && seedTempFile.exists() && !seedTempFile.delete()) {
                seedTempFile.deleteOnExit();
            }
        }
    }
}
