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
    private static final String CLONE_KEYS_DIR = "clone_keys";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String MASTER_KEY_ALIAS = "io.openappcc.clone_keys.master.v1";
    private static final byte[] VAULT_PLAIN_MAGIC = {'O', 'A', 'V', '1'};
    private static final byte[] VAULT_ENC_MAGIC = {'O', 'A', 'E', '1'};
    private static final String DEFAULT_SIGNER_NAME = "clone";
    private static final Object KEY_RING_LOCK = new Object();
    private static final int MAX_VAULT_P12_BYTES = 1024 * 1024;
    private static final int MAX_SPLIT_ENTRIES = 50_000;
    private static final int MAX_MANIFEST_BYTES = 16 * 1024 * 1024;

    public static final class KeyPasswordRequiredException extends Exception {
        public KeyPasswordRequiredException(String message) {
            super(message);
        }
    }

    public static final class ImportedKeyResult {
        public String sha256Hex;
        public int totalKeys;
        public boolean alreadyPresent;
    }

    private static final class KeyEntry {
        final String alias;
        final PrivateKey key;
        final X509Certificate cert;
        final byte[] certBytes;
        final String sha256Hex;

        KeyEntry(String alias, PrivateKey key, X509Certificate cert, byte[] certBytes, String sha256Hex) {
            this.alias = alias;
            this.key = key;
            this.cert = cert;
            this.certBytes = certBytes;
            this.sha256Hex = sha256Hex;
        }
    }

    static final class RawKeyRecord {
        final byte[] p12Bytes;
        final String alias;
        final String pass;
        final KeyEntry entry;

        RawKeyRecord(byte[] p12Bytes, String alias, String pass, KeyEntry entry) {
            this.p12Bytes = p12Bytes;
            this.alias = alias;
            this.pass = pass;
            this.entry = entry;
        }
    }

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
        public String customVersionCode;
        public boolean largeHeap = false;
        public String supportsRtl; // null, "true", "false"
        public boolean maxAspect = false;
        public boolean resizeableActivity = false;
        public boolean disableHardwareAccel = false;
        public int installLocation = -1; // -1 keep, 0 auto, 2 preferExternal
        public boolean stripInternet = false;
        public boolean stripNotifications = false;
        public boolean noCleartextTraffic = false;
        public boolean webViewOptOut = false;
        public int iconPadding = 0; // 0..25 percent
        public boolean removeLauncherIcon = false;
        public boolean stripCameraMic = false;
        public boolean stripWakeNfcUsb = false;
        public boolean noRelayoutOnRotate = false;
        public boolean showOnLockScreen = false;
        public boolean enablePip = false;
        public boolean singleProcess = false;
        public boolean keepScreenOn = false;
        public boolean immersiveMode = false;
        public boolean clearCacheOnExit = false;
        public boolean webViewDebug = false;
        public String jvmProxy;
        public String buildProps;
        public File customIconFile;
        public boolean forceCloseOnExit = false;
        public String lockPinHash; // saltHex:sha256Hex
        public boolean biometricLock = false;
        public boolean exposeDocumentsProvider = false;
        public boolean trustUserCa = false;
        public boolean isSplit = false;
        public String overridePackage;
        public Map<String, String> iconRoles;
        public int iconSaturation = 100; // 0..200 (100 = unchanged)
        public boolean invertIcon = false;
        public boolean flipIconVertical = false;
        public String cloneNote;
        public boolean confirmExit = false;
        public String statusBarColor;
        public String navBarColor;
        public int screenBrightness = -1; // -1 off, 1..100
        public int fontScalePct = 100; // 75..150 (100 = off)
        public String welcomeMessage;
        public String customUserAgent;
        public String expiryDate; // YYYY-MM-DD
        public boolean incognitoKeyboard = false;
        public boolean minimizeOnBack = false;
        public int exitTimerMinutes = 0;
        public boolean muteNotifications = false;
        public boolean v1SigningOnly = false;
        public boolean ignoreCrashes = false;
        public boolean disableStrictMode = false;
        public int clipboardTimeoutSec = 0;
        public boolean disableCustomTabs = false;
        public String documentLaunchMode; // null, "intoExisting", "always", "never"
        public boolean useCloneIndex = false;
        public int displayBadgeNumber = 0;
        public boolean flattenAdaptiveIcon = false;
        public boolean freeformWindow = false;
        public String forceDarkMode = null;
        public String displayCutoutMode = null;
        public String customStripPermissions = null;
        public boolean forceCopyText = false;
        public boolean disableShareActions = false;
        public boolean decoyCalculator = false;
        public boolean hideNotificationDots = false;
        public boolean stripNotificationActions = false;
        public boolean muteAudioOnStart = false;
        public boolean restoreSeedOnStart = false;
        public String deleteOnExitPaths = null;
        public boolean requestAllFilesAccess = false;
        public boolean autoStartOnBoot = false;
        public String exitBroadcastAction = null;
        public boolean lowMemoryMode = false;
        public boolean tvLeanbackSupport = false;
        public String transitionAnim = null;
        public String lockPatternHash = null;
        public String lockOtpSecret = null;
        public boolean lockOtpEnabled = false;
        public boolean enablePrefsInspector = false;
        public boolean quickSettingsTile = false;
        public String notifColor = null;
        public boolean notifNoVibrate = false;
        public int notifVisibility = -99;
        public boolean inAppBrowser = false;
        public boolean hookShortcuts = false;
        public boolean directBootAware = false;
        public boolean mergeSplits = false;
        public boolean earlyAppComponentFactory = false;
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
        try {
            try (InputStream in = ctx.getAssets().open(KS_ASSET)) {
                ks.load(in, ksPass);
            }
            String alias = SigningConfig.KS_ALIAS;
            if (alias == null || alias.isEmpty() || !ks.isKeyEntry(alias)) {
                alias = DEFAULT_SIGNER_NAME;
            }
            PrivateKey key = (PrivateKey) ks.getKey(alias, ksPass);
            Certificate cert = ks.getCertificate(alias);
            return new Object[]{key, cert, alias};
        } finally {
            Arrays.fill(ksPass, '\0');
        }
    }

    private static javax.crypto.SecretKey generateMasterKey(boolean strongBox) throws Exception {
        javax.crypto.KeyGenerator kg = javax.crypto.KeyGenerator.getInstance(
                android.security.keystore.KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        android.security.keystore.KeyGenParameterSpec.Builder b =
                new android.security.keystore.KeyGenParameterSpec.Builder(
                        MASTER_KEY_ALIAS,
                        android.security.keystore.KeyProperties.PURPOSE_ENCRYPT
                                | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setRandomizedEncryptionRequired(true);
        if (strongBox) {
            b.setIsStrongBoxBacked(true);
        }
        kg.init(b.build());
        return kg.generateKey();
    }

    private static javax.crypto.SecretKey getOrCreateVaultMasterKey() {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (ks.containsAlias(MASTER_KEY_ALIAS)) {
                java.security.Key k = ks.getKey(MASTER_KEY_ALIAS, null);
                if (k instanceof javax.crypto.SecretKey) {
                    return (javax.crypto.SecretKey) k;
                }
            }
            try {
                return generateMasterKey(true);
            } catch (Throwable sbEx) {
                Log.w("openappcc.Cloner", "StrongBox master key unavailable; falling back to TEE", sbEx);
                return generateMasterKey(false);
            }
        } catch (Throwable ksEx) {
            Log.w("openappcc.Cloner", "AndroidKeyStore master key unavailable", ksEx);
            return null;
        }
    }

    public static boolean isKeyRingHardwareProtected() {
        return getOrCreateVaultMasterKey() != null;
    }

    static byte[] sealVaultBytes(javax.crypto.SecretKey masterKey, String baseName,
                                 byte[] p12Bytes, String alias, String pass) throws Exception {
        if (p12Bytes == null || p12Bytes.length > MAX_VAULT_P12_BYTES) {
            throw new IllegalArgumentException("Vault keystore size invalid or exceeds limit");
        }
        byte[] aliasBytes = (alias != null ? alias : "").getBytes(StandardCharsets.UTF_8);
        byte[] passBytes = (pass != null ? pass : "").getBytes(StandardCharsets.UTF_8);
        if (aliasBytes.length > 65535 || passBytes.length > 65535) {
            Arrays.fill(aliasBytes, (byte) 0);
            Arrays.fill(passBytes, (byte) 0);
            throw new IllegalArgumentException("Vault metadata field too long");
        }
        ByteArrayOutputStream plainOut = new ByteArrayOutputStream(12 + aliasBytes.length + passBytes.length + p12Bytes.length);
        java.io.DataOutputStream dos = new java.io.DataOutputStream(plainOut);
        dos.write(VAULT_PLAIN_MAGIC);
        dos.writeShort(aliasBytes.length);
        dos.write(aliasBytes);
        dos.writeShort(passBytes.length);
        dos.write(passBytes);
        dos.writeInt(p12Bytes.length);
        dos.write(p12Bytes);
        dos.flush();
        byte[] plain = plainOut.toByteArray();
        try {
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, masterKey);
            cipher.updateAAD(baseName.getBytes(StandardCharsets.UTF_8));
            byte[] iv = cipher.getIV();
            if (iv == null || iv.length < 12 || iv.length > 32) {
                throw new IllegalStateException("Unexpected GCM IV length");
            }
            byte[] ct = cipher.doFinal(plain);
            ByteArrayOutputStream out = new ByteArrayOutputStream(5 + iv.length + ct.length);
            out.write(VAULT_ENC_MAGIC);
            out.write(iv.length);
            out.write(iv);
            out.write(ct);
            return out.toByteArray();
        } finally {
            Arrays.fill(plain, (byte) 0);
            Arrays.fill(aliasBytes, (byte) 0);
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static RawKeyRecord openVaultBytes(javax.crypto.SecretKey masterKey, String baseName, byte[] encBytes) throws Exception {
        if (encBytes == null || encBytes.length < 5 + 12 + 16) {
            throw new IllegalStateException("Vault file truncated");
        }
        for (int i = 0; i < VAULT_ENC_MAGIC.length; i++) {
            if (encBytes[i] != VAULT_ENC_MAGIC[i]) {
                throw new IllegalStateException("Invalid vault header");
            }
        }
        int ivLen = encBytes[4] & 0xff;
        if (ivLen < 12 || ivLen > 32 || 5 + ivLen + 16 > encBytes.length) {
            throw new IllegalStateException("Invalid vault IV");
        }
        byte[] iv = Arrays.copyOfRange(encBytes, 5, 5 + ivLen);
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.DECRYPT_MODE, masterKey, new javax.crypto.spec.GCMParameterSpec(128, iv));
        cipher.updateAAD(baseName.getBytes(StandardCharsets.UTF_8));
        byte[] plain = cipher.doFinal(encBytes, 5 + ivLen, encBytes.length - 5 - ivLen);
        byte[] aliasBytes = null;
        byte[] passBytes = null;
        try {
            if (plain.length < 12) throw new IllegalStateException("Vault payload truncated");
            for (int i = 0; i < VAULT_PLAIN_MAGIC.length; i++) {
                if (plain[i] != VAULT_PLAIN_MAGIC[i]) {
                    throw new IllegalStateException("Invalid vault payload magic");
                }
            }
            java.io.DataInputStream dis = new java.io.DataInputStream(
                    new java.io.ByteArrayInputStream(plain, 4, plain.length - 4));
            int aliasLen = dis.readUnsignedShort();
            aliasBytes = new byte[aliasLen];
            dis.readFully(aliasBytes);
            int passLen = dis.readUnsignedShort();
            passBytes = new byte[passLen];
            dis.readFully(passBytes);
            int p12Len = dis.readInt();
            if (p12Len < 0 || p12Len > MAX_VAULT_P12_BYTES || p12Len > plain.length) {
                throw new IllegalStateException("Invalid vault keystore length");
            }
            byte[] p12Bytes = new byte[p12Len];
            dis.readFully(p12Bytes);
            String alias = new String(aliasBytes, StandardCharsets.UTF_8);
            String pass = new String(passBytes, StandardCharsets.UTF_8);
            KeyEntry entry = loadKeyEntry(p12Bytes, alias, pass);
            if (entry == null) throw new IllegalStateException("Corrupt vault keystore entry");
            return new RawKeyRecord(p12Bytes, entry.alias, pass, entry);
        } finally {
            Arrays.fill(plain, (byte) 0);
            if (aliasBytes != null) Arrays.fill(aliasBytes, (byte) 0);
            if (passBytes != null) Arrays.fill(passBytes, (byte) 0);
        }
    }

    static void secureDelete(File f) {
        if (f == null || !f.isFile()) return;
        try {
            long remaining = f.length();
            if (remaining > 0) {
                byte[] zeros = new byte[4096];
                try (FileOutputStream fos = new FileOutputStream(f)) {
                    while (remaining > 0) {
                        int n = (int) Math.min(remaining, zeros.length);
                        fos.write(zeros, 0, n);
                        remaining -= n;
                    }
                    fos.getFD().sync();
                }
            }
        } catch (Throwable t) {
            Log.w("openappcc.Cloner", "secureDelete overwrite failed for " + f.getName(), t);
        }
        f.delete();
    }

    private static byte[] derLen(int len) {
        if (len < 0x80) return new byte[]{(byte) len};
        ByteArrayOutputStream out = new ByteArrayOutputStream(5);
        int tmp = len;
        byte[] buf = new byte[4];
        int n = 0;
        while (tmp > 0) {
            buf[n++] = (byte) (tmp & 0xff);
            tmp >>>= 8;
        }
        out.write(0x80 | n);
        for (int i = n - 1; i >= 0; i--) out.write(buf[i]);
        return out.toByteArray();
    }

    private static byte[] derWrap(int tag, byte[] content) {
        byte[] lenBytes = derLen(content.length);
        byte[] out = new byte[1 + lenBytes.length + content.length];
        out[0] = (byte) tag;
        System.arraycopy(lenBytes, 0, out, 1, lenBytes.length);
        System.arraycopy(content, 0, out, 1 + lenBytes.length, content.length);
        return out;
    }

    private static byte[] derConcat(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) total += p.length;
        byte[] out = new byte[total];
        int pos = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }

    private static byte[] derSeq(byte[]... parts) {
        return derWrap(0x30, derConcat(parts));
    }

    private static byte[] derSet(byte[]... parts) {
        return derWrap(0x31, derConcat(parts));
    }

    private static byte[] derOid(byte[] oidBytes) {
        return derWrap(0x06, oidBytes);
    }

    private static byte[] derInt(java.math.BigInteger v) {
        return derWrap(0x02, v.toByteArray());
    }

    private static byte[] derBitString(byte[] data) {
        byte[] content = new byte[data.length + 1];
        content[0] = 0x00;
        System.arraycopy(data, 0, content, 1, data.length);
        return derWrap(0x03, content);
    }

    private static byte[] derUtf8(String s) {
        return derWrap(0x0c, s.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] derTime(long millis) {
        java.util.Calendar cal = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC"));
        cal.setTimeInMillis(millis);
        int year = cal.get(java.util.Calendar.YEAR);
        int mon = cal.get(java.util.Calendar.MONTH) + 1;
        int day = cal.get(java.util.Calendar.DAY_OF_MONTH);
        int hr = cal.get(java.util.Calendar.HOUR_OF_DAY);
        int min = cal.get(java.util.Calendar.MINUTE);
        int sec = cal.get(java.util.Calendar.SECOND);
        if (year < 2050) {
            String ts = String.format(Locale.US, "%02d%02d%02d%02d%02d%02dZ",
                    year % 100, mon, day, hr, min, sec);
            return derWrap(0x17, ts.getBytes(StandardCharsets.US_ASCII));
        }
        String ts = String.format(Locale.US, "%04d%02d%02d%02d%02d%02dZ",
                year, mon, day, hr, min, sec);
        return derWrap(0x18, ts.getBytes(StandardCharsets.US_ASCII));
    }

    static RawKeyRecord generateDeviceKeyPairP12() throws Exception {
        java.security.SecureRandom rng = new java.security.SecureRandom();
        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, rng);
        java.security.KeyPair kp = kpg.generateKeyPair();

        byte[] idBytes = new byte[4];
        rng.nextBytes(idBytes);
        StringBuilder idHex = new StringBuilder(8);
        for (byte b : idBytes) idHex.append(String.format(Locale.US, "%02x", b & 0xff));

        byte[] version = derWrap(0xa0, derInt(java.math.BigInteger.valueOf(2)));
        byte[] serial = derInt(new java.math.BigInteger(127, rng).setBit(126));
        byte[] sha256RsaAlg = derSeq(
                derOid(new byte[]{0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x0b}),
                new byte[]{0x05, 0x00});
        byte[] dn = derSeq(
                derSet(derSeq(derOid(new byte[]{0x55, 0x04, 0x03}), derUtf8("openappcc-device-" + idHex))),
                derSet(derSeq(derOid(new byte[]{0x55, 0x04, 0x0a}), derUtf8("openappcc"))));
        long now = System.currentTimeMillis();
        byte[] validity = derSeq(
                derTime(now - 86_400_000L),
                derTime(now + 30L * 365L * 86_400_000L));
        byte[] spki = kp.getPublic().getEncoded();
        byte[] basicConstraints = derSeq(
                derOid(new byte[]{0x55, 0x1d, 0x13}),
                new byte[]{0x01, 0x01, (byte) 0xff},
                derWrap(0x04, derSeq()));
        byte[] keyUsage = derSeq(
                derOid(new byte[]{0x55, 0x1d, 0x0f}),
                new byte[]{0x01, 0x01, (byte) 0xff},
                derWrap(0x04, new byte[]{0x03, 0x02, 0x07, (byte) 0x80}));
        byte[] extensions = derWrap(0xa3, derSeq(basicConstraints, keyUsage));
        byte[] tbs = derSeq(version, serial, sha256RsaAlg, dn, validity, dn, spki, extensions);

        java.security.Signature sig = java.security.Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(tbs);
        byte[] sigBytes = sig.sign();
        byte[] certDer = derSeq(tbs, sha256RsaAlg, derBitString(sigBytes));

        java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(certDer));
        cert.verify(kp.getPublic());

        byte[] pwRaw = new byte[16];
        rng.nextBytes(pwRaw);
        StringBuilder pwSb = new StringBuilder(32);
        for (byte b : pwRaw) pwSb.append(String.format(Locale.US, "%02x", b & 0xff));
        String randomPass = pwSb.toString();
        char[] pwChars = randomPass.toCharArray();
        byte[] p12Bytes;
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            ks.setKeyEntry(DEFAULT_SIGNER_NAME, kp.getPrivate(), pwChars, new Certificate[]{cert});
            ByteArrayOutputStream p12Out = new ByteArrayOutputStream();
            ks.store(p12Out, pwChars);
            p12Bytes = p12Out.toByteArray();
        } finally {
            Arrays.fill(pwChars, '\0');
            Arrays.fill(pwRaw, (byte) 0);
        }
        byte[] certBytes = cert.getEncoded();
        KeyEntry entry = new KeyEntry(DEFAULT_SIGNER_NAME, kp.getPrivate(), cert, certBytes, sha256Hex(certBytes));
        return new RawKeyRecord(p12Bytes, DEFAULT_SIGNER_NAME, randomPass, entry);
    }

    private static File cloneKeysDir(Context ctx) {
        File d = new File(ctx.getNoBackupFilesDir(), CLONE_KEYS_DIR);
        if (!d.exists()) d.mkdirs();
        return d;
    }

    private static void markOwnerOnly(File f) {
        if (f == null) return;
        f.setReadable(false, false);
        f.setReadable(true, true);
        f.setWritable(false, false);
        f.setWritable(true, true);
    }

    private static void atomicWriteBytes(File dest, byte[] data) throws Exception {
        File parent = dest.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        File tmp = new File(parent, dest.getName() + ".tmp." + System.nanoTime());
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(data);
            fos.getFD().sync();
        }
        markOwnerOnly(tmp);
        if (!tmp.renameTo(dest)) {
            if (dest.exists()) dest.delete();
            if (!tmp.renameTo(dest)) {
                tmp.delete();
                throw new IllegalStateException("Failed to write " + dest.getName());
            }
        }
        markOwnerOnly(dest);
    }

    private static void saveKeyFiles(File dir, String baseName, byte[] p12Bytes, String alias, String pass) throws Exception {
        File legacyP12 = new File(dir, baseName + ".p12");
        File legacyProp = new File(dir, baseName + ".properties");
        javax.crypto.SecretKey mk = getOrCreateVaultMasterKey();
        if (mk == null) {
            throw new IllegalStateException("Hardware KeyStore unavailable; refusing to save unencrypted clone key");
        }
        byte[] sealed;
        try {
            sealed = sealVaultBytes(mk, baseName, p12Bytes, alias, pass);
        } catch (Exception ex) {
            throw new IllegalStateException("Hardware KeyStore unavailable; refusing to save unencrypted clone key", ex);
        }
        File vaultFile = new File(dir, baseName + ".vault");
        atomicWriteBytes(vaultFile, sealed);
        // Verify round-trip before removing any legacy plaintext files.
        if (openVaultBytes(mk, baseName, readFileBytes(vaultFile)) == null) {
            throw new IllegalStateException("Vault verification failed for " + baseName);
        }
        secureDelete(legacyP12);
        secureDelete(legacyProp);
    }

    private static RawKeyRecord loadRawKeyRecord(File dir, String baseName) {
        File vaultFile = new File(dir, baseName + ".vault");
        File legacyP12 = new File(dir, baseName + ".p12");
        File legacyProp = new File(dir, baseName + ".properties");
        if (vaultFile.isFile()) {
            try {
                javax.crypto.SecretKey mk = getOrCreateVaultMasterKey();
                if (mk != null) {
                    RawKeyRecord rec = openVaultBytes(mk, baseName, readFileBytes(vaultFile));
                    secureDelete(legacyP12);
                    secureDelete(legacyProp);
                    return rec;
                }
            } catch (Throwable ignored) {
            }
        }
        if (!legacyP12.isFile() || !legacyProp.isFile()) return null;
        try {
            byte[] p12Bytes = readFileBytes(legacyP12);
            java.util.Properties props = new java.util.Properties();
            try (FileInputStream fis = new FileInputStream(legacyProp)) {
                props.load(fis);
            }
            String alias = props.getProperty("alias", "");
            String pass = props.getProperty("pass", "");
            KeyEntry entry = loadKeyEntry(p12Bytes, alias, pass);
            if (entry == null) return null;
            if (getOrCreateVaultMasterKey() != null) {
                try {
                    saveKeyFiles(dir, baseName, p12Bytes, entry.alias, pass);
                } catch (Throwable ignored) {
                }
            }
            return new RawKeyRecord(p12Bytes, entry.alias, pass, entry);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static byte[] readFileBytes(File f) throws Exception {
        try (FileInputStream fis = new FileInputStream(f)) {
            return readAll(fis);
        }
    }

    private static KeyEntry loadKeyEntry(byte[] p12Bytes, String alias, String pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] pw = (pass != null ? pass : "").toCharArray();
        try {
            ks.load(new java.io.ByteArrayInputStream(p12Bytes), pw);
            String useAlias = alias;
            if (useAlias == null || useAlias.isEmpty() || !ks.isKeyEntry(useAlias)) {
                useAlias = null;
                Enumeration<String> al = ks.aliases();
                while (al.hasMoreElements()) {
                    String a = al.nextElement();
                    if (ks.isKeyEntry(a)) {
                        useAlias = a;
                        break;
                    }
                }
            }
            if (useAlias == null) return null;
            PrivateKey key = (PrivateKey) ks.getKey(useAlias, pw);
            Certificate cert = ks.getCertificate(useAlias);
            if (key == null || !(cert instanceof X509Certificate)) return null;
            byte[] certBytes = cert.getEncoded();
            return new KeyEntry(useAlias, key, (X509Certificate) cert, certBytes, sha256Hex(certBytes));
        } finally {
            Arrays.fill(pw, '\0');
        }
    }

    private static KeyEntry loadBundledKeyEntry(Context ctx) {
        if (SigningConfig.KS_PASS == null || SigningConfig.KS_PASS.isEmpty()) return null;
        try {
            byte[] p12Bytes;
            try (InputStream in = ctx.getAssets().open(KS_ASSET)) {
                p12Bytes = readAll(in);
            }
            return loadKeyEntry(p12Bytes, SigningConfig.KS_ALIAS, SigningConfig.KS_PASS);
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static void ensurePrimaryKey(Context ctx) {
        synchronized (KEY_RING_LOCK) {
            try {
                File dir = cloneKeysDir(ctx);
                if (loadRawKeyRecord(dir, "primary") != null) return;
                if (SigningConfig.KS_PASS != null && !SigningConfig.KS_PASS.isEmpty()) {
                    try {
                        byte[] bundled;
                        try (InputStream in = ctx.getAssets().open(KS_ASSET)) {
                            bundled = readAll(in);
                        }
                        KeyEntry be = loadKeyEntry(bundled, SigningConfig.KS_ALIAS, SigningConfig.KS_PASS);
                        if (be != null) {
                            saveKeyFiles(dir, "primary", bundled, be.alias, SigningConfig.KS_PASS);
                            return;
                        }
                    } catch (Throwable ignored) {
                    }
                }
                RawKeyRecord generated = generateDeviceKeyPairP12();
                saveKeyFiles(dir, "primary", generated.p12Bytes, generated.alias, generated.pass);
            } catch (Throwable ignored) {
            }
        }
    }

    private static List<KeyEntry> loadAllCandidateKeys(Context ctx) {
        synchronized (KEY_RING_LOCK) {
            ensurePrimaryKey(ctx);
            LinkedHashMap<String, KeyEntry> map = new LinkedHashMap<>();
            File dir = cloneKeysDir(ctx);
            RawKeyRecord primaryRec = loadRawKeyRecord(dir, "primary");
            if (primaryRec != null) map.put(primaryRec.entry.sha256Hex, primaryRec.entry);
            File[] files = dir.listFiles();
            if (files != null) {
                java.util.TreeSet<String> ringBases = new java.util.TreeSet<>();
                for (File f : files) {
                    String n = f.getName();
                    if (n.startsWith("ring_") && n.endsWith(".vault")) {
                        ringBases.add(n.substring(0, n.length() - 6));
                    } else if (n.startsWith("ring_") && n.endsWith(".p12")) {
                        ringBases.add(n.substring(0, n.length() - 4));
                    }
                }
                for (String base : ringBases) {
                    RawKeyRecord rec = loadRawKeyRecord(dir, base);
                    if (rec != null && !map.containsKey(rec.entry.sha256Hex)) {
                        map.put(rec.entry.sha256Hex, rec.entry);
                    }
                }
            }
            KeyEntry bundled = loadBundledKeyEntry(ctx);
            if (bundled != null && !map.containsKey(bundled.sha256Hex)) {
                map.put(bundled.sha256Hex, bundled);
            }
            return new ArrayList<>(map.values());
        }
    }

    private static List<byte[]> installedCertsForPackage(Context ctx, String pkg) {
        List<byte[]> out = new ArrayList<>();
        if (pkg == null || pkg.isEmpty()) return out;
        try {
            android.content.pm.PackageInfo pi = ctx.getPackageManager()
                    .getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
            if (pi == null || pi.signingInfo == null) return out;
            android.content.pm.SigningInfo si = pi.signingInfo;
            android.content.pm.Signature[] sigs = si.hasMultipleSigners()
                    ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
            if (sigs != null) {
                for (android.content.pm.Signature s : sigs) {
                    if (s != null) out.add(s.toByteArray());
                }
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    private static KeyEntry findMatchingKeyEntry(Context ctx, String pkg) {
        List<byte[]> installedCerts = installedCertsForPackage(ctx, pkg);
        if (installedCerts.isEmpty()) return null;
        for (KeyEntry e : loadAllCandidateKeys(ctx)) {
            for (byte[] ic : installedCerts) {
                if (Arrays.equals(e.certBytes, ic)) return e;
            }
        }
        return null;
    }

    public static boolean hasMatchingKeyForInstalledPackage(Context ctx, String pkg) {
        if (pkg == null || pkg.isEmpty()) return true;
        List<byte[]> installedCerts = installedCertsForPackage(ctx, pkg);
        if (installedCerts.isEmpty()) return true;
        for (KeyEntry e : loadAllCandidateKeys(ctx)) {
            for (byte[] ic : installedCerts) {
                if (Arrays.equals(e.certBytes, ic)) return true;
            }
        }
        return false;
    }

    public static Set<String> findPackagesMissingKey(Context ctx, java.util.Collection<String> pkgs) {
        Set<String> missing = new java.util.HashSet<>();
        if (pkgs == null || pkgs.isEmpty()) return missing;
        List<KeyEntry> keys = loadAllCandidateKeys(ctx);
        for (String pkg : pkgs) {
            if (pkg == null || pkg.isEmpty()) continue;
            List<byte[]> installedCerts = installedCertsForPackage(ctx, pkg);
            if (installedCerts.isEmpty()) continue;
            boolean matched = false;
            outer:
            for (KeyEntry e : keys) {
                for (byte[] ic : installedCerts) {
                    if (Arrays.equals(e.certBytes, ic)) {
                        matched = true;
                        break outer;
                    }
                }
            }
            if (!matched) missing.add(pkg);
        }
        return missing;
    }

    static String resolveTargetPackage(File srcApk, Options opts) {
        if (opts != null && opts.overridePackage != null && !opts.overridePackage.isEmpty()) {
            return opts.overridePackage;
        }
        if (srcApk == null || !srcApk.isFile()) return null;
        try (ZipFile zip = new ZipFile(srcApk)) {
            ZipEntry man = zip.getEntry("AndroidManifest.xml");
            if (man == null) return null;
            Axml ax;
            try (InputStream in = zip.getInputStream(man)) {
                ax = Axml.parse(readAll(in));
            }
            Axml.Node manifest = ax.element("manifest");
            Axml.Attr pkgAttr = manifest == null ? null : Axml.attr(manifest, "package");
            if (pkgAttr == null || pkgAttr.raw == null) return null;
            String oldPkg = pkgAttr.raw;
            Axml.Node prevOrig = findMetaNode(ax, "io.openappcc.ORIGINAL");
            Axml.Attr prevOrigVal = prevOrig != null ? Axml.attr(prevOrig, "value") : null;
            String baseOrig = (prevOrigVal != null && prevOrigVal.raw != null && !prevOrigVal.raw.isEmpty())
                    ? prevOrigVal.raw : oldPkg;
            int num = opts != null ? opts.cloneNumber : 1;
            boolean sameLen = opts == null || opts.sameLength;
            return generatePackage(baseOrig, num, sameLen);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static Object[] loadKeyForPackage(Context ctx, String targetPkg) throws Exception {
        ensurePrimaryKey(ctx);
        if (targetPkg != null && !targetPkg.isEmpty()) {
            KeyEntry match = findMatchingKeyEntry(ctx, targetPkg);
            if (match != null) {
                String a = (match.alias != null && !match.alias.isEmpty()) ? match.alias : DEFAULT_SIGNER_NAME;
                return new Object[]{match.key, match.cert, a};
            }
        }
        List<KeyEntry> all = loadAllCandidateKeys(ctx);
        if (!all.isEmpty()) {
            KeyEntry primary = all.get(0);
            String a = (primary.alias != null && !primary.alias.isEmpty()) ? primary.alias : DEFAULT_SIGNER_NAME;
            return new Object[]{primary.key, primary.cert, a};
        }
        return loadKey(ctx);
    }

    private static int readLe32(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    private static int[] readUleb128(byte[] b, int off) {
        int result = 0;
        int shift = 0;
        int pos = off;
        for (int i = 0; i < 5 && pos < b.length; i++) {
            int cur = b[pos++] & 0xff;
            result |= (cur & 0x7f) << shift;
            if ((cur & 0x80) == 0) return new int[]{result, pos};
            shift += 7;
        }
        return null;
    }

    private static String readDexString(byte[] b, int strIdsOff, int strIdsSize, int idx) {
        if (idx < 0 || idx >= strIdsSize) return null;
        long ptr = (strIdsOff & 0xffffffffL) + idx * 4L;
        if (ptr + 4 > b.length) return null;
        int dataOff = readLe32(b, (int) ptr);
        if (dataOff < 0 || dataOff >= b.length) return null;
        int[] lenPos = readUleb128(b, dataOff);
        if (lenPos == null) return null;
        int start = lenPos[1];
        int end = start;
        while (end < b.length && b[end] != 0) end++;
        if (end >= b.length) return null;
        return new String(b, start, end - start, StandardCharsets.UTF_8);
    }

    static List<String> extractSigningConfigStringsFromDex(byte[] b) {
        List<String> out = new ArrayList<>();
        if (b == null || b.length < 112) return out;
        if (b[0] != 'd' || b[1] != 'e' || b[2] != 'x' || b[3] != '\n') return out;
        int strIdsSize = readLe32(b, 56);
        int strIdsOff = readLe32(b, 60);
        int typeIdsSize = readLe32(b, 64);
        int typeIdsOff = readLe32(b, 68);
        int classDefsSize = readLe32(b, 96);
        int classDefsOff = readLe32(b, 100);
        if (strIdsSize <= 0 || typeIdsSize <= 0 || classDefsSize <= 0
                || strIdsOff < 0 || typeIdsOff < 0 || classDefsOff < 0) {
            return out;
        }
        for (int i = 0; i < classDefsSize; i++) {
            long cOffLong = (classDefsOff & 0xffffffffL) + i * 32L;
            if (cOffLong + 32 > b.length) break;
            int cOff = (int) cOffLong;
            int classTypeIdx = readLe32(b, cOff);
            if (classTypeIdx < 0 || classTypeIdx >= typeIdsSize) continue;
            long tOffLong = (typeIdsOff & 0xffffffffL) + classTypeIdx * 4L;
            if (tOffLong + 4 > b.length) continue;
            int descStrIdx = readLe32(b, (int) tOffLong);
            String desc = readDexString(b, strIdsOff, strIdsSize, descStrIdx);
            if (!"Lio/openappcc/SigningConfig;".equals(desc) && !"Lio/openappcc/Cloner;".equals(desc)) continue;
            int staticValsOff = readLe32(b, cOff + 28);
            if (staticValsOff <= 0 || staticValsOff >= b.length) continue;
            int[] arrLen = readUleb128(b, staticValsOff);
            if (arrLen == null) continue;
            int count = arrLen[0];
            int p = arrLen[1];
            for (int k = 0; k < count && p < b.length; k++) {
                int hdr = b[p++] & 0xff;
                int vType = hdr & 0x1f;
                int vArg = (hdr >>> 5) & 0x7;
                int vLen = vType == 0x1e || vType == 0x1f ? 0 : (vArg + 1);
                if (p + vLen > b.length) break;
                if (vType == 0x17) {
                    int sIdx = 0;
                    for (int j = 0; j < vLen; j++) {
                        sIdx |= (b[p + j] & 0xff) << (j * 8);
                    }
                    String s = readDexString(b, strIdsOff, strIdsSize, sIdx);
                    if (s != null && !s.isEmpty() && !out.contains(s)) out.add(s);
                }
                p += vLen;
            }
        }
        return out;
    }

    private static ImportedKeyResult storeImportedKey(Context ctx, byte[] p12Bytes, KeyEntry imported, String pass)
            throws Exception {
        synchronized (KEY_RING_LOCK) {
            ensurePrimaryKey(ctx);
            File dir = cloneKeysDir(ctx);
            boolean alreadyPresent = false;
            for (KeyEntry existing : loadAllCandidateKeys(ctx)) {
                if (existing.sha256Hex.equals(imported.sha256Hex)) {
                    alreadyPresent = true;
                    break;
                }
            }
            RawKeyRecord curPrimary = loadRawKeyRecord(dir, "primary");
            if (curPrimary != null && !curPrimary.entry.sha256Hex.equals(imported.sha256Hex)) {
                String oldBase = "ring_" + curPrimary.entry.sha256Hex.substring(0, 16);
                if (loadRawKeyRecord(dir, oldBase) == null) {
                    saveKeyFiles(dir, oldBase, curPrimary.p12Bytes, curPrimary.alias, curPrimary.pass);
                }
            }
            saveKeyFiles(dir, "primary", p12Bytes, imported.alias, pass);
            ImportedKeyResult res = new ImportedKeyResult();
            res.sha256Hex = imported.sha256Hex;
            res.alreadyPresent = alreadyPresent;
            res.totalKeys = loadAllCandidateKeys(ctx).size();
            return res;
        }
    }

    public static ImportedKeyResult importCloneKey(Context ctx, File file, String manualPass, String manualAlias)
            throws Exception {
        return importCloneKeyInternal(ctx, file, manualPass, manualAlias, 0);
    }

    private static ImportedKeyResult importCloneKeyInternal(Context ctx, File file, String manualPass,
                                                            String manualAlias, int depth) throws Exception {
        if (file == null || !file.isFile() || file.length() < 4) {
            throw new IllegalArgumentException("Selected file is empty or unreadable");
        }
        byte[] magic = new byte[4];
        try (FileInputStream fis = new FileInputStream(file)) {
            if (fis.read(magic) != 4) throw new IllegalArgumentException("Cannot read selected file");
        }
        boolean isZip = magic[0] == 'P' && magic[1] == 'K' && magic[2] == 0x03 && magic[3] == 0x04;
        if (isZip) {
            try (ZipFile zf = new ZipFile(file)) {
                ZipEntry p12Entry = zf.getEntry("assets/" + KS_ASSET);
                if (p12Entry != null) {
                    byte[] p12Bytes;
                    try (InputStream in = zf.getInputStream(p12Entry)) {
                        p12Bytes = readAll(in);
                    }
                    List<String> extracted = new ArrayList<>();
                    Enumeration<? extends ZipEntry> it = zf.entries();
                    while (it.hasMoreElements()) {
                        ZipEntry e = it.nextElement();
                        if (e.getName().matches("classes\\d*\\.dex")) {
                            byte[] dexBytes;
                            try (InputStream in = zf.getInputStream(e)) {
                                dexBytes = readAll(in);
                            }
                            extracted.addAll(extractSigningConfigStringsFromDex(dexBytes));
                            if (extracted.size() >= 2) break;
                        }
                    }
                    List<String[]> pairs = new ArrayList<>();
                    if (manualPass != null) {
                        pairs.add(new String[]{manualAlias, manualPass});
                    }
                    int cap = Math.min(extracted.size(), 16);
                    for (int i = 0; i < cap; i++) {
                        String s = extracted.get(i);
                        pairs.add(new String[]{"clone", s});
                        pairs.add(new String[]{"openappcc", s});
                        pairs.add(new String[]{null, s});
                        for (int j = 0; j < cap; j++) {
                            if (i != j) pairs.add(new String[]{extracted.get(j), s});
                        }
                    }
                    for (String[] pair : pairs) {
                        try {
                            KeyEntry ke = loadKeyEntry(p12Bytes, pair[0], pair[1]);
                            if (ke != null) return storeImportedKey(ctx, p12Bytes, ke, pair[1]);
                        } catch (Throwable ignored) {
                        }
                    }
                    throw new KeyPasswordRequiredException("Could not unlock assets/" + KS_ASSET + " automatically; enter its keystore password.");
                }
                if (depth < 1) {
                    Enumeration<? extends ZipEntry> it = zf.entries();
                    while (it.hasMoreElements()) {
                        ZipEntry e = it.nextElement();
                        if (!e.isDirectory() && e.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                            File tmp = new File(ctx.getCacheDir(), "import_inner_" + System.nanoTime() + ".apk");
                            try (InputStream in = zf.getInputStream(e); FileOutputStream fos = new FileOutputStream(tmp)) {
                                byte[] buf = new byte[65536];
                                int r;
                                while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                            }
                            try {
                                return importCloneKeyInternal(ctx, tmp, manualPass, manualAlias, depth + 1);
                            } finally {
                                if (tmp.exists()) tmp.delete();
                            }
                        }
                    }
                }
            }
            throw new IllegalArgumentException("ZIP/APK does not contain assets/" + KS_ASSET);
        }
        if (manualPass == null) {
            throw new KeyPasswordRequiredException("Password required for .p12 keystore");
        }
        byte[] p12Bytes = readFileBytes(file);
        KeyEntry ke;
        try {
            ke = loadKeyEntry(p12Bytes, manualAlias, manualPass);
        } catch (Throwable t) {
            throw new KeyPasswordRequiredException("Wrong password or invalid .p12 keystore");
        }
        if (ke == null) {
            throw new KeyPasswordRequiredException("No private key found (check password/alias)");
        }
        return storeImportedKey(ctx, p12Bytes, ke, manualPass);
    }

    public static String exportPrimaryKey(Context ctx, OutputStream out, char[] exportPass) throws Exception {
        ensurePrimaryKey(ctx);
        List<KeyEntry> all = loadAllCandidateKeys(ctx);
        if (all.isEmpty()) throw new IllegalStateException("No clone signing key available");
        KeyEntry primary = all.get(0);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("clone", primary.key, exportPass, new Certificate[]{primary.cert});
        ks.store(out, exportPass);
        return primary.sha256Hex.substring(0, 12);
    }

    public static String describeKeyRing(Context ctx, Set<String> installedClonePkgs) {
        List<KeyEntry> keys = loadAllCandidateKeys(ctx);
        if (keys.isEmpty()) return "Clone Key Ring: unavailable";
        String primShort = keys.get(0).sha256Hex.substring(0, 12).toUpperCase(Locale.US);
        int total = installedClonePkgs == null ? 0 : installedClonePkgs.size();
        int matched = 0;
        if (installedClonePkgs != null) {
            for (String pkg : installedClonePkgs) {
                if (pkg == null || pkg.isEmpty()) {
                    matched++;
                    continue;
                }
                List<byte[]> installedCerts = installedCertsForPackage(ctx, pkg);
                if (installedCerts.isEmpty()) {
                    matched++;
                    continue;
                }
                boolean found = false;
                outer:
                for (KeyEntry e : keys) {
                    for (byte[] ic : installedCerts) {
                        if (Arrays.equals(e.certBytes, ic)) {
                            found = true;
                            break outer;
                        }
                    }
                }
                if (found) matched++;
            }
        }
        String protLabel = isKeyRingHardwareProtected() ? "Hardware-encrypted" : "Private storage";
        return "Primary key: " + primShort + " • " + keys.size() + " key(s) • " + protLabel
                + (total > 0 ? (" • Matches " + matched + "/" + total + " openappcc clone(s)") : "");
    }

    public static void resignApksForPackage(Context ctx, List<File> apkFiles, String targetPkg, boolean v1Only)
            throws Exception {
        if (apkFiles == null || apkFiles.isEmpty()) return;
        ensurePrimaryKey(ctx);
        KeyEntry ke = targetPkg != null ? findMatchingKeyEntry(ctx, targetPkg) : null;
        if (ke == null) {
            List<KeyEntry> all = loadAllCandidateKeys(ctx);
            if (all.isEmpty()) throw new IllegalStateException("No clone signing key available");
            ke = all.get(0);
        }
        byte[] copyBuf = new byte[65536];
        for (File apk : apkFiles) {
            if (apk == null || !apk.isFile()) continue;
            File parent = apk.getParentFile();
            File unsignedTmp = new File(parent, apk.getName() + ".resign_unsigned");
            File signedTmp = new File(parent, apk.getName() + ".resigned");
            ZipFile zf = null;
            ZipOutputStream zos = null;
            try {
                zf = new ZipFile(apk);
                Counting counting = new Counting(new BufferedOutputStream(new FileOutputStream(unsignedTmp), 1 << 16));
                zos = new ZipOutputStream(counting);
                zos.setLevel(9);
                Enumeration<? extends ZipEntry> it = zf.entries();
                while (it.hasMoreElements()) {
                    ZipEntry e = it.nextElement();
                    String name = e.getName();
                    if (name.endsWith("/") || isSignatureFile(name)) continue;
                    ZipEntry ne = new ZipEntry(name);
                    if (e.getMethod() == ZipEntry.STORED) {
                        long size = 0;
                        CRC32 crc = new CRC32();
                        try (InputStream in = zf.getInputStream(e)) {
                            int r;
                            while ((r = in.read(copyBuf)) > 0) {
                                crc.update(copyBuf, 0, r);
                                size += r;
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
                    zos.putNextEntry(ne);
                    try (InputStream in = zf.getInputStream(e)) {
                        int r;
                        while ((r = in.read(copyBuf)) > 0) zos.write(copyBuf, 0, r);
                    }
                    zos.closeEntry();
                }
                zos.finish();
                zos.flush();
                zos.close();
                zos = null;
                zf.close();
                zf = null;

                com.android.apksig.ApkSigner.SignerConfig sc =
                        new com.android.apksig.ApkSigner.SignerConfig.Builder(ke.alias, ke.key, Collections.singletonList(ke.cert))
                                .build();
                new com.android.apksig.ApkSigner.Builder(Collections.singletonList(sc))
                        .setInputApk(unsignedTmp)
                        .setOutputApk(signedTmp)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(!v1Only)
                        .setV3SigningEnabled(!v1Only)
                        .build()
                        .sign();
                if (!signedTmp.renameTo(apk)) {
                    apk.delete();
                    if (!signedTmp.renameTo(apk)) {
                        throw new IllegalStateException("Failed to replace " + apk.getName());
                    }
                }
            } finally {
                if (zos != null) try { zos.close(); } catch (Exception ignored) {}
                if (zf != null) try { zf.close(); } catch (Exception ignored) {}
                if (unsignedTmp.exists()) unsignedTmp.delete();
                if (signedTmp.exists()) signedTmp.delete();
            }
        }
    }

    public static void bundleSeedIntoApk(Context ctx, File baseApk, File seedZip, String targetPkg, boolean v1Only)
            throws Exception {
        if (baseApk == null || !baseApk.isFile() || seedZip == null || !seedZip.isFile()) {
            throw new IllegalArgumentException("Base APK or seed backup missing");
        }
        String seedEntryName = "assets/" + AppData.SEED_ASSET;
        File parent = baseApk.getParentFile();
        File unsignedTmp = new File(parent, baseApk.getName() + ".seed_unsigned");
        File signedTmp = new File(parent, baseApk.getName() + ".seed_signed");
        ZipFile zf = null;
        ZipOutputStream zos = null;
        byte[] copyBuf = new byte[65536];
        try {
            zf = new ZipFile(baseApk);
            Counting counting = new Counting(new BufferedOutputStream(new FileOutputStream(unsignedTmp), 1 << 16));
            zos = new ZipOutputStream(counting);
            zos.setLevel(9);
            Enumeration<? extends ZipEntry> it = zf.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                String name = e.getName();
                if (name.endsWith("/") || isSignatureFile(name) || seedEntryName.equals(name)) continue;
                ZipEntry ne = new ZipEntry(name);
                if (e.getMethod() == ZipEntry.STORED) {
                    long size = 0;
                    CRC32 crc = new CRC32();
                    try (InputStream in = zf.getInputStream(e)) {
                        int r;
                        while ((r = in.read(copyBuf)) > 0) {
                            crc.update(copyBuf, 0, r);
                            size += r;
                        }
                    }
                    int align = name.endsWith(".so") ? 16384 : 4;
                    setStoredAligned(ne, name, size, crc.getValue(), counting.count, align);
                }
                zos.putNextEntry(ne);
                try (InputStream in = zf.getInputStream(e)) {
                    int r;
                    while ((r = in.read(copyBuf)) > 0) zos.write(copyBuf, 0, r);
                }
                zos.closeEntry();
            }
            zos.putNextEntry(new ZipEntry(seedEntryName));
            try (FileInputStream sIn = new FileInputStream(seedZip)) {
                int r;
                while ((r = sIn.read(copyBuf)) > 0) zos.write(copyBuf, 0, r);
            }
            zos.closeEntry();
            zos.finish();
            zos.flush();
            zos.close();
            zos = null;
            zf.close();
            zf = null;

            Object[] ks = loadKeyForPackage(ctx, targetPkg);
            String signerName = (ks.length >= 3 && ks[2] instanceof String && !((String) ks[2]).isEmpty())
                    ? (String) ks[2] : DEFAULT_SIGNER_NAME;
            com.android.apksig.ApkSigner.SignerConfig sc =
                    new com.android.apksig.ApkSigner.SignerConfig.Builder(
                            signerName, (PrivateKey) ks[0],
                            Collections.singletonList((X509Certificate) ks[1])).build();
            new com.android.apksig.ApkSigner.Builder(Collections.singletonList(sc))
                    .setInputApk(unsignedTmp)
                    .setOutputApk(signedTmp)
                    .setV1SigningEnabled(true)
                    .setV2SigningEnabled(!v1Only)
                    .setV3SigningEnabled(!v1Only)
                    .build()
                    .sign();
            if (!signedTmp.renameTo(baseApk)) {
                baseApk.delete();
                if (!signedTmp.renameTo(baseApk)) {
                    throw new IllegalStateException("Failed to replace " + baseApk.getName());
                }
            }
        } finally {
            if (zos != null) try { zos.close(); } catch (Exception ignored) {}
            if (zf != null) try { zf.close(); } catch (Exception ignored) {}
            if (unsignedTmp.exists()) unsignedTmp.delete();
            if (signedTmp.exists()) signedTmp.delete();
        }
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

    public static boolean shouldSkipAbiSplit(File splitApk, String targetAbi) {
        if (splitApk == null || !splitApk.isFile() || targetAbi == null) return false;
        String target = targetAbi.trim();
        if (target.isEmpty()) return false;
        try (ZipFile zip = new ZipFile(splitApk)) {
            boolean hasTargetAbi = false;
            boolean hasOtherAbi = false;
            boolean hasNonAbiPayload = false;
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                if (name == null || name.isEmpty()) continue;
                if (name.startsWith("META-INF/") || "AndroidManifest.xml".equals(name)
                        || "stamp-cert-sha256".equalsIgnoreCase(name)) {
                    continue;
                }
                if (name.startsWith("lib/")) {
                    int slash = name.indexOf('/', 4);
                    if (slash > 4) {
                        String abi = name.substring(4, slash);
                        if (target.equals(abi)) hasTargetAbi = true;
                        else hasOtherAbi = true;
                    }
                } else if ("resources.arsc".equals(name) || name.startsWith("res/")
                        || name.startsWith("assets/") || name.matches("classes\\d*\\.dex")) {
                    hasNonAbiPayload = true;
                }
            }
            return hasOtherAbi && !hasTargetAbi && !hasNonAbiPayload;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void deleteQuietly(File f) {
        if (f != null && f.exists() && !f.delete()) {
            f.deleteOnExit();
        }
    }

    public static File[] unpackApkOrBundle(File pickedFile, File destDir) throws Exception {
        if (pickedFile == null || !pickedFile.isFile()) {
            throw new IllegalStateException("Input APK/bundle does not exist");
        }
        try (ZipFile zip = new ZipFile(pickedFile)) {
            if (zip.getEntry("AndroidManifest.xml") != null) {
                return new File[]{pickedFile};
            }
            if (!destDir.exists() && !destDir.mkdirs()) {
                throw new IllegalStateException("Cannot create bundle temp directory: " + destDir);
            }
            String destRoot = destDir.getCanonicalPath() + File.separator;
            List<File> innerApks = new ArrayList<>();
            try {
                Set<String> seenNames = new HashSet<>();
                byte[] buf = new byte[65536];
                Enumeration<? extends ZipEntry> entries = zip.entries();
                int idx = 0;
                while (entries.hasMoreElements()) {
                    ZipEntry e = entries.nextElement();
                    if (e.isDirectory()) continue;
                    String entryName = e.getName();
                    if (entryName == null || !entryName.toLowerCase(Locale.US).endsWith(".apk")) continue;
                    if (e.getSize() == 0) continue;
                    idx++;
                    int slash = Math.max(entryName.lastIndexOf('/'), entryName.lastIndexOf('\\'));
                    String baseName = slash >= 0 ? entryName.substring(slash + 1) : entryName;
                    baseName = baseName.replace('\0', '_').trim();
                    if (baseName.isEmpty() || ".".equals(baseName) || "..".equals(baseName)
                            || !seenNames.add(baseName)) {
                        String safe = (baseName.isEmpty() || ".".equals(baseName) || "..".equals(baseName))
                                ? "part.apk" : baseName;
                        baseName = idx + "_" + safe;
                        seenNames.add(baseName);
                    }
                    File out = new File(destDir, baseName);
                    if (!out.getCanonicalPath().startsWith(destRoot)) {
                        continue;
                    }
                    long written = 0;
                    try (InputStream in = zip.getInputStream(e);
                         FileOutputStream fos = new FileOutputStream(out)) {
                        int r;
                        while ((r = in.read(buf)) > 0) {
                            fos.write(buf, 0, r);
                            written += r;
                        }
                    } catch (Exception ex) {
                        deleteQuietly(out);
                        throw new IllegalStateException("Corrupt bundle entry: " + entryName, ex);
                    }
                    if (written == 0) {
                        deleteQuietly(out);
                        continue;
                    }
                    innerApks.add(out);
                }
                if (innerApks.isEmpty()) {
                    throw new IllegalStateException("AndroidManifest.xml missing (no valid inner .apk in bundle)");
                }
                File baseApk = null;
                List<File> splits = new ArrayList<>();
                for (File f : innerApks) {
                    boolean split;
                    try {
                        split = isSplitApk(f);
                    } catch (Exception ex) {
                        throw new IllegalStateException("Invalid APK inside bundle: " + f.getName(), ex);
                    }
                    if (baseApk == null && !split) {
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
            } catch (Exception ex) {
                for (File f : innerApks) deleteQuietly(f);
                throw ex;
            }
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
            case "path-permission": return "permission,readPermission,writePermission";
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
        return patchResXml(raw, oldPkg, newPkg, renameClasses, Collections.emptySet());
    }

    static String rebaseXmlValue(String val, String oldPkg, String newPkg, String vndOld, String vndNew,
                                 Set<String> queriedPackages, boolean allowSemicolon) {
        if (val == null || val.isEmpty()) return val;
        if (allowSemicolon && val.indexOf(';') >= 0) {
            StringBuilder sb = new StringBuilder(val.length());
            for (String part : val.split(";", -1)) {
                if (sb.length() > 0) sb.append(';');
                sb.append(rebaseXmlValue(part, oldPkg, newPkg, vndOld, vndNew, queriedPackages, false));
            }
            return sb.toString();
        }
        if (queriedPackages != null && queriedPackages.contains(val)) return val;
        if (val.equals(oldPkg)) return newPkg;
        if (val.startsWith(oldPkg + ".") || val.startsWith(oldPkg + ":")) {
            return newPkg + val.substring(oldPkg.length());
        }
        if (val.contains(vndOld)) return val.replace(vndOld, vndNew);
        return val;
    }

    static byte[] patchResXml(byte[] raw, String oldPkg, String newPkg, boolean renameClasses,
                              Set<String> queriedPackages) {
        if (raw == null || raw.length < 8 || oldPkg == null || newPkg == null
                || oldPkg.isEmpty() || newPkg.isEmpty() || oldPkg.equals(newPkg)) {
            return raw;
        }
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
            Set<String> queried = queriedPackages != null ? queriedPackages : Collections.emptySet();
            for (Axml.Node n : ax.nodes) {
                if (n.kind != Axml.START) continue;
                String tag = n.name == null ? "" : n.name;
                boolean isIntentLike = "intent".equals(tag) || "shortcut".equals(tag);
                String origTargetPkg = null;
                if (isIntentLike) {
                    Axml.Attr tp = Axml.attr(n, "targetPackage");
                    if (tp != null && tp.type == 0x03 && tp.raw != null) origTargetPkg = tp.raw;
                }
                for (Axml.Attr a : n.attrs) {
                    if (a.type != 0x03 || a.raw == null) continue;
                    String aname = a.name == null ? "" : a.name;
                    String val = a.raw;
                    String nxt = val;
                    if (!doClasses && "targetClass".equals(aname) && isIntentLike
                            && oldPkg.equals(origTargetPkg) && val.startsWith(".")) {
                        nxt = oldPkg + val;
                    } else if (!doClasses) {
                        if ("targetClass".equals(aname) || "fragment".equals(aname)
                                || "settingsActivity".equals(aname) || "configure".equals(aname)) {
                            continue;
                        }
                        boolean isAuthAttr = "authorities".equals(aname) || "authority".equals(aname)
                                || "contentAuthority".equals(aname) || "syncAuthority".equals(aname);
                        boolean isMetaVal = "meta-data".equals(tag) && "value".equals(aname)
                                && !val.startsWith("io.openappcc.");
                        boolean isScheme = "data".equals(tag) && "scheme".equals(aname);
                        boolean isIdAttr = isAuthAttr
                                || "accountType".equals(aname)
                                || "targetPackage".equals(aname)
                                || "action".equals(aname)
                                || "mimeType".equals(aname)
                                || ("name".equals(aname) && ("action".equals(tag) || "category".equals(tag)))
                                || isScheme
                                || (isMetaVal && (val.equals(oldPkg) || val.startsWith(oldPkg + ".")
                                || val.startsWith(oldPkg + ":")));
                        if (!isIdAttr) continue;
                        if (isMetaVal) {
                            Axml.Attr mn = Axml.attr(n, "name");
                            if (mn != null && mn.raw != null && mn.raw.startsWith("io.openappcc.")) continue;
                        }
                        nxt = rebaseXmlValue(val, oldPkg, newPkg, vndOld, vndNew, queried, isAuthAttr);
                    } else {
                        boolean isAuthAttr = "authorities".equals(aname) || "authority".equals(aname)
                                || "contentAuthority".equals(aname) || "syncAuthority".equals(aname);
                        if ("meta-data".equals(tag) && "value".equals(aname)) {
                            Axml.Attr mn = Axml.attr(n, "name");
                            if (mn != null && mn.raw != null && mn.raw.startsWith("io.openappcc.")) continue;
                        }
                        nxt = rebaseXmlValue(val, oldPkg, newPkg, vndOld, vndNew, queried, isAuthAttr);
                    }
                    if (!nxt.equals(val)) {
                        a.raw = nxt;
                        a.data = 0;
                        changed = true;
                    }
                }
            }
            return changed ? ax.toBytes() : raw;
        } catch (Throwable t) {
            Log.w("openappcc", "patchResXml skipped malformed xml", t);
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
        Map<String, String> permRenames = new LinkedHashMap<>();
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
                        boolean multi = a.raw.indexOf(';') >= 0;
                        List<String[]> partPairs = new ArrayList<>();
                        for (String part : a.raw.split(";", -1)) {
                            if (sb.length() > 0) sb.append(';');
                            if (part.isEmpty() || part.equals(newPkg) || part.startsWith(newPkg + ".")) {
                                sb.append(part);
                            } else {
                                String mappedPart = newPkg + "." + part;
                                sb.append(mappedPart);
                                partPairs.add(new String[]{part, mappedPart});
                                changed = true;
                            }
                        }
                        if (!changed) continue;
                        String next = sb.toString();
                        warnings.add("authority renamed: " + a.raw + " -> " + next);
                        if (multi) pairs.add(new String[]{a.raw, next});
                        pairs.addAll(partPairs);
                        a.raw = next;
                        a.data = 0;
                    }
                } else if (("permission".equals(tag) || "permission-tree".equals(tag) || "permission-group".equals(tag))
                        && "manifest".equals(parent)) {
                    for (Axml.Attr a : n.attrs) {
                        if (!"name".equals(a.name) || a.raw == null) continue;
                        if (a.raw.startsWith("android.") || a.raw.startsWith("com.android.")
                                || a.raw.startsWith("com.google.android.") || a.raw.startsWith(newPkg + ".")) continue;
                        String oldName = a.raw;
                        String next = newPkg + "." + oldName;
                        warnings.add("permission renamed: " + oldName + " -> " + next);
                        pairs.add(new String[]{oldName, next});
                        permRenames.put(oldName, next);
                        a.raw = next;
                        a.data = 0;
                    }
                }
            } else if (n.kind == Axml.END && !stack.isEmpty()) {
                stack.pop();
            }
        }
        if (permRenames.isEmpty()) return;
        int queriesDepth = 0;
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("queries".equals(n.name)) {
                    queriesDepth++;
                    continue;
                }
                if (queriesDepth > 0 || n.name == null) continue;
                boolean isUsesPerm = "uses-permission".equals(n.name) || "uses-permission-sdk-23".equals(n.name);
                for (Axml.Attr a : n.attrs) {
                    if (a.type != 0x03 || a.raw == null) continue;
                    boolean match = (isUsesPerm && "name".equals(a.name))
                            || (!isUsesPerm && ("permission".equals(a.name)
                            || "readPermission".equals(a.name)
                            || "writePermission".equals(a.name)
                            || "permissionGroup".equals(a.name)));
                    if (!match) continue;
                    String mapped = permRenames.get(a.raw);
                    if (mapped != null && !mapped.equals(a.raw)) {
                        a.raw = mapped;
                        a.data = 0;
                    }
                }
            } else if (n.kind == Axml.END && "queries".equals(n.name) && queriesDepth > 0) {
                queriesDepth--;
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

    static void upsertMetaBool(Axml ax, String key, boolean value) {
        Axml.Node existing = findMetaNode(ax, key);
        if (existing != null) {
            Axml.setBool(existing, "value", value);
            return;
        }
        int at = appEndIndex(ax);
        if (at < 0) return;
        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.name = "meta-data";
        start.line = 1;
        Axml.setAttr(start, "name", key);
        Axml.setBool(start, "value", value);
        Axml.Node stop = new Axml.Node();
        stop.kind = Axml.END;
        stop.name = "meta-data";
        stop.line = 1;
        ax.nodes.add(at, stop);
        ax.nodes.add(at, start);
    }

    static void removeUsesPermissions(Axml ax, Set<String> drop) {
        if (drop == null || drop.isEmpty()) return;
        List<Axml.Node> toRemove = new ArrayList<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START
                    && ("uses-permission".equals(n.name) || "uses-permission-sdk-23".equals(n.name))) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && nm.raw != null && drop.contains(nm.raw)) {
                    toRemove.add(n);
                }
            }
        }
        for (Axml.Node n : toRemove) ax.removeElement(n);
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

    private static void setStoredAligned(ZipEntry ne, String name, long size, long crcValue, long offset, int align) {
        ne.setMethod(ZipEntry.STORED);
        ne.setSize(size);
        ne.setCompressedSize(size);
        ne.setCrc(crcValue);
        long base = offset + 30 + name.getBytes(StandardCharsets.UTF_8).length;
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

    static void neutralizeCloudInit(Axml ax) {
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START) continue;
            if ("provider".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && "com.google.firebase.provider.FirebaseInitProvider".equals(a.raw)) {
                    Axml.setBool(n, "enabled", false);
                }
            } else if ("meta-data".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && "com.google.android.gms.version".equals(a.raw)) {
                    a.raw = "disabled.gms.version";
                    a.data = 0;
                }
            }
        }
        upsertMetaBool(ax, "firebase_messaging_auto_init_enabled", false);
    }

    static void ensureUsesPermission(Axml ax, String permName) {
        if (permName == null || permName.isEmpty()) return;
        int manifestIdx = -1;
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind != Axml.START) continue;
            if ("manifest".equals(n.name) && manifestIdx < 0) {
                manifestIdx = i;
            } else if ("uses-permission".equals(n.name) || "uses-permission-sdk-23".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && permName.equals(a.raw)) return;
            }
        }
        if (manifestIdx < 0) return;
        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.line = 1;
        start.name = "uses-permission";
        Axml.setAttr(start, "name", permName);
        Axml.Node end = new Axml.Node();
        end.kind = Axml.END;
        end.line = 1;
        end.name = "uses-permission";
        ax.nodes.add(manifestIdx + 1, end);
        ax.nodes.add(manifestIdx + 1, start);
    }

    static void disableReceivers(Axml ax, boolean autostart, boolean widgets) {
        if (!autostart && !widgets) return;
        Set<String> bootActions = new HashSet<>(Arrays.asList(
                "android.intent.action.BOOT_COMPLETED",
                "android.intent.action.LOCKED_BOOT_COMPLETED",
                "android.intent.action.QUICKBOOT_POWERON"
        ));
        Set<String> pushActions = new HashSet<>(Arrays.asList(
                "com.google.android.c2dm.intent.RECEIVE",
                "com.google.firebase.MESSAGING_EVENT"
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
                Axml.Attr rxName = Axml.attr(rx, "name");
                if (rxName != null && BOOT_RECEIVER_CLASS.equals(rxName.raw)) continue;
                if (!Collections.disjoint(actions, pushActions)) continue;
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

    static void disableCustomTabs(Axml ax) {
        final String ctAction = "android.support.customtabs.action.CustomTabsService";
        List<Axml.Node> toRemove = new ArrayList<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START) continue;
            if (!"service".equals(n.name) && !"intent-filter".equals(n.name) && !"intent".equals(n.name)) {
                continue;
            }
            for (Axml.Node c : ax.subtree(n)) {
                if (c.kind == Axml.START && "action".equals(c.name)) {
                    Axml.Attr a = Axml.attr(c, "name");
                    if (a != null && ctAction.equals(a.raw)) {
                        toRemove.add(n);
                        break;
                    }
                }
            }
        }
        for (Axml.Node n : toRemove) ax.removeElement(n);
    }

    private static final String BOOT_RECEIVER_CLASS = "io.openappcc.hook.BootstrapProvider$BootReceiver";
    private static final String LAUNCH_TILE_SERVICE_CLASS = "io.openappcc.hook.BootstrapProvider$LaunchTileService";
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int PBKDF2_KEY_BITS = 256;
    private static final int PBKDF2_SALT_BYTES = 16;

    static Set<String> parsePermissionList(String raw) {
        Set<String> out = new HashSet<>();
        if (raw == null || raw.trim().isEmpty()) return out;
        for (String part : raw.split("[,\\r\\n]+")) {
            String p = part.trim();
            if (!p.isEmpty() && p.matches("[A-Za-z0-9._$]+")) {
                out.add(p);
            }
        }
        return out;
    }

    static void disableShareActions(Axml ax) {
        Set<String> shareActions = new HashSet<>(Arrays.asList(
                "android.intent.action.SEND",
                "android.intent.action.SEND_MULTIPLE",
                "android.intent.action.PROCESS_TEXT"
        ));
        List<Axml.Node> filters = new ArrayList<>();
        int queriesDepth = 0;
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("queries".equals(n.name)) {
                    queriesDepth++;
                    continue;
                }
                if (queriesDepth == 0 && "intent-filter".equals(n.name)) {
                    filters.add(n);
                }
            } else if (n.kind == Axml.END && "queries".equals(n.name) && queriesDepth > 0) {
                queriesDepth--;
            }
        }
        for (Axml.Node f : filters) {
            List<Axml.Node> sub = ax.subtree(f);
            boolean hasMain = false, hasLauncher = false, hasShare = false;
            for (Axml.Node n : sub) {
                if (n.kind != Axml.START) continue;
                Axml.Attr a = Axml.attr(n, "name");
                String v = a != null ? a.raw : null;
                if ("action".equals(n.name) && v != null) {
                    if ("android.intent.action.MAIN".equals(v)) hasMain = true;
                    if (shareActions.contains(v)) hasShare = true;
                } else if ("category".equals(n.name) && "android.intent.category.LAUNCHER".equals(v)) {
                    hasLauncher = true;
                }
            }
            if (!(hasMain && hasLauncher) && hasShare) ax.removeElement(f);
        }
    }

    static void enableTvLeanbackSupport(Axml ax) {
        List<Axml.Node> filters = new ArrayList<>();
        int queriesDepth = 0;
        int actDepth = 0;
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START) {
                if ("queries".equals(n.name)) {
                    queriesDepth++;
                } else if (queriesDepth == 0 && ("activity".equals(n.name) || "activity-alias".equals(n.name))) {
                    actDepth++;
                } else if (queriesDepth == 0 && actDepth > 0 && "intent-filter".equals(n.name)) {
                    filters.add(n);
                }
            } else if (n.kind == Axml.END) {
                if ("queries".equals(n.name) && queriesDepth > 0) queriesDepth--;
                else if (queriesDepth == 0 && ("activity".equals(n.name) || "activity-alias".equals(n.name)) && actDepth > 0) actDepth--;
            }
        }
        List<Axml.Node> targetFilterEnds = new ArrayList<>();
        for (Axml.Node f : filters) {
            List<Axml.Node> sub = ax.subtree(f);
            if (sub.isEmpty()) continue;
            boolean hasMain = false, hasLauncher = false, hasLeanback = false;
            for (Axml.Node n : sub) {
                if (n.kind != Axml.START) continue;
                Axml.Attr a = Axml.attr(n, "name");
                String v = a != null ? a.raw : null;
                if ("action".equals(n.name) && "android.intent.action.MAIN".equals(v)) hasMain = true;
                else if ("category".equals(n.name) && "android.intent.category.LAUNCHER".equals(v)) hasLauncher = true;
                else if ("category".equals(n.name) && "android.intent.category.LEANBACK_LAUNCHER".equals(v)) hasLeanback = true;
            }
            if (hasMain && hasLauncher && !hasLeanback) {
                Axml.Node endNode = sub.get(sub.size() - 1);
                if (endNode.kind == Axml.END) targetFilterEnds.add(endNode);
            }
        }
        for (Axml.Node endNode : targetFilterEnds) {
            int at = ax.nodes.indexOf(endNode);
            if (at < 0) continue;
            Axml.Node catS = new Axml.Node();
            catS.kind = Axml.START;
            catS.line = 1;
            catS.name = "category";
            Axml.setAttr(catS, "name", "android.intent.category.LEANBACK_LAUNCHER");
            Axml.Node catE = new Axml.Node();
            catE.kind = Axml.END;
            catE.line = 1;
            catE.name = "category";
            ax.nodes.add(at, catE);
            ax.nodes.add(at, catS);
        }
        ensureUsesFeature(ax, "android.software.leanback", false);
        ensureUsesFeature(ax, "android.hardware.touchscreen", false);
    }

    private static void ensureUsesFeature(Axml ax, String featureName, boolean required) {
        if (featureName == null || featureName.isEmpty()) return;
        int manifestIdx = -1;
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind != Axml.START) continue;
            if ("manifest".equals(n.name) && manifestIdx < 0) {
                manifestIdx = i;
            } else if ("uses-feature".equals(n.name)) {
                Axml.Attr a = Axml.attr(n, "name");
                if (a != null && featureName.equals(a.raw)) return;
            }
        }
        if (manifestIdx < 0) return;
        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.line = 1;
        start.name = "uses-feature";
        Axml.setAttr(start, "name", featureName);
        Axml.setBool(start, "required", required);
        Axml.Node end = new Axml.Node();
        end.kind = Axml.END;
        end.line = 1;
        end.name = "uses-feature";
        ax.nodes.add(manifestIdx + 1, end);
        ax.nodes.add(manifestIdx + 1, start);
    }

    static void setDocumentLaunchMode(Axml ax, String modeStr) {
        if (modeStr == null) return;
        int mode;
        switch (modeStr.trim()) {
            case "intoExisting": mode = 1; break;
            case "always": mode = 2; break;
            case "never": mode = 3; break;
            default: return;
        }
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind != Axml.START || !"activity".equals(n.name)) continue;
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
            if (hasMain && hasLauncher) Axml.setInt(n, "documentLaunchMode", mode);
        }
    }

    static void patchIcons(ZipFile zip, Axml ax, byte[] arsc, Options opts, Map<String, byte[]> out,
                           Map<String, String> discoveredRoles) throws Exception {
        LinkedHashMap<String, String> wanted = new LinkedHashMap<>();
        Set<String> adaptiveXmls = new java.util.LinkedHashSet<>();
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
                        else if (path.toLowerCase(Locale.US).endsWith(".xml")) {
                            adaptiveXmls.add(path);
                            addLayers(zip, arsc, path, wanted);
                        }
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
                        else if (path.toLowerCase(Locale.US).endsWith(".xml")) {
                            adaptiveXmls.add(path);
                            addLayers(zip, arsc, path, wanted);
                        }
                    }
                }
            }
        }
        if (discoveredRoles != null) discoveredRoles.putAll(wanted);
        int badgeNumber = opts.displayBadgeNumber > 0 ? opts.displayBadgeNumber : opts.cloneNumber;
        boolean hasBadgeText = opts.badgeText != null && !opts.badgeText.trim().isEmpty();
        boolean drawBadge = opts.badgeIcon || hasBadgeText;
        byte[] customIconBytes = null;
        if (opts.customIconFile != null && opts.customIconFile.isFile()) {
            try (FileInputStream cfis = new FileInputStream(opts.customIconFile)) {
                customIconBytes = readAll(cfis);
            } catch (Throwable t) {
                Log.w("openappcc", "cannot read custom icon", t);
            }
        }
        Set<String> flattenedPaths = new HashSet<>();
        if (opts.flattenAdaptiveIcon && customIconBytes == null && !adaptiveXmls.isEmpty()) {
            for (String xmlPath : adaptiveXmls) {
                String[] pair = resolveAdaptiveIconPair(zip, arsc, xmlPath);
                if (pair == null) continue;
                String bgPath = pair[0];
                String fgPath = pair[1];
                byte[] bgBytes = readZipBytesQuietly(zip, bgPath);
                byte[] fgBytes = readZipBytesQuietly(zip, fgPath);
                byte[] flatPng = Icon.compositeAdaptive(bgBytes, fgBytes);
                if (flatPng == null) continue;
                byte[] paintedFlat = Icon.paint(flatPng, badgeNumber, ICON_STRENGTH,
                        drawBadge, false, opts.tintIcon, opts.flipIcon, opts.rotateIcon,
                        opts.badgeText, opts.multiColor, opts.badgeScale, opts.iconPadding,
                        opts.iconSaturation, opts.invertIcon, opts.flipIconVertical);
                byte[] finalBytes = paintedFlat != null ? paintedFlat : flatPng;
                String targetPath = fgPath != null ? fgPath : bgPath;
                if (targetPath != null) {
                    out.put(targetPath, finalBytes);
                    flattenedPaths.add(targetPath);
                }
            }
        }
        for (Map.Entry<String, String> e : wanted.entrySet()) {
            String path = e.getKey();
            String role = e.getValue();
            if ("monochrome".equals(role) || flattenedPaths.contains(path)) continue;
            ZipEntry entry = zip.getEntry(path);
            if (entry == null) continue;
            boolean tintOnly = "background".equals(role);
            boolean layer = "foreground".equals(role);
            byte[] bytes;
            if (customIconBytes != null && !tintOnly) {
                bytes = customIconBytes;
            } else {
                try (InputStream in = zip.getInputStream(entry)) {
                    bytes = readAll(in);
                }
            }
            byte[] painted = Icon.paint(bytes, badgeNumber, ICON_STRENGTH,
                    drawBadge && !tintOnly, layer, opts.tintIcon, opts.flipIcon, opts.rotateIcon,
                    opts.badgeText, opts.multiColor, opts.badgeScale, opts.iconPadding,
                    opts.iconSaturation, opts.invertIcon, opts.flipIconVertical);
            if (painted != bytes) out.put(path, painted);
            else if (customIconBytes != null && !tintOnly) out.put(path, customIconBytes);
        }
        Log.i("openappcc", "icons painted=" + out.size() + "/" + wanted.size());
    }

    private static byte[] readZipBytesQuietly(ZipFile zip, String path) {
        if (zip == null || path == null) return null;
        ZipEntry entry = zip.getEntry(path);
        if (entry == null) return null;
        try (InputStream in = zip.getInputStream(entry)) {
            return readAll(in);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static String[] resolveAdaptiveIconPair(ZipFile zip, byte[] arsc, String xmlPath) {
        if (zip == null || xmlPath == null) return null;
        ZipEntry entry = zip.getEntry(xmlPath);
        if (entry == null) return null;
        try (InputStream in = zip.getInputStream(entry)) {
            Axml doc = Axml.parse(readAll(in));
            if (doc.element("adaptive-icon") == null) return null;
            String bgPath = null;
            String fgPath = null;
            long bgSize = -1L;
            long fgSize = -1L;
            for (Axml.Node n : doc.nodes) {
                if (n.kind != Axml.START) continue;
                boolean isBg = "background".equals(n.name);
                boolean isFg = "foreground".equals(n.name);
                if (!isBg && !isFg) continue;
                Axml.Attr d = Axml.attr(n, "drawable");
                if (d == null) continue;
                List<String> cands = new ArrayList<>();
                if (d.type == 0x01 && arsc != null) {
                    for (String sub : Arsc.paths(arsc, d.data)) {
                        if (sub != null && Icon.isRaster(sub)) cands.add(sub);
                    }
                } else if (d.type == 0x03 && d.raw != null && Icon.isRaster(d.raw)) {
                    cands.add(d.raw);
                }
                for (String c : cands) {
                    ZipEntry ce = zip.getEntry(c);
                    long sz = ce != null ? ce.getSize() : 0L;
                    if (isBg && (bgPath == null || sz >= bgSize)) {
                        bgPath = c;
                        bgSize = sz;
                    } else if (isFg && (fgPath == null || sz >= fgSize)) {
                        fgPath = c;
                        fgSize = sz;
                    }
                }
            }
            if (bgPath == null && fgPath == null) return null;
            return new String[]{bgPath, fgPath};
        } catch (Throwable ignored) {
            return null;
        }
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
        injectBootstrapProvider(ax, newPackage, exported, false);
    }

    static void injectBootstrapProvider(Axml ax, String newPackage, boolean exported, boolean directBootAware) {
        int appEnd = -1;
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
            if (n.kind == Axml.START && "provider".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && "io.openappcc.hook.BootstrapProvider".equals(nm.raw)) {
                    Axml.setAttr(n, "authorities", newPackage + ".openappcc.bootstrap");
                    Axml.setBool(n, "exported", exported);
                    if (directBootAware) Axml.setBool(n, "directBootAware", true);
                    else n.attrs.removeIf(a -> "directBootAware".equals(a.name));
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
        if (directBootAware) Axml.setBool(start, "directBootAware", true);

        Axml.Node end = new Axml.Node();
        end.kind = Axml.END;
        end.line = 1;
        end.name = "provider";

        ax.nodes.add(appEnd, end);
        ax.nodes.add(appEnd, start);
    }

    static void removeDocsProvider(Axml ax) {
        List<Axml.Node> toRemove = new ArrayList<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START && "provider".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && "io.openappcc.hook.BootstrapProvider$DocsProvider".equals(nm.raw)) {
                    toRemove.add(n);
                }
            }
        }
        for (Axml.Node n : toRemove) ax.removeElement(n);
    }

    static void injectDocsProvider(Axml ax, String newPackage) {
        removeDocsProvider(ax);
        int appEnd = -1;
        for (int i = 0; i < ax.nodes.size(); i++) {
            Axml.Node n = ax.nodes.get(i);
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
        Axml.setAttr(start, "name", "io.openappcc.hook.BootstrapProvider$DocsProvider");
        Axml.setAttr(start, "authorities", newPackage + ".openappcc.docs");
        Axml.setBool(start, "exported", true);
        Axml.setBool(start, "grantUriPermissions", true);
        Axml.setAttr(start, "permission", "android.permission.MANAGE_DOCUMENTS");

        Axml.Node filterStart = new Axml.Node();
        filterStart.kind = Axml.START;
        filterStart.line = 1;
        filterStart.name = "intent-filter";

        Axml.Node actionStart = new Axml.Node();
        actionStart.kind = Axml.START;
        actionStart.line = 1;
        actionStart.name = "action";
        Axml.setAttr(actionStart, "name", "android.content.action.DOCUMENTS_PROVIDER");

        Axml.Node actionEnd = new Axml.Node();
        actionEnd.kind = Axml.END;
        actionEnd.line = 1;
        actionEnd.name = "action";

        Axml.Node filterEnd = new Axml.Node();
        filterEnd.kind = Axml.END;
        filterEnd.line = 1;
        filterEnd.name = "intent-filter";

        Axml.Node end = new Axml.Node();
        end.kind = Axml.END;
        end.line = 1;
        end.name = "provider";

        ax.nodes.add(appEnd, end);
        ax.nodes.add(appEnd, filterEnd);
        ax.nodes.add(appEnd, actionEnd);
        ax.nodes.add(appEnd, actionStart);
        ax.nodes.add(appEnd, filterStart);
        ax.nodes.add(appEnd, start);
    }

    static void removeBootReceiver(Axml ax) {
        List<Axml.Node> toRemove = new ArrayList<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START && "receiver".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && BOOT_RECEIVER_CLASS.equals(nm.raw)) {
                    toRemove.add(n);
                }
            }
        }
        for (Axml.Node n : toRemove) ax.removeElement(n);
    }

    static void injectBootReceiver(Axml ax) {
        removeBootReceiver(ax);
        int appEnd = appEndIndex(ax);
        if (appEnd < 0) return;

        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.line = 1;
        start.name = "receiver";
        Axml.setAttr(start, "name", BOOT_RECEIVER_CLASS);
        Axml.setBool(start, "exported", false);

        Axml.Node filterStart = new Axml.Node();
        filterStart.kind = Axml.START;
        filterStart.line = 1;
        filterStart.name = "intent-filter";

        Axml.Node actionStart = new Axml.Node();
        actionStart.kind = Axml.START;
        actionStart.line = 1;
        actionStart.name = "action";
        Axml.setAttr(actionStart, "name", "android.intent.action.BOOT_COMPLETED");

        Axml.Node actionEnd = new Axml.Node();
        actionEnd.kind = Axml.END;
        actionEnd.line = 1;
        actionEnd.name = "action";

        Axml.Node filterEnd = new Axml.Node();
        filterEnd.kind = Axml.END;
        filterEnd.line = 1;
        filterEnd.name = "intent-filter";

        Axml.Node end = new Axml.Node();
        end.kind = Axml.END;
        end.line = 1;
        end.name = "receiver";

        ax.nodes.add(appEnd, end);
        ax.nodes.add(appEnd, filterEnd);
        ax.nodes.add(appEnd, actionEnd);
        ax.nodes.add(appEnd, actionStart);
        ax.nodes.add(appEnd, filterStart);
        ax.nodes.add(appEnd, start);
    }

    static void removeLaunchTileService(Axml ax) {
        List<Axml.Node> toRemove = new ArrayList<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START && "service".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && LAUNCH_TILE_SERVICE_CLASS.equals(nm.raw)) {
                    toRemove.add(n);
                }
            }
        }
        for (Axml.Node n : toRemove) ax.removeElement(n);
    }

    static void injectLaunchTileService(Axml ax) {
        removeLaunchTileService(ax);
        int appEnd = appEndIndex(ax);
        if (appEnd < 0) return;

        Axml.Node start = new Axml.Node();
        start.kind = Axml.START;
        start.line = 1;
        start.name = "service";
        Axml.setAttr(start, "name", LAUNCH_TILE_SERVICE_CLASS);
        Axml.setAttr(start, "permission", "android.permission.BIND_QUICK_SETTINGS_TILE");
        Axml.setBool(start, "exported", true);

        Axml.Node filterStart = new Axml.Node();
        filterStart.kind = Axml.START;
        filterStart.line = 1;
        filterStart.name = "intent-filter";

        Axml.Node actionStart = new Axml.Node();
        actionStart.kind = Axml.START;
        actionStart.line = 1;
        actionStart.name = "action";
        Axml.setAttr(actionStart, "name", "android.service.quicksettings.action.QS_TILE");

        Axml.Node actionEnd = new Axml.Node();
        actionEnd.kind = Axml.END;
        actionEnd.line = 1;
        actionEnd.name = "action";

        Axml.Node filterEnd = new Axml.Node();
        filterEnd.kind = Axml.END;
        filterEnd.line = 1;
        filterEnd.name = "intent-filter";

        Axml.Node end = new Axml.Node();
        end.kind = Axml.END;
        end.line = 1;
        end.name = "service";

        ax.nodes.add(appEnd, end);
        ax.nodes.add(appEnd, filterEnd);
        ax.nodes.add(appEnd, actionEnd);
        ax.nodes.add(appEnd, actionStart);
        ax.nodes.add(appEnd, filterStart);
        ax.nodes.add(appEnd, start);
    }

    private static int parseDexIndex(String name) {
        if (name == null || !name.matches("classes\\d*\\.dex")) return 0;
        String num = name.substring(7, name.length() - 4);
        if (num.isEmpty()) return 1;
        try {
            return Integer.parseInt(num);
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static void stripSplitMetadata(Axml ax) {
        for (Axml.Node n : ax.nodes) {
            if (n.kind != Axml.START) continue;
            if ("manifest".equals(n.name) || "application".equals(n.name)) {
                n.attrs.removeIf(a -> "isSplitRequired".equals(a.name)
                        || "requiredSplitTypes".equals(a.name)
                        || "splitTypes".equals(a.name));
            }
        }
        List<Axml.Node> dropMeta = new ArrayList<>();
        for (Axml.Node n : ax.nodes) {
            if (n.kind == Axml.START && "meta-data".equals(n.name)) {
                Axml.Attr nm = Axml.attr(n, "name");
                if (nm != null && ("com.android.vending.splits".equals(nm.raw)
                        || "com.android.vending.splits.required".equals(nm.raw)
                        || "com.android.vending.derived.apk.id".equals(nm.raw))) {
                    dropMeta.add(n);
                }
            }
        }
        for (Axml.Node n : dropMeta) ax.removeElement(n);
    }

    private static void copyZipEntryToOut(ZipFile zf, ZipEntry e, String outName, byte[] overrideData,
                                          boolean store, int align, ZipOutputStream out,
                                          Counting counting, byte[] copyBuf) throws Exception {
        ZipEntry ne = new ZipEntry(outName);
        if (store) {
            long size;
            CRC32 crc = new CRC32();
            if (overrideData != null) {
                size = overrideData.length;
                crc.update(overrideData);
            } else {
                size = 0;
                try (InputStream in = zf.getInputStream(e)) {
                    int r;
                    while ((r = in.read(copyBuf)) > 0) {
                        crc.update(copyBuf, 0, r);
                        size += r;
                    }
                }
            }
            setStoredAligned(ne, outName, size, crc.getValue(), counting.count, align);
        }
        out.putNextEntry(ne);
        if (overrideData != null) {
            out.write(overrideData);
        } else {
            try (InputStream in = zf.getInputStream(e)) {
                int r;
                while ((r = in.read(copyBuf)) > 0) out.write(copyBuf, 0, r);
            }
        }
        out.closeEntry();
    }

    private static byte[] readAllLimited(InputStream in, int maxBytes, String label) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int r;
        while ((r = in.read(buf)) > 0) {
            if (r > maxBytes - total) {
                throw new IllegalArgumentException(label + " exceeds max size (" + maxBytes + " bytes)");
            }
            out.write(buf, 0, r);
            total += r;
        }
        return out.toByteArray();
    }

    private static void validateSafeSplitEntryName(String name) {
        if (name.indexOf('\0') >= 0 || name.startsWith("/") || name.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Unsafe archive entry name: " + name);
        }
        String[] parts = name.split("/");
        for (String p : parts) {
            if ("..".equals(p)) {
                throw new IllegalArgumentException("Path traversal in archive entry name: " + name);
            }
        }
    }

    public static File mergeSplitApks(File baseApk, List<File> splits, File outMergedApk) throws Exception {
        return mergeSplitApks(baseApk, splits, outMergedApk, null);
    }

    public static File mergeSplitApks(File baseApk, List<File> splits, File outMergedApk, List<String> warnings) throws Exception {
        if (baseApk == null || !baseApk.isFile()) {
            throw new IllegalArgumentException("Base APK missing");
        }
        if (outMergedApk == null) {
            throw new IllegalArgumentException("Output merged APK path missing");
        }
        File parent = outMergedApk.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        File tmpOut = new File(parent, outMergedApk.getName() + ".merging." + System.nanoTime());
        byte[] copyBuf = new byte[65536];
        Set<String> written = new HashSet<>();
        int maxDexIdx = 0;
        int totalEntries = 0;
        boolean ok = false;
        ZipOutputStream out = null;
        try (ZipFile baseZip = new ZipFile(baseApk)) {
            ZipEntry manEntry = baseZip.getEntry("AndroidManifest.xml");
            if (manEntry == null) throw new IllegalStateException("AndroidManifest.xml missing in base APK");
            Axml ax;
            try (InputStream in = baseZip.getInputStream(manEntry)) {
                ax = Axml.parse(readAllLimited(in, MAX_MANIFEST_BYTES, "AndroidManifest.xml"));
            }
            stripSplitMetadata(ax);
            byte[] mergedManifest = ax.toBytes();

            Counting counting = new Counting(new BufferedOutputStream(new FileOutputStream(tmpOut), 1 << 16));
            out = new ZipOutputStream(counting);
            out.setLevel(9);

            // Place resources.arsc as entry #0 (STORED, 4B-aligned) for direct mmap startup.
            ZipEntry baseArsc = baseZip.getEntry("resources.arsc");
            if (baseArsc != null) {
                copyZipEntryToOut(baseZip, baseArsc, "resources.arsc", null, true, 4, out, counting, copyBuf);
                written.add("resources.arsc");
                totalEntries++;
            }

            Enumeration<? extends ZipEntry> baseIt = baseZip.entries();
            while (baseIt.hasMoreElements()) {
                ZipEntry e = baseIt.nextElement();
                if (++totalEntries > MAX_SPLIT_ENTRIES) {
                    throw new IllegalArgumentException("Split APK set exceeds max entry count (" + MAX_SPLIT_ENTRIES + ")");
                }
                String name = e.getName();
                if (name == null || name.isEmpty() || name.endsWith("/") || isSignatureFile(name)) continue;
                validateSafeSplitEntryName(name);
                if (!written.add(name)) continue;
                int dexIdx = parseDexIndex(name);
                if (dexIdx > maxDexIdx) maxDexIdx = dexIdx;
                boolean isArsc = "resources.arsc".equals(name);
                boolean isSo = name.endsWith(".so");
                boolean store = isArsc || isSo || e.getMethod() == ZipEntry.STORED;
                int align = isSo ? 16384 : 4;
                byte[] override = "AndroidManifest.xml".equals(name) ? mergedManifest : null;
                copyZipEntryToOut(baseZip, e, name, override, store, align, out, counting, copyBuf);
            }

            if (splits != null) {
                for (File split : splits) {
                    if (split == null || !split.isFile() || split.equals(baseApk)) continue;
                    int resCollisions = 0;
                    boolean sawSplitArsc = false;
                    try (ZipFile sz = new ZipFile(split)) {
                        Enumeration<? extends ZipEntry> it = sz.entries();
                        while (it.hasMoreElements()) {
                            ZipEntry e = it.nextElement();
                            if (++totalEntries > MAX_SPLIT_ENTRIES) {
                                throw new IllegalArgumentException("Split APK set exceeds max entry count (" + MAX_SPLIT_ENTRIES + ")");
                            }
                            String name = e.getName();
                            if (name == null || name.isEmpty() || name.endsWith("/") || isSignatureFile(name)) continue;
                            validateSafeSplitEntryName(name);
                            if ("resources.arsc".equals(name)) {
                                sawSplitArsc = true;
                                continue;
                            }
                            if ("AndroidManifest.xml".equals(name)) continue;
                            boolean isDex = name.matches("classes\\d*\\.dex");
                            boolean isLib = name.startsWith("lib/");
                            boolean isAsset = name.startsWith("assets/");
                            boolean isRes = name.startsWith("res/");
                            if (!isDex && !isLib && !isAsset && !isRes) continue;

                            String outName;
                            if (isDex) {
                                int nextIdx = ++maxDexIdx;
                                outName = nextIdx == 1 ? "classes.dex" : ("classes" + nextIdx + ".dex");
                                while (!written.add(outName)) {
                                    nextIdx = ++maxDexIdx;
                                    outName = "classes" + nextIdx + ".dex";
                                }
                            } else {
                                if (!written.add(name)) {
                                    if (isRes) resCollisions++;
                                    continue;
                                }
                                outName = name;
                            }
                            boolean isSo = outName.endsWith(".so");
                            boolean store = isSo || e.getMethod() == ZipEntry.STORED;
                            int align = isSo ? 16384 : 4;
                            copyZipEntryToOut(sz, e, outName, null, store, align, out, counting, copyBuf);
                        }
                    }
                    if (sawSplitArsc) {
                        String msg = "Feature split " + split.getName()
                                + " contains its own resources.arsc (not merged; install as split set if resources break)";
                        if (warnings != null) warnings.add(msg);
                        Log.w("openappcc.Cloner", msg);
                    }
                    if (resCollisions > 0) {
                        String msg = "Split " + split.getName() + " had " + resCollisions
                                + " colliding res/ entry(s) skipped (kept base/earlier split)";
                        if (warnings != null) warnings.add(msg);
                        Log.w("openappcc.Cloner", msg);
                    }
                }
            }

            out.finish();
            out.flush();
            out.close();
            out = null;

            if (!tmpOut.renameTo(outMergedApk)) {
                if (outMergedApk.exists()) outMergedApk.delete();
                if (!tmpOut.renameTo(outMergedApk)) {
                    throw new IllegalStateException("Failed to write merged APK: " + outMergedApk.getName());
                }
            }
            ok = true;
            return outMergedApk;
        } finally {
            if (out != null) {
                try { out.close(); } catch (Exception ignored) {}
            }
            if (!ok && tmpOut.exists()) tmpOut.delete();
        }
    }

    private static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    public static String hashPinPbkdf2(String pin) throws Exception {
        byte[] salt = new byte[PBKDF2_SALT_BYTES];
        new java.security.SecureRandom().nextBytes(salt);
        char[] chars = (pin != null ? pin : "").toCharArray();
        byte[] hash = null;
        javax.crypto.spec.PBEKeySpec spec = null;
        try {
            spec = new javax.crypto.spec.PBEKeySpec(chars, salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS);
            javax.crypto.SecretKeyFactory skf = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            hash = skf.generateSecret(spec).getEncoded();
            return "pbkdf2$" + PBKDF2_ITERATIONS + "$" + toHex(salt) + "$" + toHex(hash);
        } finally {
            Arrays.fill(chars, '\0');
            if (spec != null) spec.clearPassword();
            if (hash != null) Arrays.fill(hash, (byte) 0);
        }
    }

    private static Axml.Attr plainAttr(String name, String value) {
        Axml.Attr a = new Axml.Attr();
        a.ns = null;
        a.name = name;
        a.raw = value;
        a.type = 0x03;
        a.data = 0;
        a.resId = 0L;
        return a;
    }

    private static Axml.Attr plainBoolAttr(String name, boolean value) {
        Axml.Attr a = new Axml.Attr();
        a.ns = null;
        a.name = name;
        a.raw = value ? "true" : "false";
        a.type = 0x12;
        a.data = value ? -1 : 0;
        a.resId = 0L;
        return a;
    }

    static byte[] buildUserCaNscXml(boolean cleartextAllowed) {
        Axml doc = new Axml();
        Axml.Node rootS = new Axml.Node();
        rootS.kind = Axml.START;
        rootS.line = 1;
        rootS.name = "network-security-config";
        doc.nodes.add(rootS);

        Axml.Node baseS = new Axml.Node();
        baseS.kind = Axml.START;
        baseS.line = 1;
        baseS.name = "base-config";
        baseS.attrs.add(plainBoolAttr("cleartextTrafficPermitted", cleartextAllowed));
        doc.nodes.add(baseS);

        Axml.Node trustS = new Axml.Node();
        trustS.kind = Axml.START;
        trustS.line = 1;
        trustS.name = "trust-anchors";
        doc.nodes.add(trustS);

        Axml.Node certSysS = new Axml.Node();
        certSysS.kind = Axml.START;
        certSysS.line = 1;
        certSysS.name = "certificates";
        certSysS.attrs.add(plainAttr("src", "system"));
        doc.nodes.add(certSysS);
        Axml.Node certSysE = new Axml.Node();
        certSysE.kind = Axml.END;
        certSysE.line = 1;
        certSysE.name = "certificates";
        doc.nodes.add(certSysE);

        Axml.Node certUserS = new Axml.Node();
        certUserS.kind = Axml.START;
        certUserS.line = 1;
        certUserS.name = "certificates";
        certUserS.attrs.add(plainAttr("src", "user"));
        doc.nodes.add(certUserS);
        Axml.Node certUserE = new Axml.Node();
        certUserE.kind = Axml.END;
        certUserE.line = 1;
        certUserE.name = "certificates";
        doc.nodes.add(certUserE);

        Axml.Node trustE = new Axml.Node();
        trustE.kind = Axml.END;
        trustE.line = 1;
        trustE.name = "trust-anchors";
        doc.nodes.add(trustE);

        Axml.Node baseE = new Axml.Node();
        baseE.kind = Axml.END;
        baseE.line = 1;
        baseE.name = "base-config";
        doc.nodes.add(baseE);

        Axml.Node rootE = new Axml.Node();
        rootE.kind = Axml.END;
        rootE.line = 1;
        rootE.name = "network-security-config";
        doc.nodes.add(rootE);

        return doc.toBytes();
    }

    static boolean needsBootstrapHook(Options opts) {
        return opts != null && !opts.isSplit;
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
        Object[] ks = loadKeyForPackage(ctx, resolveTargetPackage(srcApk, opts));
        String signerName = (ks.length >= 3 && ks[2] instanceof String && !((String) ks[2]).isEmpty())
                ? (String) ks[2] : DEFAULT_SIGNER_NAME;
        if (opts != null && !opts.isSplit && (opts.managerCertSha256 == null || opts.managerCertSha256.isEmpty())) {
            opts.managerCertSha256 = ownCertSha256(ctx);
        }
        if (needsBootstrapHook(opts) && opts.hookDex == null) {
            try (InputStream in = ctx.getAssets().open("hook.dex")) {
                opts.hookDex = readAll(in);
            }
        }
        return cloneWithAlias(srcApk, outFile, (PrivateKey) ks[0], (X509Certificate) ks[1], signerName, opts);
    }

    public static Result cloneWith(File srcApk, File outFile, PrivateKey key, X509Certificate cert, Options opts)
            throws Exception {
        return cloneWithAlias(srcApk, outFile, key, cert, DEFAULT_SIGNER_NAME, opts);
    }

    private static Result cloneWithAlias(File srcApk, File outFile, PrivateKey key, X509Certificate cert,
                                         String signerAlias, Options opts) throws Exception {
        if (opts == null) opts = new Options();
        Result result = new Result();
        Result.stage = "open zip";
        ZipFile zip = new ZipFile(srcApk);
        File unsignedFile = null;
        File seedTempFile = null;
        OutputStream unsignedRaw = null;
        ZipOutputStream out = null;
        boolean outExistedBefore = outFile != null && outFile.exists();
        boolean signedOk = false;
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
            Map<String, byte[]> nscPatches = new LinkedHashMap<>();
            if (!opts.isSplit) {
                forceRebase(ax, newPackage, result.warnings, result.forcedPairs);
                stampClone(ax, opts.cloneNumber, baseOrigPackage);
                Axml.Node prevSig = findMetaNode(ax, "io.openappcc.ORIGINAL_SIG");
                Axml.Attr prevSigVal = prevSig != null ? Axml.attr(prevSig, "value") : null;
                String savedOrigSig = (prevSigVal != null && prevSigVal.raw != null && !prevSigVal.raw.isEmpty())
                        ? prevSigVal.raw : null;
                String bootstrapFactoryName = "io.openappcc.hook.BootstrapProvider$BootstrapAppComponentFactory";
                Axml.Node appNodeForFactory = ax.element("application");
                Axml.Attr curFactoryAttr = appNodeForFactory != null ? Axml.attr(appNodeForFactory, "appComponentFactory") : null;
                String savedOrigFactory = null;
                if (curFactoryAttr != null && curFactoryAttr.raw != null && !curFactoryAttr.raw.isEmpty()
                        && !bootstrapFactoryName.equals(curFactoryAttr.raw)) {
                    savedOrigFactory = curFactoryAttr.raw;
                } else {
                    Axml.Node prevFacNode = findMetaNode(ax, "io.openappcc.ORIG_APP_COMPONENT_FACTORY");
                    Axml.Attr prevFacVal = prevFacNode != null ? Axml.attr(prevFacNode, "value") : null;
                    if (prevFacVal != null && prevFacVal.raw != null && !prevFacVal.raw.isEmpty()) {
                        savedOrigFactory = prevFacVal.raw;
                    }
                }
                for (String hk : new String[]{
                        "io.openappcc.ORIGINAL_SIG", "io.openappcc.ANDROID_ID",
                        "io.openappcc.SCREENSHOTS", "io.openappcc.LOCALE",
                        "io.openappcc.BUILD_MODEL", "io.openappcc.MANAGER_CERT",
                        "io.openappcc.KEEP_SCREEN_ON", "io.openappcc.IMMERSIVE",
                        "io.openappcc.CLEAR_ON_EXIT", "io.openappcc.WEBVIEW_DEBUG",
                        "io.openappcc.JVM_PROXY", "io.openappcc.BUILD_PROPS",
                        "io.openappcc.FORCE_CLOSE_EXIT", "io.openappcc.LOCK_PIN_HASH",
                        "io.openappcc.BIOMETRIC_LOCK", "io.openappcc.NOTE",
                        "io.openappcc.CONFIRM_EXIT", "io.openappcc.STATUS_BAR_COLOR",
                        "io.openappcc.NAV_BAR_COLOR", "io.openappcc.BRIGHTNESS",
                        "io.openappcc.FONT_SCALE", "io.openappcc.WELCOME_MSG",
                        "io.openappcc.USER_AGENT", "io.openappcc.EXPIRY_DATE",
                        "io.openappcc.INCOGNITO_KB", "io.openappcc.MINIMIZE_BACK",
                        "io.openappcc.EXIT_TIMER_MIN", "io.openappcc.MUTE_NOTIFS",
                        "io.openappcc.IGNORE_CRASHES", "io.openappcc.NO_STRICT_MODE",
                        "io.openappcc.CLIPBOARD_TIMEOUT",
                        "io.openappcc.FORCE_DARK", "io.openappcc.CUTOUT_MODE",
                        "io.openappcc.FORCE_COPY", "io.openappcc.DECOY_CALC",
                        "io.openappcc.HIDE_NOTIF_DOTS", "io.openappcc.STRIP_NOTIF_ACTIONS",
                        "io.openappcc.MUTE_AUDIO_START", "io.openappcc.RESTORE_SEED_START",
                        "io.openappcc.DELETE_ON_EXIT", "io.openappcc.EXIT_BROADCAST",
                        "io.openappcc.TRANSITION_ANIM", "io.openappcc.LOCK_PATTERN_HASH",
                        "io.openappcc.LOCK_OTP_SECRET", "io.openappcc.LOCK_OTP_ENABLED",
                        "io.openappcc.PREFS_INSPECTOR",
                        "io.openappcc.NOTIF_COLOR", "io.openappcc.NOTIF_NO_VIBRATE",
                        "io.openappcc.NOTIF_VISIBILITY", "io.openappcc.IN_APP_BROWSER",
                        "io.openappcc.HOOK_SHORTCUTS",
                        "io.openappcc.ORIG_APP_COMPONENT_FACTORY"}) {
                    Axml.Node hn = findMetaNode(ax, hk);
                    if (hn != null) Axml.setAttr(hn, "value", "");
                }
                if (opts.cloneNote != null && !opts.cloneNote.trim().isEmpty()) {
                    upsertMetaStr(ax, "io.openappcc.NOTE", opts.cloneNote.trim());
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
                    hookReady = true;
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
                    if (opts.keepScreenOn) {
                        upsertMetaStr(ax, "io.openappcc.KEEP_SCREEN_ON", "true");
                        hookReady = true;
                    }
                    if (opts.immersiveMode) {
                        upsertMetaStr(ax, "io.openappcc.IMMERSIVE", "true");
                        hookReady = true;
                    }
                    if (opts.clearCacheOnExit) {
                        upsertMetaStr(ax, "io.openappcc.CLEAR_ON_EXIT", "true");
                        hookReady = true;
                    }
                    if (opts.webViewDebug) {
                        upsertMetaStr(ax, "io.openappcc.WEBVIEW_DEBUG", "true");
                        hookReady = true;
                    }
                    if (opts.jvmProxy != null && !opts.jvmProxy.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.JVM_PROXY", opts.jvmProxy.trim());
                        hookReady = true;
                    }
                    if (opts.buildProps != null && !opts.buildProps.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.BUILD_PROPS", opts.buildProps.trim());
                        hookReady = true;
                    }
                    if (opts.forceCloseOnExit) {
                        upsertMetaStr(ax, "io.openappcc.FORCE_CLOSE_EXIT", "true");
                        hookReady = true;
                    }
                    if (opts.lockPinHash != null && !opts.lockPinHash.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.LOCK_PIN_HASH", opts.lockPinHash.trim());
                        hookReady = true;
                    }
                    if (opts.biometricLock) {
                        upsertMetaStr(ax, "io.openappcc.BIOMETRIC_LOCK", "true");
                        hookReady = true;
                    }
                    if (opts.confirmExit) {
                        upsertMetaStr(ax, "io.openappcc.CONFIRM_EXIT", "true");
                        hookReady = true;
                    }
                    if (opts.statusBarColor != null && !opts.statusBarColor.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.STATUS_BAR_COLOR", opts.statusBarColor.trim());
                        hookReady = true;
                    }
                    if (opts.navBarColor != null && !opts.navBarColor.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.NAV_BAR_COLOR", opts.navBarColor.trim());
                        hookReady = true;
                    }
                    if (opts.screenBrightness >= 1 && opts.screenBrightness <= 100) {
                        upsertMetaStr(ax, "io.openappcc.BRIGHTNESS", String.valueOf(opts.screenBrightness));
                        hookReady = true;
                    }
                    if (opts.fontScalePct != 100 && opts.fontScalePct >= 75 && opts.fontScalePct <= 150) {
                        upsertMetaStr(ax, "io.openappcc.FONT_SCALE", String.valueOf(opts.fontScalePct));
                        hookReady = true;
                    }
                    if (opts.welcomeMessage != null && !opts.welcomeMessage.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.WELCOME_MSG", opts.welcomeMessage.trim());
                        hookReady = true;
                    }
                    if (opts.customUserAgent != null && !opts.customUserAgent.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.USER_AGENT", opts.customUserAgent.trim());
                        hookReady = true;
                    }
                    if (opts.expiryDate != null && !opts.expiryDate.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.EXPIRY_DATE", opts.expiryDate.trim());
                        hookReady = true;
                    }
                    if (opts.incognitoKeyboard) {
                        upsertMetaStr(ax, "io.openappcc.INCOGNITO_KB", "true");
                        hookReady = true;
                    }
                    if (opts.minimizeOnBack) {
                        upsertMetaStr(ax, "io.openappcc.MINIMIZE_BACK", "true");
                        hookReady = true;
                    }
                    if (opts.exitTimerMinutes > 0) {
                        upsertMetaStr(ax, "io.openappcc.EXIT_TIMER_MIN", String.valueOf(opts.exitTimerMinutes));
                        hookReady = true;
                    }
                    if (opts.muteNotifications) {
                        upsertMetaStr(ax, "io.openappcc.MUTE_NOTIFS", "true");
                        hookReady = true;
                    }
                    if (opts.ignoreCrashes) {
                        upsertMetaStr(ax, "io.openappcc.IGNORE_CRASHES", "true");
                        hookReady = true;
                    }
                    if (opts.disableStrictMode) {
                        upsertMetaStr(ax, "io.openappcc.NO_STRICT_MODE", "true");
                        hookReady = true;
                    }
                    if (opts.clipboardTimeoutSec > 0) {
                        upsertMetaStr(ax, "io.openappcc.CLIPBOARD_TIMEOUT", String.valueOf(opts.clipboardTimeoutSec));
                        hookReady = true;
                    }
                    if (opts.forceDarkMode != null) {
                        String fdm = opts.forceDarkMode.trim();
                        if ("on".equals(fdm) || "invert".equals(fdm)) {
                            upsertMetaStr(ax, "io.openappcc.FORCE_DARK", fdm);
                            hookReady = true;
                        }
                    }
                    if (opts.displayCutoutMode != null) {
                        String dcm = opts.displayCutoutMode.trim();
                        if ("shortEdges".equals(dcm) || "never".equals(dcm) || "always".equals(dcm)) {
                            upsertMetaStr(ax, "io.openappcc.CUTOUT_MODE", dcm);
                            hookReady = true;
                        }
                    }
                    if (opts.forceCopyText) {
                        upsertMetaStr(ax, "io.openappcc.FORCE_COPY", "true");
                        hookReady = true;
                    }
                    if (opts.decoyCalculator) {
                        upsertMetaStr(ax, "io.openappcc.DECOY_CALC", "true");
                        hookReady = true;
                    }
                    if (opts.hideNotificationDots) {
                        upsertMetaStr(ax, "io.openappcc.HIDE_NOTIF_DOTS", "true");
                        hookReady = true;
                    }
                    if (opts.stripNotificationActions) {
                        upsertMetaStr(ax, "io.openappcc.STRIP_NOTIF_ACTIONS", "true");
                        hookReady = true;
                    }
                    if (opts.muteAudioOnStart) {
                        upsertMetaStr(ax, "io.openappcc.MUTE_AUDIO_START", "true");
                        hookReady = true;
                    }
                    if (opts.restoreSeedOnStart) {
                        upsertMetaStr(ax, "io.openappcc.RESTORE_SEED_START", "true");
                        hookReady = true;
                    }
                    if (opts.deleteOnExitPaths != null && !opts.deleteOnExitPaths.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.DELETE_ON_EXIT", opts.deleteOnExitPaths.trim());
                        hookReady = true;
                    }
                    if (opts.exitBroadcastAction != null && !opts.exitBroadcastAction.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.EXIT_BROADCAST", opts.exitBroadcastAction.trim());
                        hookReady = true;
                    }
                    if (opts.transitionAnim != null) {
                        String ta = opts.transitionAnim.trim();
                        if ("fade".equals(ta) || "slide".equals(ta) || "zoom".equals(ta) || "none".equals(ta)) {
                            upsertMetaStr(ax, "io.openappcc.TRANSITION_ANIM", ta);
                            hookReady = true;
                        }
                    }
                    if (opts.lockPatternHash != null && !opts.lockPatternHash.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.LOCK_PATTERN_HASH", opts.lockPatternHash.trim());
                        hookReady = true;
                    }
                    if (opts.lockOtpEnabled || (opts.lockOtpSecret != null && !opts.lockOtpSecret.trim().isEmpty())) {
                        upsertMetaStr(ax, "io.openappcc.LOCK_OTP_ENABLED", "true");
                        hookReady = true;
                    }
                    if (opts.enablePrefsInspector) {
                        upsertMetaStr(ax, "io.openappcc.PREFS_INSPECTOR", "true");
                        hookReady = true;
                    }
                    if (opts.notifColor != null && !opts.notifColor.trim().isEmpty()) {
                        upsertMetaStr(ax, "io.openappcc.NOTIF_COLOR", opts.notifColor.trim());
                        hookReady = true;
                    }
                    if (opts.notifNoVibrate) {
                        upsertMetaStr(ax, "io.openappcc.NOTIF_NO_VIBRATE", "true");
                        hookReady = true;
                    }
                    if (opts.notifVisibility == 1 || opts.notifVisibility == 0 || opts.notifVisibility == -1) {
                        upsertMetaStr(ax, "io.openappcc.NOTIF_VISIBILITY", String.valueOf(opts.notifVisibility));
                        hookReady = true;
                    }
                    if (opts.inAppBrowser) {
                        upsertMetaStr(ax, "io.openappcc.IN_APP_BROWSER", "true");
                        hookReady = true;
                    }
                    if (opts.hookShortcuts) {
                        upsertMetaStr(ax, "io.openappcc.HOOK_SHORTCUTS", "true");
                        hookReady = true;
                    }
                    if (hasMgrCert) {
                        upsertMetaStr(ax, "io.openappcc.MANAGER_CERT", opts.managerCertSha256.toLowerCase(Locale.US));
                        hookReady = true;
                    }
                    if (hasSeedData) {
                        hookReady = true;
                    }
                    if (opts.exposeDocumentsProvider) {
                        injectDocsProvider(ax, newPackage);
                        hookReady = true;
                    } else {
                        removeDocsProvider(ax);
                    }
                    if (opts.autoStartOnBoot) {
                        ensureUsesPermission(ax, "android.permission.RECEIVE_BOOT_COMPLETED");
                        injectBootReceiver(ax);
                        hookReady = true;
                    } else {
                        removeBootReceiver(ax);
                    }
                    if (opts.quickSettingsTile) {
                        injectLaunchTileService(ax);
                        hookReady = true;
                    } else {
                        removeLaunchTileService(ax);
                    }
                    if (appNodeForFactory != null) {
                        if (opts.earlyAppComponentFactory) {
                            if (savedOrigFactory != null && !savedOrigFactory.isEmpty()) {
                                upsertMetaStr(ax, "io.openappcc.ORIG_APP_COMPONENT_FACTORY", savedOrigFactory);
                            }
                            Axml.setAttr(appNodeForFactory, "appComponentFactory", bootstrapFactoryName);
                            hookReady = true;
                        } else if (curFactoryAttr != null && bootstrapFactoryName.equals(curFactoryAttr.raw)) {
                            if (savedOrigFactory != null && !savedOrigFactory.isEmpty()) {
                                Axml.setAttr(appNodeForFactory, "appComponentFactory", savedOrigFactory);
                            } else {
                                appNodeForFactory.attrs.remove(curFactoryAttr);
                            }
                        }
                    }
                    if (hookReady) {
                        injectBootstrapProvider(ax, newPackage, hasMgrCert, opts.directBootAware);
                    } else {
                        removeBootstrapProvider(ax);
                    }
                } else {
                    removeBootstrapProvider(ax);
                    removeDocsProvider(ax);
                    removeBootReceiver(ax);
                    removeLaunchTileService(ax);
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
                if (opts.customVersionCode != null && !opts.customVersionCode.trim().isEmpty()) {
                    String vcRaw = opts.customVersionCode.trim();
                    try {
                        int newVc;
                        if (vcRaw.startsWith("+")) {
                            Axml.Attr curVc = Axml.attr(manifest, "versionCode");
                            int base = curVc != null ? curVc.data : 0;
                            newVc = base + Integer.parseInt(vcRaw.substring(1).trim());
                        } else {
                            newVc = Integer.parseInt(vcRaw);
                        }
                        if (newVc > 0) {
                            Axml.setInt(manifest, "versionCode", newVc);
                        } else {
                            result.warnings.add("customVersionCode ignored: must be > 0");
                        }
                    } catch (NumberFormatException nfe) {
                        result.warnings.add("customVersionCode ignored: invalid integer '" + vcRaw + "'");
                    }
                }
                if (opts.installLocation >= 0) {
                    Axml.setInt(manifest, "installLocation", opts.installLocation);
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
                if (effectiveSdk >= 33 && !opts.stripNotifications && !opts.muteNotifications) {
                    ensureUsesPermission(ax, "android.permission.POST_NOTIFICATIONS");
                }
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
                    if (opts.largeHeap) Axml.setBool(app, "largeHeap", true);
                    else if (opts.lowMemoryMode) Axml.setBool(app, "largeHeap", false);
                    if ("true".equals(opts.supportsRtl)) Axml.setBool(app, "supportsRtl", true);
                    else if ("false".equals(opts.supportsRtl)) Axml.setBool(app, "supportsRtl", false);
                    if (opts.resizeableActivity || opts.freeformWindow) Axml.setBool(app, "resizeableActivity", true);
                    if (opts.disableHardwareAccel) Axml.setBool(app, "hardwareAccelerated", false);
                    if (opts.noCleartextTraffic) Axml.setBool(app, "usesCleartextTraffic", false);
                    if (opts.requestAllFilesAccess) Axml.setBool(app, "requestLegacyExternalStorage", true);
                }
                if (opts.requestAllFilesAccess) {
                    ensureUsesPermission(ax, "android.permission.MANAGE_EXTERNAL_STORAGE");
                }
                if (opts.resizeableActivity || opts.freeformWindow) {
                    for (Axml.Node n : ax.nodes) {
                        if (n.kind == Axml.START && ("activity".equals(n.name) || "activity-alias".equals(n.name))) {
                            n.attrs.removeIf(a -> "resizeableActivity".equals(a.name));
                        }
                    }
                }
                if (opts.freeformWindow) {
                    upsertMetaBool(ax, "android.window.freeform", true);
                    upsertMetaBool(ax, "com.samsung.android.sdk.multiwindow.enable", true);
                }
                if (opts.maxAspect) {
                    upsertMetaStr(ax, "android.max_aspect", "2.4");
                }
                if (opts.webViewOptOut) {
                    upsertMetaBool(ax, "android.webkit.WebView.MetricsOptOut", true);
                    upsertMetaBool(ax, "android.webkit.WebView.EnableSafeBrowsing", false);
                }
                Set<String> dropPerms = parsePermissionList(opts.customStripPermissions);
                if (opts.stripInternet) dropPerms.add("android.permission.INTERNET");
                if (opts.stripNotifications) dropPerms.add("android.permission.POST_NOTIFICATIONS");
                if (opts.stripCameraMic) {
                    dropPerms.add("android.permission.CAMERA");
                    dropPerms.add("android.permission.RECORD_AUDIO");
                }
                if (opts.stripWakeNfcUsb) {
                    dropPerms.add("android.permission.WAKE_LOCK");
                    dropPerms.add("android.permission.NFC");
                    dropPerms.add("android.permission.BIND_DEVICE_ADMIN");
                }
                if (!dropPerms.isEmpty()) removeUsesPermissions(ax, dropPerms);
                if (opts.removeLauncherIcon) {
                    List<Axml.Node> dropNodes = new ArrayList<>();
                    Set<Axml.Node> affectedActivities = new HashSet<>();
                    Map<Axml.Node, List<Axml.Node>> shortcutsByActivity = new LinkedHashMap<>();
                    ArrayDeque<Axml.Node> stack = new ArrayDeque<>();
                    int queriesDepth = 0;
                    for (Axml.Node n : ax.nodes) {
                        if (n.kind == Axml.START) {
                            if ("queries".equals(n.name)) {
                                queriesDepth++;
                                stack.push(n);
                                continue;
                            }
                            if (queriesDepth > 0) {
                                stack.push(n);
                                continue;
                            }
                            Axml.Node parent = stack.peek();
                            if ("category".equals(n.name)) {
                                Axml.Attr nm = Axml.attr(n, "name");
                                if (nm != null && ("android.intent.category.LAUNCHER".equals(nm.raw)
                                        || "android.intent.category.LEANBACK_LAUNCHER".equals(nm.raw))) {
                                    dropNodes.add(n);
                                    for (Axml.Node anc : stack) {
                                        if ("activity".equals(anc.name) || "activity-alias".equals(anc.name)) {
                                            affectedActivities.add(anc);
                                            break;
                                        }
                                    }
                                }
                            } else if ("meta-data".equals(n.name) && parent != null
                                    && ("activity".equals(parent.name) || "activity-alias".equals(parent.name))) {
                                Axml.Attr nm = Axml.attr(n, "name");
                                if (nm != null && "android.app.shortcuts".equals(nm.raw)) {
                                    shortcutsByActivity.computeIfAbsent(parent, k -> new ArrayList<>()).add(n);
                                }
                            }
                            stack.push(n);
                        } else if (n.kind == Axml.END && !stack.isEmpty()) {
                            stack.pop();
                            if ("queries".equals(n.name) && queriesDepth > 0) queriesDepth--;
                        }
                    }
                    for (Axml.Node act : affectedActivities) {
                        List<Axml.Node> sc = shortcutsByActivity.get(act);
                        if (sc != null) dropNodes.addAll(sc);
                    }
                    for (Axml.Node c : dropNodes) ax.removeElement(c);
                }
                if (opts.tvLeanbackSupport) enableTvLeanbackSupport(ax);
                if (opts.noRelayoutOnRotate || opts.showOnLockScreen || opts.enablePip) {
                    for (Axml.Node n : ax.nodes) {
                        if (n.kind == Axml.START && "activity".equals(n.name)) {
                            if (opts.noRelayoutOnRotate) {
                                Axml.Attr cc = Axml.attr(n, "configChanges");
                                int cur = cc != null ? cc.data : 0;
                                Axml.setInt(n, "configChanges", cur | 0x0DA0);
                            }
                            if (opts.showOnLockScreen) {
                                Axml.setBool(n, "showOnLockScreen", true);
                                Axml.setBool(n, "turnScreenOn", true);
                            }
                            if (opts.enablePip) {
                                Axml.setBool(n, "supportsPictureInPicture", true);
                            }
                        }
                    }
                }
                if (opts.singleProcess) {
                    for (Axml.Node n : ax.nodes) {
                        if (n.kind == Axml.START && ("activity".equals(n.name) || "activity-alias".equals(n.name)
                                || "service".equals(n.name) || "receiver".equals(n.name) || "provider".equals(n.name))) {
                            n.attrs.removeIf(a -> "process".equals(a.name));
                        }
                    }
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
                if (opts.disableShareActions) disableShareActions(ax);
                if (opts.noWearable) disableWearable(ax);
                if (opts.noCrashReporters) disableCrashReporters(ax);
                if (opts.disableCustomTabs) disableCustomTabs(ax);
                if (opts.documentLaunchMode != null && !opts.documentLaunchMode.trim().isEmpty()) {
                    setDocumentLaunchMode(ax, opts.documentLaunchMode);
                }
                if (opts.trustUserCa) {
                    Axml.Node nscApp = ax.element("application");
                    Axml.Attr nscAttr = nscApp != null ? Axml.attr(nscApp, "networkSecurityConfig") : null;
                    byte[] nscBytes = buildUserCaNscXml(!opts.noCleartextTraffic);
                    boolean patchedExisting = false;
                    if (nscAttr != null && nscAttr.type == 0x01 && arscBytes != null) {
                        List<String> nscPaths = Arsc.paths(arscBytes, nscAttr.data);
                        for (String np : nscPaths) {
                            if (np != null && np.endsWith(".xml")) {
                                nscPatches.put(np, nscBytes);
                                patchedExisting = true;
                            }
                        }
                    }
                    if (!patchedExisting) {
                        if (arscBytes != null && nscApp != null) {
                            String nscResPath = "res/xml/openappcc_nsc.xml";
                            Arsc.InjectResult inj = Arsc.injectXmlResource(arscBytes, "openappcc_nsc", nscResPath);
                            if (inj != null && inj.arsc != null && inj.resId != 0) {
                                arscBytes = inj.arsc;
                                Axml.Attr target = Axml.attr(nscApp, "networkSecurityConfig");
                                if (target == null) {
                                    target = new Axml.Attr();
                                    target.name = "networkSecurityConfig";
                                    target.ns = ANDROID_NS;
                                    Long rid = Axml.ATTR_ID.get("networkSecurityConfig");
                                    if (rid != null) target.resId = rid;
                                    nscApp.attrs.add(target);
                                }
                                target.raw = null;
                                target.type = 0x01;
                                target.data = inj.resId;
                                if (target.resId == 0 && ANDROID_NS.equals(target.ns)) {
                                    Long rid = Axml.ATTR_ID.get("networkSecurityConfig");
                                    if (rid != null) target.resId = rid;
                                }
                                nscPatches.put(nscResPath, nscBytes);
                            } else {
                                result.warnings.add("trustUserCa skipped: could not inject networkSecurityConfig resource");
                            }
                        } else {
                            result.warnings.add("trustUserCa skipped: resources.arsc or application element missing");
                        }
                    }
                }
            }

            Result.stage = "serialize manifest";
            byte[] newManifest = ax.toBytes();

            Map<String, byte[]> iconPatches = new LinkedHashMap<>();
            boolean wantsIconEdit = opts.tintIcon || opts.badgeIcon || opts.flipIcon || opts.flipIconVertical
                    || opts.invertIcon || opts.iconSaturation != 100
                    || (opts.rotateIcon % 360 != 0)
                    || opts.iconPadding > 0
                    || (opts.customIconFile != null && opts.customIconFile.isFile())
                    || (opts.badgeText != null && !opts.badgeText.trim().isEmpty())
                    || opts.flattenAdaptiveIcon;
            if (wantsIconEdit && ((!opts.isSplit && arscBytes != null) || (opts.iconRoles != null && !opts.iconRoles.isEmpty()))) {
                Result.stage = "paint icons";
                patchIcons(zip, ax, arscBytes, opts, iconPatches, result.iconRoles);
                result.iconFiles = iconPatches.size();
            }

            if (outFile.getParentFile() != null && !outFile.getParentFile().exists()) {
                outFile.getParentFile().mkdirs();
            }
            unsignedFile = new File(outFile.getParentFile(), outFile.getName() + ".unsigned");
            unsignedRaw = new FileOutputStream(unsignedFile);
            Counting counting = new Counting(new BufferedOutputStream(unsignedRaw, 1 << 16));
            out = new ZipOutputStream(counting);
            unsignedRaw = null;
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
            Set<String> writtenNsc = new HashSet<>();
            byte[] deferredDexMetaRaw = null;
            // Place resources.arsc as entry #0 (STORED, 4B-aligned) for direct mmap startup.
            boolean wroteArscFirst = false;
            if (arscBytes != null && zip.getEntry("resources.arsc") != null) {
                Result.stage = "resources.arsc";
                byte[] arscOut = Arsc.renamePackage(arscBytes, oldPackage, newPackage, protectedClasses, opts.renameClasses, queriedPackages);
                CRC32 arscCrc = new CRC32();
                arscCrc.update(arscOut);
                ZipEntry arscNe = new ZipEntry("resources.arsc");
                Result.stage = "zip resources.arsc";
                setStoredAligned(arscNe, "resources.arsc", arscOut.length, arscCrc.getValue(), counting.count, 4);
                out.putNextEntry(arscNe);
                out.write(arscOut);
                out.closeEntry();
                wroteArscFirst = true;
            }

            Enumeration<? extends ZipEntry> it = zip.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                String name = e.getName();
                if (name.endsWith("/") || isSignatureFile(name)) continue;
                if (wroteArscFirst && "resources.arsc".equals(name)) continue;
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
                    try {
                        int idx = num.isEmpty() ? 1 : Integer.parseInt(num);
                        if (idx > maxDexIdx) maxDexIdx = idx;
                    } catch (NumberFormatException ignored) {
                    }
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
                    if (data.length > 0 && Dex.isBootstrapHookDex(data)) {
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
                    } else if (isDex && data.length > 0) {
                        Result.stage = "dex " + name;
                        Dex.Result dr = Dex.patch(data, oldPackage, newPackage, result.forcedPairs,
                                opts.renameClasses, protectedClasses, authorityNames, queriedPackages);
                        data = dr.bytes;
                        result.dexStringsPatched += dr.replaced;
                        result.dexStringsSkipped += dr.skipped;
                        if (dr.warning != null && !dr.warning.isEmpty()) {
                            result.warnings.add(name + ": " + dr.warning);
                        }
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
                    if (data.length > 0) {
                        Dex.Result dr = Dex.patch(data, oldPackage, newPackage, result.forcedPairs,
                                opts.renameClasses, protectedClasses, authorityNames, queriedPackages);
                        data = dr.bytes;
                        result.dexStringsPatched += dr.replaced;
                        result.dexStringsSkipped += dr.skipped;
                        if (dr.warning != null && !dr.warning.isEmpty()) {
                            result.warnings.add(name + ": " + dr.warning);
                        }
                    }
                    if (hasDexMeta) {
                        java.security.MessageDigest sha1 = java.security.MessageDigest.getInstance("SHA-1");
                        byte[] dg = sha1.digest(data);
                        StringBuilder hex = new StringBuilder(40);
                        for (byte b : dg) hex.append(String.format(Locale.US, "%02x", b & 0xff));
                        dexFileSha1.put(name, hex.toString());
                    }
                } else if (isResXml) {
                    byte[] nscOverride = nscPatches.get(name);
                    if (nscOverride != null) {
                        data = nscOverride;
                        writtenNsc.add(name);
                    } else {
                        try (InputStream in = zip.getInputStream(e)) {
                            data = patchResXml(readAll(in), oldPackage, newPackage, opts.renameClasses, queriedPackages);
                        }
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
                    int align = name.endsWith(".so") ? 16384 : 4;
                    setStoredAligned(ne, name, size, crc.getValue(), counting.count, align);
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
            for (Map.Entry<String, byte[]> np : nscPatches.entrySet()) {
                if (writtenNsc.contains(np.getKey())) continue;
                byte[] nscData = np.getValue();
                out.putNextEntry(new ZipEntry(np.getKey()));
                out.write(nscData);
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
                ZipEntry hookEntry = new ZipEntry(hookName);
                CRC32 hookCrc = new CRC32();
                hookCrc.update(opts.hookDex);
                setStoredAligned(hookEntry, hookName, opts.hookDex.length, hookCrc.getValue(), counting.count, 4);
                out.putNextEntry(hookEntry);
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
            String useSigner = (signerAlias != null && !signerAlias.isEmpty()) ? signerAlias : DEFAULT_SIGNER_NAME;
            com.android.apksig.ApkSigner.SignerConfig signerConfig =
                    new com.android.apksig.ApkSigner.SignerConfig.Builder(useSigner, key, Collections.singletonList(cert))
                            .build();
            try {
                new com.android.apksig.ApkSigner.Builder(Collections.singletonList(signerConfig))
                        .setInputApk(unsignedFile)
                        .setOutputApk(outFile)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(!opts.v1SigningOnly)
                        .setV3SigningEnabled(!opts.v1SigningOnly)
                        .build()
                        .sign();
            } catch (OutOfMemoryError oom) {
                throw new IllegalStateException(
                        "APK signing ran out of memory ("
                                + (unsignedFile.length() / (1024L * 1024L))
                                + " MB). Retry with V1-only signing (swV1SigningOnly) or ABI filtering.",
                        oom);
            } catch (Exception ex) {
                long sizeMb = unsignedFile.length() / (1024L * 1024L);
                if (sizeMb >= 256L && !opts.v1SigningOnly) {
                    throw new IllegalStateException(
                            "APK signing failed on large APK (" + sizeMb
                                    + " MB): " + ex.getMessage()
                                    + ". Retry with V1-only signing (swV1SigningOnly) or ABI filtering.",
                            ex);
                }
                throw ex;
            }
            Result.stage = "signed";
            signedOk = true;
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
            if (unsignedRaw != null) {
                try {
                    unsignedRaw.close();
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
            if (!signedOk && !outExistedBefore && outFile != null && outFile.exists() && !outFile.delete()) {
                outFile.deleteOnExit();
            }
        }
    }
}
