package io.openappcc;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Binary AndroidManifest.xml (AXML) reader, AST helper, and writer.
 * Extends resourceMap when new android.R.attr attributes are inserted so PackageParser resolves them.
 */
public final class Axml {
    public static final int XML_TYPE = 0x0003, POOL = 0x0001, RESMAP = 0x0180;
    public static final int START_NS = 0x0100, END_NS = 0x0101, START = 0x0102, END = 0x0103, TEXT = 0x0104;
    public static final int UTF8_FLAG = 0x100;
    public static final long NO_ENTRY = 0xffffffffL;
    public static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";

    public static final Map<String, Long> ATTR_ID = new HashMap<>();
    static {
        ATTR_ID.put("label", 0x01010001L);
        ATTR_ID.put("icon", 0x01010002L);
        ATTR_ID.put("name", 0x01010003L);
        ATTR_ID.put("permission", 0x01010006L);
        ATTR_ID.put("enabled", 0x0101000EL);
        ATTR_ID.put("debuggable", 0x0101000FL);
        ATTR_ID.put("exported", 0x01010010L);
        ATTR_ID.put("process", 0x01010011L);
        ATTR_ID.put("multiprocess", 0x01010013L);
        ATTR_ID.put("excludeFromRecents", 0x01010017L);
        ATTR_ID.put("authorities", 0x01010018L);
        ATTR_ID.put("initOrder", 0x0101001AL);
        ATTR_ID.put("grantUriPermissions", 0x0101001BL);
        ATTR_ID.put("screenOrientation", 0x0101001EL);
        ATTR_ID.put("configChanges", 0x0101001FL);
        ATTR_ID.put("targetPackage", 0x01010021L);
        ATTR_ID.put("value", 0x01010024L);
        ATTR_ID.put("targetClass", 0x0101002FL);
        ATTR_ID.put("versionCode", 0x0101021BL);
        ATTR_ID.put("versionName", 0x0101021CL);
        ATTR_ID.put("targetSdkVersion", 0x01010270L);
        ATTR_ID.put("allowBackup", 0x01010280L);
        ATTR_ID.put("installLocation", 0x010102B7L);
        ATTR_ID.put("hardwareAccelerated", 0x010102D3L);
        ATTR_ID.put("largeHeap", 0x0101035AL);
        ATTR_ID.put("supportsRtl", 0x010103AFL);
        ATTR_ID.put("showOnLockScreen", 0x010103C9L);
        ATTR_ID.put("banner", 0x010103F2L);
        ATTR_ID.put("documentLaunchMode", 0x01010445L);
        ATTR_ID.put("usesCleartextTraffic", 0x010104ECL);
        ATTR_ID.put("extractNativeLibs", 0x010104EAL);
        ATTR_ID.put("resizeableActivity", 0x010104F6L);
        ATTR_ID.put("supportsPictureInPicture", 0x010104F7L);
        ATTR_ID.put("networkSecurityConfig", 0x01010527L);
        ATTR_ID.put("roundIcon", 0x0101052CL);
        ATTR_ID.put("turnScreenOn", 0x0101056AL);
        ATTR_ID.put("theme", 0x01010000L);
        ATTR_ID.put("manageSpaceActivity", 0x01010004L);
        ATTR_ID.put("allowClearUserData", 0x01010005L);
        ATTR_ID.put("required", 0x0101028EL);
        ATTR_ID.put("readPermission", 0x01010007L);
        ATTR_ID.put("writePermission", 0x01010008L);
        ATTR_ID.put("protectionLevel", 0x01010009L);
        ATTR_ID.put("permissionGroup", 0x0101000AL);
        ATTR_ID.put("sharedUserId", 0x0101000BL);
        ATTR_ID.put("hasCode", 0x0101000CL);
        ATTR_ID.put("taskAffinity", 0x01010012L);
        ATTR_ID.put("resource", 0x01010025L);
        ATTR_ID.put("mimeType", 0x01010026L);
        ATTR_ID.put("scheme", 0x01010027L);
        ATTR_ID.put("host", 0x01010028L);
        ATTR_ID.put("port", 0x01010029L);
        ATTR_ID.put("path", 0x0101002AL);
        ATTR_ID.put("pathPrefix", 0x0101002BL);
        ATTR_ID.put("pathPattern", 0x0101002CL);
        ATTR_ID.put("minSdkVersion", 0x0101020CL);
        ATTR_ID.put("sharedUserLabel", 0x01010261L);
        ATTR_ID.put("maxSdkVersion", 0x01010271L);
        ATTR_ID.put("testOnly", 0x01010272L);
        ATTR_ID.put("backupAgent", 0x0101027FL);
        ATTR_ID.put("killAfterRestore", 0x0101029CL);
        ATTR_ID.put("restoreAnyVersion", 0x010102BAL);
        ATTR_ID.put("isolatedProcess", 0x010103A9L);
        ATTR_ID.put("singleUser", 0x010103BFL);
        ATTR_ID.put("permissionGroupFlags", 0x010103C5L);
        ATTR_ID.put("persistableMode", 0x0101042DL);
        ATTR_ID.put("fullBackupContent", 0x010104EBL);
        ATTR_ID.put("autoVerify", 0x010104EEL);
        ATTR_ID.put("directBootAware", 0x01010505L);
        ATTR_ID.put("isolatedSplits", 0x0101054BL);
        ATTR_ID.put("targetSandboxVersion", 0x0101054CL);
        ATTR_ID.put("compileSdkVersion", 0x01010572L);
        ATTR_ID.put("appComponentFactory", 0x0101057AL);
        ATTR_ID.put("isSplitRequired", 0x01010591L);
        ATTR_ID.put("useAppZygote", 0x01010597L);
        ATTR_ID.put("foregroundServiceType", 0x01010599L);
        ATTR_ID.put("zygotePreloadName", 0x0101059DL);
        ATTR_ID.put("useEmbeddedDex", 0x0101059EL);
        ATTR_ID.put("requestLegacyExternalStorage", 0x01010603L);
        ATTR_ID.put("preserveLegacyExternalStorage", 0x01010614L);
        ATTR_ID.put("dataExtractionRules", 0x0101063EL);
        ATTR_ID.put("attributionTags", 0x01010642L);
        ATTR_ID.put("sharedUserMaxSdkVersion", 0x0101064DL);
        ATTR_ID.put("requiredSplitTypes", 0x0101064EL);
        ATTR_ID.put("splitTypes", 0x0101064FL);
        ATTR_ID.put("localeConfig", 0x0101065BL);
        ATTR_ID.put("enableOnBackInvokedCallback", 0x0101066CL);
        ATTR_ID.put("windowOptOutEdgeToEdgeEnforcement", 0x0101069AL);
        ATTR_ID.put("requireContentUriPermissionFromCaller", 0x0101069BL);
        ATTR_ID.put("allowCrossUidActivitySwitchFromBelow", 0x010106A1L);
    }

    public static final class Attr {
        public String ns, name, raw;
        public int type, data;
        public long resId;
    }

    public static final class Node {
        public int kind, line;
        public String ns, name, prefix, uri, raw;
        public int type, data;
        public final List<Attr> attrs = new ArrayList<>();
    }

    public static final class StyleSpan {
        public int nameIdx;
        public int firstChar;
        public int lastChar;

        public StyleSpan(int nameIdx, int firstChar, int lastChar) {
            this.nameIdx = nameIdx;
            this.firstChar = firstChar;
            this.lastChar = lastChar;
        }
    }

    public final List<String> strings = new ArrayList<>();
    public final List<List<StyleSpan>> styles = new ArrayList<>();
    public long[] resMap = new long[0];
    public final List<Node> nodes = new ArrayList<>();

    static int u16(byte[] b, int p) { return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8); }

    static long u32(byte[] b, int p) {
        return (b[p] & 0xffL) | ((b[p + 1] & 0xffL) << 8)
                | ((b[p + 2] & 0xffL) << 16) | ((b[p + 3] & 0xffL) << 24);
    }

    static int i32(byte[] b, int p) { return (int) u32(b, p); }

    static List<String> readPool(byte[] b, int p) {
        return readPool(b, p, b != null ? b.length : 0);
    }

    static List<String> readPool(byte[] b, int p, int chunkEnd) {
        List<String> out = new ArrayList<>();
        if (b == null || p < 0 || chunkEnd > b.length || p + 28 > chunkEnd) return out;
        long count = u32(b, p + 8);
        long styleCount = u32(b, p + 12);
        long flags = u32(b, p + 16);
        long stringsStart = u32(b, p + 20);
        long stylesStart = u32(b, p + 24);
        long availOffs = (long) chunkEnd - (p + 28);
        if (count < 0 || count * 4L > availOffs || count > Integer.MAX_VALUE) return out;
        if (count > 0 && (stringsStart < 28L + count * 4L || (long) p + stringsStart > chunkEnd)) return out;
        if (styleCount > 0 && stylesStart != 0
                && (styleCount > Integer.MAX_VALUE
                || count * 4L + styleCount * 4L > availOffs
                || stylesStart < 28L + count * 4L + styleCount * 4L
                || (long) p + stylesStart > chunkEnd)) {
            return out;
        }
        long strLimit = (styleCount > 0 && stylesStart > 0 && (long) p + stylesStart <= chunkEnd)
                ? (long) p + stylesStart : chunkEnd;
        boolean utf8 = (flags & UTF8_FLAG) != 0;
        for (int i = 0; i < count; i++) {
            long offLong = (long) p + stringsStart + u32(b, p + 28 + i * 4);
            if (offLong < (long) p + stringsStart || offLong >= strLimit) {
                out.add("");
                continue;
            }
            int q = (int) offLong;
            if (utf8) {
                if (q >= strLimit) { out.add(""); continue; }
                int n = b[q++] & 0xff;
                if ((n & 0x80) != 0) {
                    if (q >= strLimit) { out.add(""); continue; }
                    q++;
                }
                if (q >= strLimit) { out.add(""); continue; }
                int len = b[q++] & 0xff;
                if ((len & 0x80) != 0) {
                    if (q >= strLimit) { out.add(""); continue; }
                    len = ((len & 0x7f) << 8) | (b[q++] & 0xff);
                }
                if (len < 0 || q + len > strLimit) { out.add(""); continue; }
                out.add(new String(b, q, len, StandardCharsets.UTF_8));
            } else {
                if (q + 2 > strLimit) { out.add(""); continue; }
                int n = u16(b, q);
                q += 2;
                if ((n & 0x8000) != 0) {
                    if (q + 2 > strLimit) { out.add(""); continue; }
                    n = ((n & 0x7fff) << 16) | u16(b, q);
                    q += 2;
                }
                if (n < 0 || (long) n * 2L > strLimit - q) { out.add(""); continue; }
                out.add(new String(b, q, n * 2, StandardCharsets.UTF_16LE));
            }
        }
        return out;
    }

    static List<List<StyleSpan>> readStyles(byte[] b, int p, int chunkEnd) {
        List<List<StyleSpan>> out = new ArrayList<>();
        if (b == null || p < 0 || chunkEnd > b.length || p + 28 > chunkEnd) return out;
        long count = u32(b, p + 8);
        long styleCount = u32(b, p + 12);
        long stylesStart = u32(b, p + 24);
        if (styleCount <= 0 || stylesStart == 0) return out;
        long avail = (long) chunkEnd - p;
        if (count < 0 || count > Integer.MAX_VALUE || styleCount > Integer.MAX_VALUE) return out;
        if (28L + count * 4L + styleCount * 4L > avail) return out;
        if (stylesStart < 28L + count * 4L + styleCount * 4L || stylesStart > avail) return out;
        long base = (long) p + stylesStart;
        int styleOffsBase = p + 28 + (int) count * 4;
        for (int i = 0; i < styleCount; i++) {
            List<StyleSpan> spans = new ArrayList<>();
            long off = u32(b, styleOffsBase + i * 4);
            long qL = base + off;
            if (qL >= base && qL + 4 <= chunkEnd) {
                int q = (int) qL;
                while (q + 4 <= chunkEnd) {
                    long nameIdx = u32(b, q);
                    if (nameIdx == NO_ENTRY) break;
                    if (q + 12 > chunkEnd) break;
                    int firstChar = i32(b, q + 4);
                    int lastChar = i32(b, q + 8);
                    spans.add(new StyleSpan((int) nameIdx, firstChar, lastChar));
                    q += 12;
                }
            }
            out.add(spans);
        }
        return out;
    }

    String s(long idx) {
        if (idx == NO_ENTRY || idx < 0 || idx >= strings.size()) return null;
        return strings.get((int) idx);
    }

    public static Axml parse(byte[] b) {
        if (b == null || b.length < 8 || u16(b, 0) != XML_TYPE) throw new IllegalArgumentException("not binary XML");
        Axml ax = new Axml();
        int p = 8;
        while (p + 8 <= b.length) {
            int type = u16(b, p);
            int headerSize = u16(b, p + 2);
            long size = u32(b, p + 4);
            if (size < 8 || headerSize < 8 || headerSize > size || (long) p + size > b.length) break;
            int chunkEnd = (int) (p + size);
            if (type == POOL) {
                ax.strings.clear();
                ax.strings.addAll(readPool(b, p, chunkEnd));
                ax.styles.clear();
                ax.styles.addAll(readStyles(b, p, chunkEnd));
            } else if (type == RESMAP) {
                long nLong = (size - headerSize) / 4L;
                if (nLong < 0 || nLong > Integer.MAX_VALUE || (long) p + headerSize + nLong * 4L > chunkEnd) break;
                int n = (int) nLong;
                ax.resMap = new long[n];
                for (int i = 0; i < n; i++) ax.resMap[i] = u32(b, p + headerSize + i * 4);
            } else if (type == START_NS || type == END_NS) {
                if (p + 24 > chunkEnd) break;
                Node n = new Node();
                n.kind = type;
                n.line = i32(b, p + 8);
                n.prefix = ax.s(u32(b, p + 16));
                n.uri = ax.s(u32(b, p + 20));
                ax.nodes.add(n);
            } else if (type == START) {
                int ext = p + headerSize;
                if (p + 12 > chunkEnd || ext + 14 > chunkEnd) break;
                int attrStart = u16(b, ext + 8);
                int attrSize = u16(b, ext + 10);
                int attrCount = u16(b, ext + 12);
                Node n = new Node();
                n.kind = START;
                n.line = i32(b, p + 8);
                n.ns = ax.s(u32(b, ext));
                n.name = ax.s(u32(b, ext + 4));
                if (attrSize >= 20) {
                    for (int i = 0; i < attrCount; i++) {
                        long aLong = (long) ext + attrStart + (long) i * attrSize;
                        if (aLong < ext || aLong + 20 > chunkEnd) break;
                        int a = (int) aLong;
                        Attr at = new Attr();
                        at.ns = ax.s(u32(b, a));
                        long nameIdx = u32(b, a + 4);
                        at.name = ax.s(nameIdx);
                        long raw = u32(b, a + 8);
                        at.raw = raw == NO_ENTRY ? null : ax.s(raw);
                        at.type = b[a + 15] & 0xff;
                        at.data = i32(b, a + 16);
                        if (at.raw == null && at.type == 0x03) at.raw = ax.s(at.data & 0xffffffffL);
                        at.resId = (nameIdx >= 0 && nameIdx < ax.resMap.length) ? ax.resMap[(int) nameIdx] : 0L;
                        n.attrs.add(at);
                    }
                }
                ax.nodes.add(n);
            } else if (type == END) {
                int ext = p + headerSize;
                if (p + 12 > chunkEnd || ext + 8 > chunkEnd) break;
                Node n = new Node();
                n.kind = END;
                n.line = i32(b, p + 8);
                n.ns = ax.s(u32(b, ext));
                n.name = ax.s(u32(b, ext + 4));
                ax.nodes.add(n);
            } else if (type == TEXT) {
                int ext = p + headerSize;
                if (p + 12 > chunkEnd || ext + 12 > chunkEnd) break;
                Node n = new Node();
                n.kind = TEXT;
                n.line = i32(b, p + 8);
                n.raw = ax.s(u32(b, ext));
                n.type = b[ext + 7] & 0xff;
                n.data = i32(b, ext + 8);
                ax.nodes.add(n);
            }
            p = chunkEnd;
        }
        return ax;
    }

    static void le16(ByteArrayOutputStream o, int v) {
        o.write(v & 0xff);
        o.write((v >>> 8) & 0xff);
    }

    static void le32(ByteArrayOutputStream o, long v) {
        o.write((int) (v & 0xff));
        o.write((int) ((v >>> 8) & 0xff));
        o.write((int) ((v >>> 16) & 0xff));
        o.write((int) ((v >>> 24) & 0xff));
    }

    static int intern(List<String> pool, Map<String, Integer> idx, String s) {
        if (s == null) return -1;
        Integer i = idx.get(s);
        if (i != null) return i;
        int n = pool.size();
        pool.add(s);
        idx.put(s, n);
        return n;
    }

    static byte[] poolEntry(String str) {
        byte[] bytes = str.getBytes(StandardCharsets.UTF_8);
        int units = str.length();
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        if (units > 0x7f) {
            o.write(0x80 | ((units >> 8) & 0x7f));
            o.write(units & 0xff);
        } else {
            o.write(units);
        }
        if (bytes.length > 0x7f) {
            o.write(0x80 | ((bytes.length >> 8) & 0x7f));
            o.write(bytes.length & 0xff);
        } else {
            o.write(bytes.length);
        }
        o.write(bytes, 0, bytes.length);
        o.write(0);
        return o.toByteArray();
    }

    static byte[] poolEntryUtf16(String str) {
        byte[] bytes = str.getBytes(StandardCharsets.UTF_16LE);
        int units = str.length();
        ByteArrayOutputStream o = new ByteArrayOutputStream(bytes.length + 6);
        if (units > 0x7fff) {
            le16(o, 0x8000 | ((units >>> 16) & 0x7fff));
            le16(o, units & 0xffff);
        } else {
            le16(o, units);
        }
        o.write(bytes, 0, bytes.length);
        o.write(0);
        o.write(0);
        return o.toByteArray();
    }

    static byte[] buildPool(List<String> pool) {
        return buildPool(pool, null);
    }

    static byte[] buildPool(List<String> pool, List<List<StyleSpan>> styles) {
        boolean useUtf16 = false;
        for (String s : pool) {
            if (s.length() > 0x7fff || s.getBytes(StandardCharsets.UTF_8).length > 0x7fff) {
                useUtf16 = true;
                break;
            }
        }
        List<byte[]> encoded = new ArrayList<>(pool.size());
        for (String s : pool) encoded.add(useUtf16 ? poolEntryUtf16(s) : poolEntry(s));
        int cursor = 0;
        int[] offsets = new int[encoded.size()];
        for (int i = 0; i < encoded.size(); i++) {
            offsets[i] = cursor;
            cursor += encoded.get(i).length;
        }
        int styleCount = (styles == null || styles.isEmpty()) ? 0 : Math.min(styles.size(), pool.size());
        int headerSize = 28;
        int stringsStart = headerSize + pool.size() * 4 + styleCount * 4;
        int stylesStart = 0;
        int[] styleOffsets = null;
        byte[] styleBytes = null;
        int paddedStrBytes = cursor;
        int size;
        if (styleCount > 0) {
            paddedStrBytes = (cursor + 3) & ~3;
            stylesStart = stringsStart + paddedStrBytes;
            styleOffsets = new int[styleCount];
            ByteArrayOutputStream sb = new ByteArrayOutputStream();
            for (int i = 0; i < styleCount; i++) {
                styleOffsets[i] = sb.size();
                List<StyleSpan> spans = styles.get(i);
                if (spans != null) {
                    for (StyleSpan sp : spans) {
                        le32(sb, sp.nameIdx & 0xffffffffL);
                        le32(sb, sp.firstChar & 0xffffffffL);
                        le32(sb, sp.lastChar & 0xffffffffL);
                    }
                }
                le32(sb, NO_ENTRY);
            }
            le32(sb, NO_ENTRY);
            le32(sb, NO_ENTRY);
            styleBytes = sb.toByteArray();
            size = (stylesStart + styleBytes.length + 3) & ~3;
        } else {
            size = (stringsStart + cursor + 3) & ~3;
        }
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        le16(o, POOL);
        le16(o, headerSize);
        le32(o, size);
        le32(o, pool.size());
        le32(o, styleCount);
        le32(o, useUtf16 ? 0 : UTF8_FLAG);
        le32(o, stringsStart);
        le32(o, stylesStart);
        for (int off : offsets) le32(o, off);
        if (styleOffsets != null) {
            for (int off : styleOffsets) le32(o, off);
        }
        for (byte[] e : encoded) o.write(e, 0, e.length);
        if (styleBytes != null) {
            while (o.size() < stylesStart) o.write(0);
            o.write(styleBytes, 0, styleBytes.length);
        }
        while (o.size() < size) o.write(0);
        return o.toByteArray();
    }

    static void nodeChunk(ByteArrayOutputStream out, int type, int line, byte[] body) {
        le16(out, type);
        le16(out, 16);
        le32(out, 16L + body.length);
        le32(out, line);
        le32(out, NO_ENTRY);
        out.write(body, 0, body.length);
    }

    static int internPlain(List<String> pool, Map<String, Integer> plainIdx, Map<String, Integer> anyIdx, String s) {
        if (s == null) return -1;
        Integer i = plainIdx.get(s);
        if (i != null) return i;
        int n = pool.size();
        pool.add(s);
        plainIdx.put(s, n);
        anyIdx.putIfAbsent(s, n);
        return n;
    }

    static int internAny(List<String> pool, Map<String, Integer> plainIdx, Map<String, Integer> anyIdx, String s) {
        if (s == null) return -1;
        Integer i = anyIdx.get(s);
        if (i != null) return i;
        int n = pool.size();
        pool.add(s);
        plainIdx.put(s, n);
        anyIdx.put(s, n);
        return n;
    }

    public byte[] toBytes() {
        // Put distinct (name, resId) pairs with resId != 0 at pool[0..K-1] for a compact resourceMap without 0 holes.
        // Keep non-resource attribute names strictly at >= K so they never inherit a bogus resId.
        Map<String, Long> resPairs = new java.util.LinkedHashMap<>();
        Map<String, String> resPairNames = new HashMap<>();
        for (Node n : nodes) {
            if (n.kind != START) continue;
            for (Attr a : n.attrs) {
                if (a.resId != 0 && a.name != null) {
                    String key = a.name + "\0" + a.resId;
                    if (!resPairs.containsKey(key)) {
                        resPairs.put(key, a.resId);
                        resPairNames.put(key, a.name);
                    }
                }
            }
        }
        List<Map.Entry<String, Long>> resEntries = new ArrayList<>(resPairs.entrySet());
        resEntries.sort((a, b) -> {
            int cmp = Long.compareUnsigned(a.getValue(), b.getValue());
            return cmp != 0 ? cmp : resPairNames.get(a.getKey()).compareTo(resPairNames.get(b.getKey()));
        });

        List<String> pool = new ArrayList<>(resEntries.size());
        Map<String, Integer> resAttrIdx = new HashMap<>();
        Map<String, Integer> plainIdx = new HashMap<>();
        Map<String, Integer> anyIdx = new HashMap<>();
        List<Long> mapList = new ArrayList<>(resEntries.size());
        for (Map.Entry<String, Long> e : resEntries) {
            int slot = pool.size();
            String attrName = resPairNames.get(e.getKey());
            pool.add(attrName);
            resAttrIdx.put(e.getKey(), slot);
            anyIdx.putIfAbsent(attrName, slot);
            mapList.add(e.getValue());
        }

        List<List<StyleSpan>> outStyles = null;
        boolean hasNonEmptyStyles = false;
        for (int i = 0; i < styles.size() && i < strings.size(); i++) {
            List<StyleSpan> spans = styles.get(i);
            if (spans != null && !spans.isEmpty()) {
                hasNonEmptyStyles = true;
                break;
            }
        }
        if (hasNonEmptyStyles) {
            outStyles = new ArrayList<>();
            Map<Integer, Integer> styledSlots = new HashMap<>();
            for (int i = 0; i < styles.size() && i < strings.size(); i++) {
                List<StyleSpan> spans = styles.get(i);
                if (spans == null || spans.isEmpty()) continue;
                String str = strings.get(i);
                if (str == null) continue;
                int slot = pool.size();
                pool.add(str);
                plainIdx.putIfAbsent(str, slot);
                anyIdx.put(str, slot);
                styledSlots.put(i, slot);
            }
            for (int i = 0; i < styles.size() && i < strings.size(); i++) {
                Integer slot = styledSlots.get(i);
                if (slot == null) continue;
                List<StyleSpan> srcSpans = styles.get(i);
                List<StyleSpan> remapped = new ArrayList<>(srcSpans.size());
                for (StyleSpan sp : srcSpans) {
                    if (sp == null || sp.nameIdx < 0 || sp.nameIdx >= strings.size()) continue;
                    String tagName = strings.get(sp.nameIdx);
                    if (tagName == null) continue;
                    int newNameIdx = internPlain(pool, plainIdx, anyIdx, tagName);
                    remapped.add(new StyleSpan(newNameIdx, sp.firstChar, sp.lastChar));
                }
                while (outStyles.size() <= slot) outStyles.add(new ArrayList<>());
                outStyles.set(slot, remapped);
            }
        }

        ByteArrayOutputStream parts = new ByteArrayOutputStream();
        for (Node n : nodes) {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            if (n.kind == START_NS || n.kind == END_NS) {
                le32(body, internAny(pool, plainIdx, anyIdx, n.prefix));
                le32(body, internAny(pool, plainIdx, anyIdx, n.uri));
                nodeChunk(parts, n.kind, n.line, body.toByteArray());
            } else if (n.kind == START) {
                List<Attr> sortedAttrs = new ArrayList<>(n.attrs);
                sortedAttrs.sort((a, b) -> {
                    boolean aHas = a.resId != 0;
                    boolean bHas = b.resId != 0;
                    if (aHas != bHas) return aHas ? -1 : 1;
                    return aHas ? Long.compareUnsigned(a.resId, b.resId) : 0;
                });
                le32(body, internAny(pool, plainIdx, anyIdx, n.ns));
                le32(body, internAny(pool, plainIdx, anyIdx, n.name));
                le16(body, 20);
                le16(body, 20);
                le16(body, sortedAttrs.size());
                le16(body, 0);
                le16(body, 0);
                le16(body, 0);
                for (Attr a : sortedAttrs) {
                    int strIdx = a.type == 0x03 && a.raw != null ? internAny(pool, plainIdx, anyIdx, a.raw) : -1;
                    int raw = strIdx >= 0 ? strIdx : internAny(pool, plainIdx, anyIdx, a.raw);
                    int nameIdx;
                    if (a.resId != 0 && a.name != null) {
                        Integer slot = resAttrIdx.get(a.name + "\0" + a.resId);
                        nameIdx = slot != null ? slot : internPlain(pool, plainIdx, anyIdx, a.name);
                    } else {
                        nameIdx = internPlain(pool, plainIdx, anyIdx, a.name);
                    }
                    le32(body, internAny(pool, plainIdx, anyIdx, a.ns));
                    le32(body, nameIdx);
                    le32(body, raw < 0 ? NO_ENTRY : raw);
                    le16(body, 8);
                    body.write(0);
                    body.write(a.type);
                    le32(body, strIdx >= 0 ? strIdx : (a.data & 0xffffffffL));
                }
                nodeChunk(parts, START, n.line, body.toByteArray());
            } else if (n.kind == END) {
                le32(body, internAny(pool, plainIdx, anyIdx, n.ns));
                le32(body, internAny(pool, plainIdx, anyIdx, n.name));
                nodeChunk(parts, END, n.line, body.toByteArray());
            } else if (n.kind == TEXT) {
                le32(body, internAny(pool, plainIdx, anyIdx, n.raw));
                le16(body, 8);
                body.write(0);
                body.write(n.type);
                le32(body, n.data & 0xffffffffL);
                nodeChunk(parts, TEXT, n.line, body.toByteArray());
            }
        }

        byte[] poolChunk = buildPool(pool, outStyles);
        ByteArrayOutputStream mapChunk = new ByteArrayOutputStream();
        if (!mapList.isEmpty()) {
            le16(mapChunk, RESMAP);
            le16(mapChunk, 8);
            le32(mapChunk, 8L + mapList.size() * 4L);
            for (long id : mapList) le32(mapChunk, id);
        }

        byte[] body = parts.toByteArray();
        byte[] map = mapChunk.toByteArray();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        le16(out, XML_TYPE);
        le16(out, 8);
        le32(out, 8L + poolChunk.length + map.length + body.length);
        out.write(poolChunk, 0, poolChunk.length);
        out.write(map, 0, map.length);
        out.write(body, 0, body.length);
        return out.toByteArray();
    }

    public Node element(String tag) {
        for (Node n : nodes) if (n.kind == START && tag.equals(n.name)) return n;
        return null;
    }

    public static Attr attr(Node n, String name) {
        if (n == null || name == null) return null;
        Attr plain = null;
        Attr any = null;
        for (Attr a : n.attrs) {
            if (!name.equals(a.name)) continue;
            if (ANDROID_NS.equals(a.ns)) return a;
            if ((a.ns == null || a.ns.isEmpty()) && plain == null) plain = a;
            if (any == null) any = a;
        }
        return plain != null ? plain : any;
    }

    public static Attr attr(Node n, String ns, String name) {
        if (n == null || name == null) return null;
        for (Attr a : n.attrs) {
            if (!name.equals(a.name)) continue;
            if (ns == null || ns.isEmpty()) {
                if (a.ns == null || a.ns.isEmpty()) return a;
            } else if (ns.equals(a.ns)) {
                return a;
            }
        }
        return null;
    }

    public static Attr setAttr(Node n, String name, String value) {
        Attr a = attr(n, name);
        if (a == null) {
            a = new Attr();
            a.name = name;
            a.ns = ANDROID_NS;
            Long rid = ATTR_ID.get(name);
            if (rid != null) a.resId = rid;
            n.attrs.add(a);
        }
        a.raw = value;
        a.type = 0x03;
        a.data = 0;
        if (a.resId == 0 && ANDROID_NS.equals(a.ns)) {
            Long rid = ATTR_ID.get(name);
            if (rid != null) a.resId = rid;
        }
        return a;
    }

    public static Attr setBool(Node n, String name, boolean value) {
        Attr a = attr(n, name);
        if (a == null) {
            a = new Attr();
            a.name = name;
            a.ns = ANDROID_NS;
            Long rid = ATTR_ID.get(name);
            if (rid != null) a.resId = rid;
            n.attrs.add(a);
        }
        a.raw = value ? "true" : "false";
        a.type = 0x12;
        a.data = value ? -1 : 0;
        if (a.resId == 0 && ANDROID_NS.equals(a.ns)) {
            Long rid = ATTR_ID.get(name);
            if (rid != null) a.resId = rid;
        }
        return a;
    }

    public static Attr setInt(Node n, String name, int value) {
        Attr a = attr(n, name);
        if (a == null) {
            a = new Attr();
            a.name = name;
            a.ns = ANDROID_NS;
            Long rid = ATTR_ID.get(name);
            if (rid != null) a.resId = rid;
            n.attrs.add(a);
        }
        a.raw = null;
        a.type = 0x10;
        a.data = value;
        if (a.resId == 0 && ANDROID_NS.equals(a.ns)) {
            Long rid = ATTR_ID.get(name);
            if (rid != null) a.resId = rid;
        }
        return a;
    }

    public List<Node> subtree(Node startNode) {
        int idx = nodes.indexOf(startNode);
        List<Node> out = new ArrayList<>();
        if (idx < 0) return out;
        int depth = 0;
        for (int i = idx; i < nodes.size(); i++) {
            Node cur = nodes.get(i);
            out.add(cur);
            if (cur.kind == START) depth++;
            else if (cur.kind == END) {
                depth--;
                if (depth <= 0) break;
            }
        }
        return out;
    }

    public boolean removeElement(Node startNode) {
        int idx = nodes.indexOf(startNode);
        if (idx < 0) return false;
        List<Node> sub = subtree(startNode);
        if (sub.isEmpty()) return false;
        nodes.subList(idx, idx + sub.size()).clear();
        return true;
    }
}
