package io.openappcc;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.Adler32;

/**
 * In-place DEX string patcher with SHA-1 and Adler32 resealing.
 */
public final class Dex {
    private Dex() {
    }

    public static final class Result {
        public byte[] bytes;
        public int replaced;
        public int skipped;
        public String warning;
        public final List<String> changes = new ArrayList<>();
    }

    static int u32(byte[] b, int p) {
        return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8)
                | ((b[p + 2] & 0xff) << 16) | ((b[p + 3] & 0xff) << 24);
    }

    static void put32(byte[] b, int p, int v) {
        b[p] = (byte) v;
        b[p + 1] = (byte) (v >>> 8);
        b[p + 2] = (byte) (v >>> 16);
        b[p + 3] = (byte) (v >>> 24);
    }

    private static boolean validTable(long count, long off, int entrySize, long fileSize) {
        if (count == 0) return true;
        return off >= 0x70 && off + count * (long) entrySize <= fileSize;
    }

    static boolean isValidDexHeader(byte[] b) {
        if (b == null || b.length < 0x70) return false;
        if (b[0] != 'd' || b[1] != 'e' || b[2] != 'x' || b[3] != '\n' || b[7] != 0) return false;
        for (int i = 4; i <= 6; i++) {
            if (b[i] < '0' || b[i] > '9') return false;
        }
        long fileSize = u32(b, 0x20) & 0xffffffffL;
        long headerSize = u32(b, 0x24) & 0xffffffffL;
        int endianTag = u32(b, 0x28);
        if (fileSize < 0x70 || fileSize > b.length) return false;
        if (headerSize < 0x70 || headerSize > fileSize) return false;
        if (endianTag != 0x12345678) return false;
        return validTable(u32(b, 0x38) & 0xffffffffL, u32(b, 0x3c) & 0xffffffffL, 4, fileSize)
                && validTable(u32(b, 0x40) & 0xffffffffL, u32(b, 0x44) & 0xffffffffL, 4, fileSize)
                && validTable(u32(b, 0x48) & 0xffffffffL, u32(b, 0x4c) & 0xffffffffL, 12, fileSize)
                && validTable(u32(b, 0x50) & 0xffffffffL, u32(b, 0x54) & 0xffffffffL, 8, fileSize)
                && validTable(u32(b, 0x58) & 0xffffffffL, u32(b, 0x5c) & 0xffffffffL, 8, fileSize)
                && validTable(u32(b, 0x60) & 0xffffffffL, u32(b, 0x64) & 0xffffffffL, 32, fileSize);
    }

    static int ulebEnd(byte[] b, int at) {
        if (at < 0 || at >= b.length) return -1;
        int count = 0;
        while (at < b.length && count < 5) {
            boolean cont = (b[at] & 0x80) != 0;
            at++;
            count++;
            if (!cont) return at;
        }
        return -1;
    }

    static byte[] mutf8(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i);
            if (c != 0 && c < 0x80) out.write(c);
            else if (c < 0x800) {
                out.write(0xc0 | (c >> 6));
                out.write(0x80 | (c & 0x3f));
            } else {
                out.write(0xe0 | (c >> 12));
                out.write(0x80 | ((c >> 6) & 0x3f));
                out.write(0x80 | (c & 0x3f));
            }
        }
        return out.toByteArray();
    }

    static String readString(byte[] b, int at) {
        int p = ulebEnd(b, at);
        if (p < 0 || p >= b.length) return "";
        int end = p;
        while (end < b.length && b[end] != 0) end++;
        StringBuilder sb = new StringBuilder(end - p);
        while (p < end) {
            int c = b[p++] & 0xff;
            if (c < 0x80) sb.append((char) c);
            else if ((c & 0xe0) == 0xc0 && p < end) sb.append((char) (((c & 0x1f) << 6) | (b[p++] & 0x3f)));
            else if ((c & 0xf0) == 0xe0 && p + 1 < end) sb.append((char) (((c & 0x0f) << 12) | ((b[p++] & 0x3f) << 6) | (b[p++] & 0x3f)));
            else if ((c & 0xf8) == 0xf0 && p + 2 < end) {
                int cp = ((c & 0x07) << 18) | ((b[p++] & 0x3f) << 12) | ((b[p++] & 0x3f) << 6) | (b[p++] & 0x3f);
                if (cp >= 0x10000 && cp <= 0x10ffff) {
                    sb.append(Character.highSurrogate(cp));
                    sb.append(Character.lowSurrogate(cp));
                } else {
                    sb.append('\ufffd');
                }
            } else sb.append('\ufffd');
        }
        return sb.toString();
    }

    private static int readNextUtf16Unit(byte[] b, int[] state) {
        // state = {bytePos, pendingLowSurrogateOrNeg1}
        if (state[1] >= 0) {
            int lo = state[1];
            state[1] = -1;
            return lo;
        }
        int p = state[0];
        if (p >= b.length) return -1;
        int c = b[p++] & 0xff;
        if (c == 0) {
            state[0] = p;
            return -1;
        }
        if (c < 0x80) {
            state[0] = p;
            return c;
        }
        if ((c & 0xe0) == 0xc0 && p < b.length) {
            int b1 = b[p++] & 0xff;
            state[0] = p;
            if (c == 0xc0 && b1 == 0x80) return 0;
            return ((c & 0x1f) << 6) | (b1 & 0x3f);
        }
        if ((c & 0xf0) == 0xe0 && p + 1 < b.length) {
            int b1 = b[p++] & 0xff;
            int b2 = b[p++] & 0xff;
            state[0] = p;
            return ((c & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        }
        if ((c & 0xf8) == 0xf0 && p + 2 < b.length) {
            int b1 = b[p++] & 0xff;
            int b2 = b[p++] & 0xff;
            int b3 = b[p++] & 0xff;
            state[0] = p;
            int cp = ((c & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
            if (cp >= 0x10000 && cp <= 0x10ffff) {
                state[1] = Character.lowSurrogate(cp);
                return Character.highSurrogate(cp);
            }
            return 0xfffd;
        }
        state[0] = p;
        return c;
    }

    static int compareMutf8At(byte[] b, int offA, int offB) {
        if (offA == offB) return 0;
        if (offA <= 0 || offA >= b.length) return offB <= 0 || offB >= b.length ? 0 : -1;
        if (offB <= 0 || offB >= b.length) return 1;
        int pa = ulebEnd(b, offA);
        int pb = ulebEnd(b, offB);
        if (pa < 0 || pa >= b.length) return (pb < 0 || pb >= b.length) ? 0 : -1;
        if (pb < 0 || pb >= b.length) return 1;
        int[] sa = {pa, -1};
        int[] sb = {pb, -1};
        while (true) {
            int ua = readNextUtf16Unit(b, sa);
            int ub = readNextUtf16Unit(b, sb);
            if (ua != ub) return Integer.compare(ua, ub);
            if (ua < 0) return 0;
        }
    }

    public static boolean isBootstrapHookDex(byte[] src) {
        if (!isValidDexHeader(src) || src.length >= 262144) return false;
        int classCount = u32(src, 0x60);
        if (classCount < 1 || classCount > 16) return false;
        Set<String> classes = new HashSet<>();
        collectTypeClasses(src, classes);
        return classes.contains("io.openappcc.hook.BootstrapProvider");
    }

    static boolean isCodeShape(String s) {
        return (s.startsWith("L") && s.endsWith(";")) || s.indexOf('/') >= 0 || s.indexOf('(') >= 0;
    }

    static boolean isQueriedPackage(String s, Set<String> queriedPackages) {
        if (queriedPackages == null || queriedPackages.isEmpty()) return false;
        for (String qp : queriedPackages) {
            if (s.equals(qp) || s.startsWith(qp + ".") || s.startsWith(qp + ":") || s.startsWith(qp + "_")) {
                return true;
            }
        }
        return false;
    }

    static String replacePkgBoundary(String s, String oldPkg, String newPkg, boolean renameClasses) {
        if (s.equals(oldPkg)) return newPkg;
        if (s.startsWith(oldPkg + ".") || s.startsWith(oldPkg + ":") || s.startsWith(oldPkg + "_")) {
            if (!renameClasses && s.endsWith(".")) return s;
            return newPkg + s.substring(oldPkg.length());
        }
        String vndOld = "vnd." + oldPkg + ".";
        if (s.contains(vndOld)) {
            return s.replace(vndOld, "vnd." + newPkg + ".");
        }
        String marker = "://" + oldPkg;
        int idx = s.indexOf(marker);
        if (idx >= 0) {
            int after = idx + marker.length();
            if (after == s.length()) return s.substring(0, idx + 3) + newPkg;
            char ch = s.charAt(after);
            if (ch == '.' || ch == '/' || ch == ':' || ch == '?' || ch == '#') {
                return s.substring(0, idx + 3) + newPkg + s.substring(after);
            }
        }
        return rebaseStoragePaths(s, oldPkg, newPkg);
    }

    private static boolean hasStoragePathPrefix(String s, int slashIdx) {
        if (slashIdx <= 0) return false;
        if (endsWithStoragePrefix(s, slashIdx, "data/data")
                || endsWithStoragePrefix(s, slashIdx, "Android/data")
                || endsWithStoragePrefix(s, slashIdx, "Android/media")
                || endsWithStoragePrefix(s, slashIdx, "Android/obb")) {
            return true;
        }
        int prevSlash = s.lastIndexOf('/', slashIdx - 1);
        if (prevSlash > 0 && prevSlash < slashIdx - 1) {
            for (int k = prevSlash + 1; k < slashIdx; k++) {
                char c = s.charAt(k);
                if (c < '0' || c > '9') return false;
            }
            return endsWithStoragePrefix(s, prevSlash, "data/user")
                    || endsWithStoragePrefix(s, prevSlash, "data/user_de");
        }
        return false;
    }

    private static boolean endsWithStoragePrefix(String s, int endIdx, String suffix) {
        int start = endIdx - suffix.length();
        if (start < 0) return false;
        if (!s.regionMatches(start, suffix, 0, suffix.length())) return false;
        return start == 0 || s.charAt(start - 1) == '/';
    }

    private static String rebaseStoragePaths(String s, String oldPkg, String newPkg) {
        String needle = "/" + oldPkg;
        int idx = s.indexOf(needle);
        if (idx < 0) return s;
        StringBuilder sb = null;
        int cursor = 0;
        while (idx >= 0) {
            int after = idx + needle.length();
            boolean endOk = (after == s.length() || s.charAt(after) == '/');
            if (endOk && hasStoragePathPrefix(s, idx)) {
                if (sb == null) sb = new StringBuilder(s.length() + Math.max(0, newPkg.length() - oldPkg.length()));
                sb.append(s, cursor, idx + 1).append(newPkg);
                cursor = after;
                idx = s.indexOf(needle, after);
            } else {
                idx = s.indexOf(needle, idx + 1);
            }
        }
        if (sb == null) return s;
        sb.append(s, cursor, s.length());
        return sb.toString();
    }

    static int adler32(byte[] b, int from, int to) {
        Adler32 adler = new Adler32();
        adler.update(b, from, to - from);
        return (int) adler.getValue();
    }

    static byte[] reseal(byte[] b) {
        if (b == null || b.length < 0x70) return b;
        long fileSizeL = u32(b, 0x20) & 0xffffffffL;
        if (fileSizeL < 32L || fileSizeL > b.length) return b;
        int fileSize = (int) fileSizeL;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            md.update(b, 32, fileSize - 32);
            byte[] sig = md.digest();
            System.arraycopy(sig, 0, b, 0x0c, 20);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        put32(b, 0x08, adler32(b, 12, fileSize));
        return b;
    }

    public static void collectTypeClasses(byte[] src, Set<String> outClasses) {
        if (outClasses == null || !isValidDexHeader(src)) return;
        int fileSize = u32(src, 0x20);
        int count = u32(src, 0x38);
        int idsOff = u32(src, 0x3c);
        int typeCount = u32(src, 0x40);
        int typeOff = u32(src, 0x44);
        for (int t = 0; t < typeCount; t++) {
            int tp = typeOff + t * 4;
            if (tp + 4 > fileSize) break;
            int sIdx = u32(src, tp);
            if (sIdx < 0 || sIdx >= count) continue;
            int at = u32(src, idsOff + sIdx * 4);
            if (at < 0x70 || at >= fileSize) continue;
            String desc = readString(src, at);
            if (desc.length() > 2 && desc.charAt(0) == 'L' && desc.charAt(desc.length() - 1) == ';') {
                String cls = desc.substring(1, desc.length() - 1).replace('/', '.');
                outClasses.add(cls);
                if (cls.indexOf('$') >= 0) outClasses.add(cls.replace('$', '.'));
            }
        }
    }

    public static Result patch(byte[] src, String oldPkg, String newPkg, List<String[]> forced) {
        return patch(src, oldPkg, newPkg, forced, false, null, null);
    }

    public static Result patch(byte[] src, String oldPkg, String newPkg, List<String[]> forced, boolean renameClasses) {
        return patch(src, oldPkg, newPkg, forced, renameClasses, null, null);
    }

    public static Result patch(byte[] src, String oldPkg, String newPkg, List<String[]> forced,
                               boolean renameClasses, Set<String> protectedClasses, Set<String> authorityNames) {
        return patch(src, oldPkg, newPkg, forced, renameClasses, protectedClasses, authorityNames, null);
    }

    public static Result patch(byte[] src, String oldPkg, String newPkg, List<String[]> forced,
                               boolean renameClasses, Set<String> protectedClasses, Set<String> authorityNames,
                               Set<String> queriedPackages) {
        Result r = new Result();
        r.bytes = src;
        if (src == null || oldPkg == null || oldPkg.isEmpty() || newPkg == null || newPkg.isEmpty()) return r;
        if (!isValidDexHeader(src)) {
            r.skipped++;
            r.warning = "Skipped malformed/non-standard DEX header";
            return r;
        }

        byte[] out = src.clone();
        int fileSize = u32(out, 0x20);
        int count = u32(out, 0x38);
        int idsOff = u32(out, 0x3c);
        boolean changed = false;
        boolean doDesc = renameClasses && oldPkg.length() == newPkg.length() && !oldPkg.equals(newPkg);
        String oldSlash = doDesc ? oldPkg.replace('.', '/') : null;
        String newSlash = doDesc ? newPkg.replace('.', '/') : null;

        Set<String> skipClasses = null;
        if (!doDesc) {
            if (protectedClasses != null) {
                skipClasses = protectedClasses;
            } else {
                skipClasses = new HashSet<>();
                collectTypeClasses(out, skipClasses);
                if (authorityNames != null) skipClasses.removeAll(authorityNames);
            }
        }

        String[] strings = new String[count];
        Set<String> allStrings = new HashSet<>((int) (count / 0.75f) + 1);
        int prevOff = -1;
        for (int i = 0; i < count; i++) {
            int at = u32(out, idsOff + i * 4);
            if (at < 0x70 || at >= fileSize || ulebEnd(out, at) < 0) {
                r.skipped++;
                r.warning = "Skipped DEX with invalid string table offset at index " + i;
                return r;
            }
            if (prevOff >= 0 && compareMutf8At(out, prevOff, at) > 0) {
                r.skipped++;
                r.warning = "Skipped DEX with unsorted string_ids table at index " + i;
                return r;
            }
            prevOff = at;
            strings[i] = readString(out, at);
            allStrings.add(strings[i]);
        }

        Map<String, String> forcedMap = null;
        if (forced != null && !forced.isEmpty()) {
            forcedMap = new HashMap<>((int) (forced.size() / 0.75f) + 1);
            for (String[] f : forced) {
                if (f != null && f.length >= 2 && f[0] != null) {
                    forcedMap.putIfAbsent(f[0], f[1]);
                }
            }
        }

        for (int i = 0; i < count; i++) {
            int at = u32(out, idsOff + i * 4);
            if (at < 0x70 || at >= fileSize) continue;
            String s = strings[i];
            if (s.isEmpty() || isQueriedPackage(s, queriedPackages)
                    || (!doDesc && !s.contains("://") && (isCodeShape(s) || isProtectedClass(s, skipClasses, authorityNames)))) {
                continue;
            }

            String next = forcedMap != null ? forcedMap.get(s) : null;
            if (next == null) {
                String cand = replacePkgBoundary(s, oldPkg, newPkg, doDesc);
                if (!cand.equals(s)) {
                    next = cand;
                } else if (doDesc && (s.contains(oldSlash + "/") || s.endsWith("L" + oldSlash + ";") || s.equals(oldSlash))) {
                    cand = s.replace("L" + oldSlash + "/", "L" + newSlash + "/")
                            .replace("L" + oldSlash + ";", "L" + newSlash + ";");
                    if (cand.equals(s) && (s.equals(oldSlash) || s.startsWith(oldSlash + "/"))) {
                        cand = newSlash + s.substring(oldSlash.length());
                    }
                    if (!cand.equals(s)) next = cand;
                }
            }
            if (next == null || next.equals(s)) {
                continue;
            }

            byte[] from = mutf8(s);
            byte[] to = mutf8(next);
            int dataStart = ulebEnd(out, at);
            if (dataStart < 0 || dataStart + to.length >= fileSize || out[dataStart + to.length] != 0
                    || s.length() != next.length() || from.length != to.length || allStrings.contains(next)) {
                r.skipped++;
                continue;
            }
            allStrings.remove(s);
            allStrings.add(next);
            strings[i] = next;
            System.arraycopy(to, 0, out, dataStart, to.length);
            r.replaced++;
            changed = true;
            if (r.changes.size() < 20) r.changes.add(s + " -> " + next);
        }

        if (changed) {
            boolean remapped;
            String[] remapErr = new String[1];
            try {
                remapped = resortAndRemapStrings(out, count, idsOff, strings, remapErr);
            } catch (IndexOutOfBoundsException | IllegalArgumentException ex) {
                remapped = false;
                r.warning = "Skipped DEX remap error: " + ex.getMessage();
            }
            if (!remapped) {
                r.bytes = src;
                r.replaced = 0;
                r.skipped++;
                if (r.warning == null) {
                    r.warning = remapErr[0] != null ? remapErr[0] : "Skipped DEX due to unsafe string remap";
                }
                r.changes.clear();
                return r;
            }
            r.bytes = reseal(out);
        }
        return r;
    }

    private static boolean isProtectedClass(String s, Set<String> skipClasses, Set<String> authorityNames) {
        if (authorityNames != null && authorityNames.contains(s)) return false;
        if (s.indexOf('$') >= 0 || s.contains(".obfuscate.")) return true;
        if (s.indexOf(' ') < 0) {
            int firstDot = s.indexOf('.');
            int lastDot = s.lastIndexOf('.');
            if (firstDot > 0 && lastDot > firstDot && lastDot + 1 < s.length()) {
                String tail = s.substring(lastDot + 1);
                if (Character.isUpperCase(tail.charAt(0)) && tail.indexOf('_') < 0
                        && !tail.equals(tail.toUpperCase(java.util.Locale.US))) {
                    return true;
                }
            }
        }
        if (skipClasses == null || skipClasses.isEmpty()) return false;
        if (skipClasses.contains(s)) return true;
        int dot = s.lastIndexOf('.');
        while (dot > 0) {
            if (skipClasses.contains(s.substring(0, dot))) {
                String tail = s.substring(dot + 1);
                if (!tail.isEmpty() && Character.isUpperCase(tail.charAt(0)) && !tail.equals(tail.toUpperCase(java.util.Locale.US))) {
                    return true;
                }
            }
            dot = s.lastIndexOf('.', dot - 1);
        }
        return false;
    }

    private static final byte[] INSN_UNITS = {
        1,1,2,3,1,2,3,1,2,3,1,1,1,1,1,1, // 00..0f
        1,1,1,2,3,2,2,3,5,2,2,3,2,1,1,2, // 10..1f
        2,1,2,2,3,3,3,1,1,2,3,3,3,2,2,2, // 20..2f
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,1, // 30..3f
        1,1,1,1,2,2,2,2,2,2,2,2,2,2,2,2, // 40..4f
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, // 50..5f
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,3, // 60..6f
        3,3,3,1,3,3,3,3,3,1,1,1,1,1,1,1, // 70..7f
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, // 80..8f
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, // 90..9f
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, // a0..af
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, // b0..bf
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, // c0..cf
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, // d0..df
        2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1, // e0..ef
        1,1,1,1,1,1,1,1,1,1,4,4,3,3,2,2  // f0..ff
    };

    private static int u16(byte[] b, int p) {
        return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8);
    }

    private static void put16(byte[] b, int p, int v) {
        b[p] = (byte) v;
        b[p + 1] = (byte) (v >>> 8);
    }

    private static int ulebLen(int v) {
        int n = 1;
        while ((v >>>= 7) != 0) n++;
        return n;
    }

    private static int readUleb(byte[] b, int[] pos) {
        int p = pos[0], v = 0, s = 0;
        while (true) {
            if (p < 0 || p >= b.length || s >= 35) {
                throw new IllegalArgumentException("malformed uleb128");
            }
            int c = b[p++] & 0xff;
            v |= (c & 0x7f) << s;
            if ((c & 0x80) == 0) {
                pos[0] = p;
                return v;
            }
            s += 7;
        }
    }

    private static void skipSleb(byte[] b, int[] pos) {
        int p = pos[0], count = 0;
        while (true) {
            if (p < 0 || p >= b.length || count >= 5) {
                throw new IllegalArgumentException("malformed sleb128");
            }
            boolean cont = (b[p++] & 0x80) != 0;
            count++;
            if (!cont) break;
        }
        pos[0] = p;
    }

    private static void writeUleb(byte[] b, int at, int v) {
        while (v >= 0x80) {
            b[at++] = (byte) ((v & 0x7f) | 0x80);
            v >>>= 7;
        }
        b[at] = (byte) v;
    }

    private static boolean remapUlebStringIdx(byte[] out, int[] pos, int[] oldToNew, boolean plusOne, boolean dryRun, String[] err) {
        int start = pos[0];
        int raw = readUleb(out, pos);
        int oldIdx = plusOne ? raw - 1 : raw;
        if (oldIdx < 0 || oldIdx >= oldToNew.length) return true;
        int newIdx = oldToNew[oldIdx];
        if (newIdx == oldIdx) return true;
        int newRaw = plusOne ? newIdx + 1 : newIdx;
        int oldLen = pos[0] - start;
        int newLen = ulebLen(newRaw);
        if (newLen != oldLen) {
            if (err != null && err[0] == null) {
                err[0] = "Skipped DEX remap: ULEB128 width mismatch (" + oldIdx + "->" + newIdx
                        + ", " + oldLen + "B->" + newLen + "B)";
            }
            return false;
        }
        if (!dryRun) writeUleb(out, start, newRaw);
        return true;
    }

    private static boolean resortAndRemapStrings(byte[] out, int count, int idsOff, String[] strings, String[] err) {
        int[] oldOffs = new int[count];
        for (int i = 0; i < count; i++) oldOffs[i] = u32(out, idsOff + i * 4);

        Integer[] order = new Integer[count];
        for (int i = 0; i < count; i++) order[i] = i;
        Arrays.sort(order, (a, b) -> compareMutf8At(out, oldOffs[a], oldOffs[b]));
        for (int i = 1; i < count; i++) {
            if (compareMutf8At(out, oldOffs[order[i - 1]], oldOffs[order[i]]) >= 0) {
                return false;
            }
        }
        boolean identity = true;
        for (int i = 0; i < count; i++) {
            if (order[i] != i) {
                identity = false;
                break;
            }
        }
        if (identity) return true;

        int[] oldToNew = new int[count];
        for (int newIdx = 0; newIdx < count; newIdx++) {
            oldToNew[order[newIdx]] = newIdx;
        }
        if (!remapStrings(out, oldToNew, true, err)) return false;

        for (int newIdx = 0; newIdx < count; newIdx++) {
            put32(out, idsOff + newIdx * 4, oldOffs[order[newIdx]]);
        }
        return remapStrings(out, oldToNew, false, err);
    }

    private static boolean remapStrings(byte[] out, int[] oldToNew, boolean dryRun, String[] err) {
        int typeCount = u32(out, 0x40), typeOff = u32(out, 0x44);
        int prevDesc = -1;
        for (int i = 0; i < typeCount; i++) {
            int p = typeOff + i * 4;
            int idx = u32(out, p);
            int mapped = (idx >= 0 && idx < oldToNew.length) ? oldToNew[idx] : idx;
            if (dryRun) {
                if (mapped <= prevDesc) return false;
                prevDesc = mapped;
            } else if (mapped != idx) {
                put32(out, p, mapped);
            }
        }
        int protoCount = u32(out, 0x48), protoOff = u32(out, 0x4c);
        for (int i = 0; i < protoCount; i++) {
            int p = protoOff + i * 12;
            int idx = u32(out, p);
            if (idx >= 0 && idx < oldToNew.length && oldToNew[idx] != idx && !dryRun) put32(out, p, oldToNew[idx]);
        }
        int fieldCount = u32(out, 0x50), fieldOff = u32(out, 0x54);
        int prevFieldCls = -1, prevFieldName = -1;
        for (int i = 0; i < fieldCount; i++) {
            int p = fieldOff + i * 8;
            int cls = u16(out, p);
            int idx = u32(out, p + 4);
            int mapped = (idx >= 0 && idx < oldToNew.length) ? oldToNew[idx] : idx;
            if (dryRun) {
                if (cls == prevFieldCls && mapped < prevFieldName) return false;
                prevFieldCls = cls;
                prevFieldName = mapped;
            } else if (mapped != idx) {
                put32(out, p + 4, mapped);
            }
        }
        int methodCount = u32(out, 0x58), methodOff = u32(out, 0x5c);
        int prevMethodCls = -1, prevMethodName = -1;
        for (int i = 0; i < methodCount; i++) {
            int p = methodOff + i * 8;
            int cls = u16(out, p);
            int idx = u32(out, p + 4);
            int mapped = (idx >= 0 && idx < oldToNew.length) ? oldToNew[idx] : idx;
            if (dryRun) {
                if (cls == prevMethodCls && mapped < prevMethodName) return false;
                prevMethodCls = cls;
                prevMethodName = mapped;
            } else if (mapped != idx) {
                put32(out, p + 4, mapped);
            }
        }
        int classCount = u32(out, 0x60), classOff = u32(out, 0x64);
        Set<Integer> visited = new HashSet<>();
        for (int i = 0; i < classCount; i++) {
            int cOff = classOff + i * 32;
            int sfP = cOff + 16;
            int sfIdx = u32(out, sfP);
            if (sfIdx >= 0 && sfIdx < oldToNew.length && oldToNew[sfIdx] != sfIdx && !dryRun) put32(out, sfP, oldToNew[sfIdx]);

            int annOff = u32(out, cOff + 20);
            if (annOff != 0 && visited.add(annOff)) {
                if (!remapAnnotationsDir(out, annOff, oldToNew, visited, dryRun, err)) return false;
            }
            int dataOff = u32(out, cOff + 24);
            if (dataOff != 0 && visited.add(dataOff)) {
                if (!remapClassData(out, dataOff, oldToNew, visited, dryRun, err)) return false;
            }
            int svOff = u32(out, cOff + 28);
            if (svOff != 0 && visited.add(svOff)) {
                int[] pos = {svOff};
                if (!remapEncodedArray(out, pos, oldToNew, dryRun, err)) return false;
            }
        }
        int mapOff = u32(out, 0x34);
        if (mapOff > 0 && mapOff + 4 <= out.length) {
            int mapSize = u32(out, mapOff);
            for (int i = 0; i < mapSize && mapOff + 4 + (i + 1) * 12 <= out.length; i++) {
                int itemOff = mapOff + 4 + i * 12;
                if (u16(out, itemOff) == 0x0007) {
                    int csCount = u32(out, itemOff + 4);
                    int csOff = u32(out, itemOff + 8);
                    for (int j = 0; j < csCount && csOff + (j + 1) * 4 <= out.length; j++) {
                        int arrOff = u32(out, csOff + j * 4);
                        if (arrOff != 0 && visited.add(arrOff)) {
                            if (!remapEncodedArray(out, new int[]{arrOff}, oldToNew, dryRun, err)) return false;
                        }
                    }
                }
            }
        }
        return true;
    }

    private static boolean remapClassData(byte[] out, int off, int[] oldToNew, Set<Integer> visited, boolean dryRun, String[] err) {
        int[] pos = {off};
        int sf = readUleb(out, pos), inf = readUleb(out, pos), dm = readUleb(out, pos), vm = readUleb(out, pos);
        for (int i = 0; i < sf + inf; i++) {
            readUleb(out, pos);
            readUleb(out, pos);
        }
        for (int i = 0; i < dm + vm; i++) {
            readUleb(out, pos);
            readUleb(out, pos);
            int codeOff = readUleb(out, pos);
            if (codeOff != 0 && visited.add(codeOff)) {
                if (!remapCodeItem(out, codeOff, oldToNew, visited, dryRun, err)) return false;
            }
        }
        return true;
    }

    private static boolean remapCodeItem(byte[] out, int codeOff, int[] oldToNew, Set<Integer> visited, boolean dryRun, String[] err) {
        int dbgOff = u32(out, codeOff + 8);
        if (dbgOff != 0 && visited.add(dbgOff)) {
            if (!remapDebugInfo(out, dbgOff, oldToNew, dryRun, err)) return false;
        }
        int insnsSize = u32(out, codeOff + 12);
        int insnsStart = codeOff + 16;
        int pc = 0;
        while (pc < insnsSize) {
            int p = insnsStart + pc * 2;
            int op = out[p] & 0xff;
            if (op == 0x00) {
                int sub = u16(out, p);
                if (sub == 0x0100) {
                    int sz = u16(out, p + 2);
                    pc += 4 + sz * 2;
                    continue;
                } else if (sub == 0x0200) {
                    int sz = u16(out, p + 2);
                    pc += 2 + sz * 4;
                    continue;
                } else if (sub == 0x0300) {
                    int ew = u16(out, p + 2);
                    int sz = u32(out, p + 4);
                    pc += 4 + ((sz * ew + 1) / 2);
                    continue;
                }
            } else if (op == 0x1a) {
                int oldIdx = u16(out, p + 2);
                if (oldIdx < oldToNew.length && oldToNew[oldIdx] != oldIdx) {
                    int newIdx = oldToNew[oldIdx];
                    if (newIdx > 0xffff) return false;
                    if (!dryRun) put16(out, p + 2, newIdx);
                }
            } else if (op == 0x1b) {
                int oldIdx = u32(out, p + 2);
                if (oldIdx >= 0 && oldIdx < oldToNew.length && oldToNew[oldIdx] != oldIdx && !dryRun) {
                    put32(out, p + 2, oldToNew[oldIdx]);
                }
            }
            pc += INSN_UNITS[op];
        }
        return true;
    }

    private static boolean remapDebugInfo(byte[] out, int off, int[] oldToNew, boolean dryRun, String[] err) {
        int[] pos = {off};
        readUleb(out, pos); // line_start
        int paramSize = readUleb(out, pos);
        for (int i = 0; i < paramSize; i++) {
            if (!remapUlebStringIdx(out, pos, oldToNew, true, dryRun, err)) return false;
        }
        while (pos[0] < out.length) {
            int op = out[pos[0]++] & 0xff;
            if (op == 0x00) break;
            switch (op) {
                case 0x01: readUleb(out, pos); break;
                case 0x02: skipSleb(out, pos); break;
                case 0x03:
                    readUleb(out, pos);
                    if (!remapUlebStringIdx(out, pos, oldToNew, true, dryRun, err)) return false;
                    readUleb(out, pos);
                    break;
                case 0x04:
                    readUleb(out, pos);
                    if (!remapUlebStringIdx(out, pos, oldToNew, true, dryRun, err)) return false;
                    readUleb(out, pos);
                    if (!remapUlebStringIdx(out, pos, oldToNew, true, dryRun, err)) return false;
                    break;
                case 0x05:
                case 0x06:
                    readUleb(out, pos);
                    break;
                case 0x09:
                    if (!remapUlebStringIdx(out, pos, oldToNew, true, dryRun, err)) return false;
                    break;
                default:
                    break;
            }
        }
        return true;
    }

    private static boolean remapAnnotationsDir(byte[] out, int off, int[] oldToNew, Set<Integer> visited, boolean dryRun, String[] err) {
        int classAnnOff = u32(out, off);
        int fieldsSize = u32(out, off + 4);
        int methodsSize = u32(out, off + 8);
        int paramsSize = u32(out, off + 12);
        if (classAnnOff != 0 && visited.add(classAnnOff)) {
            if (!remapAnnotationSet(out, classAnnOff, oldToNew, visited, dryRun, err)) return false;
        }
        int p = off + 16;
        for (int i = 0; i < fieldsSize + methodsSize; i++, p += 8) {
            int setOff = u32(out, p + 4);
            if (setOff != 0 && visited.add(setOff)) {
                if (!remapAnnotationSet(out, setOff, oldToNew, visited, dryRun, err)) return false;
            }
        }
        for (int i = 0; i < paramsSize; i++, p += 8) {
            int refOff = u32(out, p + 4);
            if (refOff != 0 && visited.add(refOff)) {
                int cnt = u32(out, refOff);
                for (int j = 0; j < cnt; j++) {
                    int setOff = u32(out, refOff + 4 + j * 4);
                    if (setOff != 0 && visited.add(setOff)) {
                        if (!remapAnnotationSet(out, setOff, oldToNew, visited, dryRun, err)) return false;
                    }
                }
            }
        }
        return true;
    }

    private static boolean remapAnnotationSet(byte[] out, int off, int[] oldToNew, Set<Integer> visited, boolean dryRun, String[] err) {
        int cnt = u32(out, off);
        for (int i = 0; i < cnt; i++) {
            int annOff = u32(out, off + 4 + i * 4);
            if (annOff != 0 && visited.add(annOff)) {
                int[] pos = {annOff + 1}; // skip visibility byte
                if (!remapEncodedAnnotation(out, pos, oldToNew, dryRun, err)) return false;
            }
        }
        return true;
    }

    private static boolean remapEncodedAnnotation(byte[] out, int[] pos, int[] oldToNew, boolean dryRun, String[] err) {
        readUleb(out, pos); // type_idx
        int size = readUleb(out, pos);
        for (int i = 0; i < size; i++) {
            if (!remapUlebStringIdx(out, pos, oldToNew, false, dryRun, err)) return false;
            if (!remapEncodedValue(out, pos, oldToNew, dryRun, err)) return false;
        }
        return true;
    }

    private static boolean remapEncodedArray(byte[] out, int[] pos, int[] oldToNew, boolean dryRun, String[] err) {
        int size = readUleb(out, pos);
        for (int i = 0; i < size; i++) {
            if (!remapEncodedValue(out, pos, oldToNew, dryRun, err)) return false;
        }
        return true;
    }

    private static boolean remapEncodedValue(byte[] out, int[] pos, int[] oldToNew, boolean dryRun, String[] err) {
        int hdr = out[pos[0]++] & 0xff;
        int type = hdr & 0x1f;
        int arg = hdr >>> 5;
        if (type == 0x17) { // VALUE_STRING
            int sz = arg + 1;
            int at = pos[0];
            int oldIdx = 0;
            for (int i = 0; i < sz; i++) oldIdx |= (out[at + i] & 0xff) << (i * 8);
            pos[0] = at + sz;
            if (oldIdx >= 0 && oldIdx < oldToNew.length && oldToNew[oldIdx] != oldIdx) {
                int newIdx = oldToNew[oldIdx];
                if (sz < 4 && (newIdx >>> (sz * 8)) != 0) return false;
                if (!dryRun) {
                    for (int i = 0; i < sz; i++) out[at + i] = (byte) (newIdx >>> (i * 8));
                }
            }
            return true;
        } else if (type == 0x1c) {
            return remapEncodedArray(out, pos, oldToNew, dryRun, err);
        } else if (type == 0x1d) {
            return remapEncodedAnnotation(out, pos, oldToNew, dryRun, err);
        } else if (type == 0x1e || type == 0x1f) {
            return true;
        } else {
            pos[0] += arg + 1;
            return true;
        }
    }
}
