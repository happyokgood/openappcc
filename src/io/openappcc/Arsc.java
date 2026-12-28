package io.openappcc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * resources.arsc package renamer and resource-ID path resolver.
 */
public final class Arsc {
    private Arsc() {
    }

    public static byte[] renamePackage(byte[] arsc, String newPackage) {
        return renamePackage(arsc, null, newPackage, null, false);
    }

    public static byte[] renamePackage(byte[] arsc, String oldPackage, String newPackage) {
        return renamePackage(arsc, oldPackage, newPackage, null, false);
    }

    public static byte[] renamePackage(byte[] arsc, String oldPackage, String newPackage,
                                       Set<String> protectedClasses, boolean renameClasses) {
        return renamePackage(arsc, oldPackage, newPackage, protectedClasses, renameClasses, null);
    }

    public static byte[] renamePackage(byte[] arsc, String oldPackage, String newPackage,
                                       Set<String> protectedClasses, boolean renameClasses,
                                       Set<String> queriedPackages) {
        if (arsc == null || arsc.length < 12 || newPackage == null) return arsc;
        ByteBuffer in = ByteBuffer.wrap(arsc).order(ByteOrder.LITTLE_ENDIAN);
        if ((in.getShort(0) & 0xffff) != 0x0002) return arsc;
        int total = in.getInt(4);
        if (total < 12 || total > arsc.length) total = arsc.length;
        int headerSize = in.getShort(2) & 0xffff;
        if (headerSize < 12 || headerSize > total) return arsc;
        byte[] out = arsc.clone();
        boolean patched = false;
        boolean doClasses = renameClasses && oldPackage != null && oldPackage.length() == newPackage.length();
        int p = headerSize;
        while (p + 8 <= total) {
            int type = in.getShort(p) & 0xffff;
            long sizeL = in.getInt(p + 4) & 0xffffffffL;
            if (sizeL < 8 || (long) p + sizeL > total) break;
            int size = (int) sizeL;
            if (type == 0x0001 && oldPackage != null && oldPackage.length() == newPackage.length()
                    && !oldPackage.equals(newPackage)) {
                if (patchStringPool(in, out, p, p + size, oldPackage, newPackage, protectedClasses, doClasses, queriedPackages)) {
                    patched = true;
                }
            } else if (type == 0x0200 && p + 268 <= p + size) {
                int pkgId = in.getInt(p + 8);
                // Never mutate framework (0x01) or shared-library (0x02) package chunks.
                if (pkgId == 0x01 || pkgId == 0x02) {
                    p += size;
                    continue;
                }
                if (oldPackage == null) {
                    if (pkgId != 0x7f) {
                        p += size;
                        continue;
                    }
                } else {
                    String cur = new String(out, p + 12, 256, StandardCharsets.UTF_16LE);
                    int z = cur.indexOf('\0');
                    if (z >= 0) cur = cur.substring(0, z);
                    if (!oldPackage.equals(cur)) {
                        p += size;
                        continue;
                    }
                }
                byte[] name = newPackage.getBytes(StandardCharsets.UTF_16LE);
                if (name.length > 256) throw new IllegalArgumentException("package name too long");
                for (int i = p + 12; i < p + 12 + 256; i++) out[i] = 0;
                System.arraycopy(name, 0, out, p + 12, name.length);
                patched = true;
                if (oldPackage == null) break;
            }
            p += size;
        }
        return patched ? out : arsc;
    }

    private static boolean isJavaClass(String s, Set<String> protectedClasses) {
        if (protectedClasses != null && protectedClasses.contains(s)) return true;
        int dot = s.lastIndexOf('.');
        if (dot >= 0 && dot + 1 < s.length()) {
            String last = s.substring(dot + 1);
            return Character.isUpperCase(last.charAt(0)) && !last.equals(last.toUpperCase(java.util.Locale.US));
        }
        return false;
    }

    private static boolean patchStringPool(ByteBuffer b, byte[] out, int poolStart, int poolEnd,
                                           String oldPkg, String newPkg,
                                           Set<String> protectedClasses, boolean doClasses,
                                           Set<String> queriedPackages) {
        if (poolStart + 28 > poolEnd) return false;
        int count = b.getInt(poolStart + 8);
        int flags = b.getInt(poolStart + 16);
        boolean utf8 = (flags & 0x100) != 0;
        long strStartL = b.getInt(poolStart + 20) & 0xffffffffL;
        int offBase = poolStart + 28;
        if (count <= 0 || (long) offBase + (long) count * 4L > poolEnd) return false;
        if (strStartL < 28L + (long) count * 4L || (long) poolStart + strStartL > poolEnd) return false;
        int strBase = (int) ((long) poolStart + strStartL);

        byte[] oldU8 = utf8 ? oldPkg.getBytes(StandardCharsets.UTF_8) : null;
        byte[] newU8 = utf8 ? newPkg.getBytes(StandardCharsets.UTF_8) : null;
        byte[] oldU16 = utf8 ? null : oldPkg.getBytes(StandardCharsets.UTF_16LE);
        byte[] newU16 = utf8 ? null : newPkg.getBytes(StandardCharsets.UTF_16LE);
        if (utf8 ? oldU8.length != newU8.length : oldU16.length != newU16.length) return false;
        boolean hit = false;
        for (int i = 0; i < count; i++) {
            long offL = b.getInt(offBase + i * 4) & 0xffffffffL;
            long pL = (long) strBase + offL;
            if (pL < strBase || pL >= poolEnd) continue;
            int p = (int) pL;
            if (utf8) {
                int c = out[p] & 0xff;
                p += (c & 0x80) != 0 ? 2 : 1;
                if (p >= poolEnd) continue;
                int len = out[p++] & 0xff;
                if ((len & 0x80) != 0) {
                    if (p >= poolEnd) continue;
                    len = ((len & 0x7f) << 8) | (out[p++] & 0xff);
                }
                if (len < oldU8.length || (long) p + len > poolEnd) continue;
                String s = new String(out, p, len, StandardCharsets.UTF_8);
                if (!Dex.isQueriedPackage(s, queriedPackages)
                        && (s.equals(oldPkg) || ((s.startsWith(oldPkg + ".") || s.startsWith(oldPkg + ":"))
                        && (doClasses || !isJavaClass(s, protectedClasses))))) {
                    System.arraycopy(newU8, 0, out, p, newU8.length);
                    hit = true;
                }
            } else {
                if (p + 2 > poolEnd) continue;
                int u16Len = b.getShort(p) & 0xffff;
                p += 2;
                if ((u16Len & 0x8000) != 0) {
                    if (p + 2 > poolEnd) continue;
                    u16Len = ((u16Len & 0x7fff) << 16) | (b.getShort(p) & 0xffff);
                    p += 2;
                }
                long byteLenL = (long) u16Len * 2L;
                if (u16Len < 0 || byteLenL < oldU16.length || (long) p + byteLenL > poolEnd) continue;
                int byteLen = (int) byteLenL;
                String s = new String(out, p, byteLen, StandardCharsets.UTF_16LE);
                if (!Dex.isQueriedPackage(s, queriedPackages)
                        && (s.equals(oldPkg) || ((s.startsWith(oldPkg + ".") || s.startsWith(oldPkg + ":"))
                        && (doClasses || !isJavaClass(s, protectedClasses))))) {
                    System.arraycopy(newU16, 0, out, p, newU16.length);
                    hit = true;
                }
            }
        }
        return hit;
    }

    public static List<String> paths(byte[] arsc, int resId) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        if (arsc == null || arsc.length < 12 || resId == 0) return new ArrayList<>(out);
        try {
            ByteBuffer b = ByteBuffer.wrap(arsc).order(ByteOrder.LITTLE_ENDIAN);
            if ((b.getShort(0) & 0xffff) != 0x0002) return new ArrayList<>(out);
            int total = b.getInt(4);
            if (total < 12 || total > arsc.length) total = arsc.length;
            int headerSize = b.getShort(2) & 0xffff;
            if (headerSize < 12 || headerSize > total) return new ArrayList<>(out);
            int pool = globalPool(b, total);
            if (pool > 0) collectPaths(b, total, pool, resId & 0xffffffffL, out, 0);
        } catch (Exception ignored) {
        }
        return new ArrayList<>(out);
    }

    private static int globalPool(ByteBuffer b, int total) {
        int p = b.getShort(2) & 0xffff;
        if (p < 12 || p > total) return -1;
        while (p + 8 <= total) {
            int type = b.getShort(p) & 0xffff;
            long sizeL = b.getInt(p + 4) & 0xffffffffL;
            if (sizeL < 8 || (long) p + sizeL > total) break;
            if (type == 0x0001) return p;
            p += (int) sizeL;
        }
        return -1;
    }

    private static void collectPaths(ByteBuffer b, int total, int pool, long id,
                                     Set<String> out, int depth) {
        if (depth > 8) return;
        int wantPkg = (int) ((id >>> 24) & 0xff);
        int wantType = (int) ((id >>> 16) & 0xff);
        int wantEntry = (int) (id & 0xffff);
        int p = b.getShort(2) & 0xffff;
        if (p < 12 || p > total) return;
        while (p + 8 <= total) {
            int type = b.getShort(p) & 0xffff;
            long sizeL = b.getInt(p + 4) & 0xffffffffL;
            if (sizeL < 8 || (long) p + sizeL > total) break;
            int size = (int) sizeL;
            if (type == 0x0200) {
                if (size < 12 || b.getInt(p + 8) != wantPkg) {
                    p += size;
                    continue;
                }
                int pkgHdr = b.getShort(p + 2) & 0xffff;
                if (pkgHdr < 12 || pkgHdr > size) {
                    p += size;
                    continue;
                }
                int q = p + pkgHdr;
                int end = Math.min(p + size, total);
                while (q + 8 <= end) {
                    int ctype = b.getShort(q) & 0xffff;
                    long csizeL = b.getInt(q + 4) & 0xffffffffL;
                    if (csizeL < 8 || (long) q + csizeL > end) break;
                    int csize = (int) csizeL;
                    int cend = q + csize;
                    if (ctype == 0x0201 && csize >= 20 && (b.get(q + 8) & 0xff) == wantType) {
                        long off = entryOffset(b, q, wantEntry, cend);
                        if (off >= 0) {
                            long entriesStartL = (long) q + (b.getInt(q + 16) & 0xffffffffL);
                            long eL = entriesStartL + off;
                            if (entriesStartL >= q && eL >= entriesStartL && eL + 8 <= cend) {
                                int e = (int) eL;
                                if ((b.getShort(e + 2) & 0x0001) != 0) {
                                    q = cend;
                                    continue;
                                }
                                int entrySize = b.getShort(e) & 0xffff;
                                long valueAtL = eL + entrySize;
                                if (entrySize >= 8 && valueAtL + 8 <= cend) {
                                    int valueAt = (int) valueAtL;
                                    int vtype = b.get(valueAt + 3) & 0xff;
                                    long vdata = b.getInt(valueAt + 4) & 0xffffffffL;
                                    if (vtype == 0x03) {
                                        String s = string(b, pool, (int) vdata);
                                        if (s != null) out.add(s);
                                    } else if (vtype == 0x01 && vdata != 0) {
                                        collectPaths(b, total, pool, vdata, out, depth + 1);
                                    }
                                }
                            }
                        }
                    }
                    q = cend;
                }
                return;
            }
            p += size;
        }
    }

    private static long entryOffset(ByteBuffer b, int chunk, int entryIdx, int chunkEnd) {
        try {
            if (chunk + 24 > chunkEnd || entryIdx < 0) return -1;
            int flags = b.get(chunk + 9) & 0xff;
            int count = b.getInt(chunk + 12);
            if (count < 0) return -1;
            int config = chunk + 20;
            int configSize = b.getInt(config);
            if (configSize < 4 || (long) config + configSize > chunkEnd) return -1;
            int offsets = config + configSize;
            if ((flags & 0x01) != 0) {
                if ((long) offsets + (long) count * 4L > chunkEnd) return -1;
                for (int i = 0; i < count; i++) {
                    if ((b.getShort(offsets + i * 4) & 0xffff) == entryIdx) {
                        return (b.getShort(offsets + i * 4 + 2) & 0xffff) * 4L;
                    }
                }
                return -1;
            }
            if (entryIdx >= count) return -1;
            if ((flags & 0x02) != 0) {
                if ((long) offsets + (long) entryIdx * 2L + 2 > chunkEnd) return -1;
                int o = b.getShort(offsets + entryIdx * 2) & 0xffff;
                return o == 0xffff ? -1 : o * 4L;
            }
            if ((long) offsets + (long) entryIdx * 4L + 4 > chunkEnd) return -1;
            long o = b.getInt(offsets + entryIdx * 4) & 0xffffffffL;
            return o == 0xffffffffL ? -1 : o;
        } catch (Exception e) {
            return -1;
        }
    }

    static String string(ByteBuffer b, int pool, int index) {
        try {
            if (pool <= 0 || pool + 28 > b.capacity()) return null;
            long poolSizeL = b.getInt(pool + 4) & 0xffffffffL;
            if (poolSizeL < 28 || (long) pool + poolSizeL > b.capacity()) return null;
            int poolEnd = (int) ((long) pool + poolSizeL);
            int count = b.getInt(pool + 8);
            if (count < 0 || index < 0 || index >= count) return null;
            if ((long) pool + 28 + (long) index * 4L + 4 > poolEnd) return null;
            int flags = b.getInt(pool + 16);
            long strStartL = b.getInt(pool + 20) & 0xffffffffL;
            if (strStartL < 28L + (long) count * 4L || (long) pool + strStartL > poolEnd) return null;
            long stringsStart = (long) pool + strStartL;
            long atL = stringsStart + (b.getInt(pool + 28 + index * 4) & 0xffffffffL);
            if (atL < stringsStart || atL >= poolEnd) return null;
            int at = (int) atL;
            boolean utf8 = (flags & 0x100) != 0;
            int n = b.get(at) & 0xff;
            at++;
            if ((n & 0x80) != 0) {
                if (at >= poolEnd) return null;
                n = ((n & 0x7f) << 8) | (b.get(at) & 0xff);
                at++;
            }
            if (utf8) {
                if (at >= poolEnd) return null;
                int n2 = b.get(at) & 0xff;
                at++;
                if ((n2 & 0x80) != 0) {
                    if (at >= poolEnd) return null;
                    n2 = ((n2 & 0x7f) << 8) | (b.get(at) & 0xff);
                    at++;
                }
                if (n2 < 0 || n2 > poolEnd - at) return null;
                byte[] s = new byte[n2];
                for (int i = 0; i < n2; i++) s[i] = b.get(at + i);
                return new String(s, StandardCharsets.UTF_8);
            }
            if (n < 0 || (long) n * 2L > poolEnd - at) return null;
            byte[] s = new byte[n * 2];
            for (int i = 0; i < n * 2; i++) s[i] = b.get(at + i);
            return new String(s, StandardCharsets.UTF_16LE);
        } catch (Exception e) {
            return null;
        }
    }
}
