package io.openappcc;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * resources.arsc package renamer, resource-ID path resolver, and XML resource injector.
 */
public final class Arsc {
    public static final class InjectResult {
        public final byte[] arsc;
        public final int resId;

        public InjectResult(byte[] arsc, int resId) {
            this.arsc = arsc;
            this.resId = resId;
        }
    }

    private static final class PoolResult {
        final byte[] chunk;
        final int index;

        PoolResult(byte[] chunk, int index) {
            this.chunk = chunk;
            this.index = index;
        }
    }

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
            if (pool < 0 || pool + 28 > b.capacity()) return null;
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
            if (utf8) {
                int n = b.get(at) & 0xff;
                at++;
                if ((n & 0x80) != 0) {
                    if (at >= poolEnd) return null;
                    n = ((n & 0x7f) << 8) | (b.get(at) & 0xff);
                    at++;
                }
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
            if (at + 2 > poolEnd) return null;
            int n = b.getShort(at) & 0xffff;
            at += 2;
            if ((n & 0x8000) != 0) {
                if (at + 2 > poolEnd) return null;
                n = ((n & 0x7fff) << 16) | (b.getShort(at) & 0xffff);
                at += 2;
            }
            if (n < 0 || (long) n * 2L > poolEnd - at) return null;
            byte[] s = new byte[n * 2];
            for (int i = 0; i < n * 2; i++) s[i] = b.get(at + i);
            return new String(s, StandardCharsets.UTF_16LE);
        } catch (Exception e) {
            return null;
        }
    }

    public static InjectResult injectXmlResource(byte[] arsc, String entryName, String xmlPath) {
        if (arsc == null || arsc.length < 12 || entryName == null || entryName.isEmpty()
                || xmlPath == null || xmlPath.isEmpty()) {
            return null;
        }
        ByteBuffer b = ByteBuffer.wrap(arsc).order(ByteOrder.LITTLE_ENDIAN);
        if ((b.getShort(0) & 0xffff) != 0x0002) return null;
        int total = b.getInt(4);
        if (total < 12 || total > arsc.length) total = arsc.length;
        int tableHdr = b.getShort(2) & 0xffff;
        if (tableHdr < 12 || tableHdr > total) return null;

        int globalStart = -1, globalEnd = -1;
        int pkgStart = -1, pkgEnd = -1;
        int p = tableHdr;
        while (p + 8 <= total) {
            int type = b.getShort(p) & 0xffff;
            long sizeL = b.getInt(p + 4) & 0xffffffffL;
            if (sizeL < 8 || (long) p + sizeL > total) break;
            int end = p + (int) sizeL;
            if (type == 0x0001 && globalStart < 0) {
                globalStart = p;
                globalEnd = end;
            } else if (type == 0x0200 && pkgStart < 0 && sizeL >= 284 && b.getInt(p + 8) == 0x7f) {
                pkgStart = p;
                pkgEnd = end;
            }
            p = end;
        }
        if (globalStart < 0 || pkgStart < 0) return null;

        byte[] globalPool = Arrays.copyOfRange(arsc, globalStart, globalEnd);
        PoolResult pathRes = findOrAppendPoolString(globalPool, xmlPath);
        if (pathRes == null) return null;
        int pathStrIdx = pathRes.index;

        byte[] pkg = Arrays.copyOfRange(arsc, pkgStart, pkgEnd);
        ByteBuffer pb = ByteBuffer.wrap(pkg).order(ByteOrder.LITTLE_ENDIAN);
        int pkgHdr = pb.getShort(2) & 0xffff;
        if (pkgHdr < 284 || pkgHdr > pkg.length) return null;
        int typeStringsOff = pb.getInt(268);
        int keyStringsOff = pb.getInt(276);
        int typeIdOffset = pkgHdr >= 288 ? pb.getInt(284) : 0;
        if (typeStringsOff < pkgHdr || typeStringsOff + 28 > pkg.length) return null;
        if (keyStringsOff < pkgHdr || keyStringsOff + 28 > pkg.length) return null;
        long typePoolSizeL = pb.getInt(typeStringsOff + 4) & 0xffffffffL;
        long keyPoolSizeL = pb.getInt(keyStringsOff + 4) & 0xffffffffL;
        if (typePoolSizeL < 28 || (long) typeStringsOff + typePoolSizeL > pkg.length) return null;
        if (keyPoolSizeL < 28 || (long) keyStringsOff + keyPoolSizeL > pkg.length) return null;

        byte[] typePool = Arrays.copyOfRange(pkg, typeStringsOff, typeStringsOff + (int) typePoolSizeL);
        byte[] keyPool = Arrays.copyOfRange(pkg, keyStringsOff, keyStringsOff + (int) keyPoolSizeL);

        PoolResult typeRes = findOrAppendPoolString(typePool, "xml");
        if (typeRes == null) return null;
        boolean xmlTypeExisted = (typeRes.chunk == typePool);
        int typeId = typeRes.index + 1 + typeIdOffset;
        if (typeId <= 0 || typeId > 255) return null;

        PoolResult keyRes = findOrAppendPoolString(keyPool, entryName);
        if (keyRes == null) return null;
        boolean keyExisted = (keyRes.chunk == keyPool);
        int keyStrIdx = keyRes.index;

        List<byte[]> subChunks = new ArrayList<>();
        int typePoolIdx = -1, keyPoolIdx = -1;
        int q = pkgHdr;
        while (q + 8 <= pkg.length) {
            long csizeL = pb.getInt(q + 4) & 0xffffffffL;
            if (csizeL < 8 || (long) q + csizeL > pkg.length) return null;
            int cend = q + (int) csizeL;
            if (q == typeStringsOff) {
                typePoolIdx = subChunks.size();
                subChunks.add(typeRes.chunk);
            } else if (q == keyStringsOff) {
                keyPoolIdx = subChunks.size();
                subChunks.add(keyRes.chunk);
            } else {
                subChunks.add(Arrays.copyOfRange(pkg, q, cend));
            }
            q = cend;
        }
        if (typePoolIdx < 0 || keyPoolIdx < 0) return null;

        int existingEntryIdx = -1;
        if (xmlTypeExisted && keyExisted) {
            existingEntryIdx = findExistingXmlEntry(subChunks, typeId, keyStrIdx, true);
            if (existingEntryIdx < 0) {
                existingEntryIdx = findExistingXmlEntry(subChunks, typeId, keyStrIdx, false);
            }
        }

        int finalEntryIdx;
        if (existingEntryIdx >= 0) {
            finalEntryIdx = existingEntryIdx;
            updateXmlEntryPath(subChunks, typeId, existingEntryIdx, keyStrIdx, pathStrIdx);
        } else {
            int specChunkIdx = -1;
            int lastTypeChunkIdx = -1;
            int maxEntryCount = 0;
            for (int i = 0; i < subChunks.size(); i++) {
                byte[] sc = subChunks.get(i);
                if (sc.length < 16) continue;
                ByteBuffer cb = ByteBuffer.wrap(sc).order(ByteOrder.LITTLE_ENDIAN);
                int ctype = cb.getShort(0) & 0xffff;
                if (ctype == 0x0202 && (cb.get(8) & 0xff) == typeId) {
                    specChunkIdx = i;
                    lastTypeChunkIdx = i;
                    int ec = cb.getInt(12);
                    if (ec > maxEntryCount) maxEntryCount = ec;
                } else if (ctype == 0x0201 && sc.length >= 24 && (cb.get(8) & 0xff) == typeId) {
                    lastTypeChunkIdx = i;
                    int ec = maxEntryBoundForTypeChunk(cb, sc.length);
                    if (ec > maxEntryCount) maxEntryCount = ec;
                }
            }
            if (maxEntryCount < 0 || maxEntryCount > 0xffff) return null;
            finalEntryIdx = maxEntryCount;
            int newEntryCount = maxEntryCount + 1;

            if (specChunkIdx < 0) {
                byte[] spec = buildTypeSpecChunk(typeId, newEntryCount);
                byte[] typeChunk = buildEmptyDefaultTypeChunk(typeId, newEntryCount, finalEntryIdx, keyStrIdx, pathStrIdx);
                subChunks.add(spec);
                subChunks.add(typeChunk);
            } else {
                byte[] oldSpec = subChunks.get(specChunkIdx);
                byte[] newSpec = extendTypeSpecChunk(oldSpec, newEntryCount);
                if (newSpec == null) return null;
                subChunks.set(specChunkIdx, newSpec);

                boolean wroteDefault = false;
                for (int i = 0; i < subChunks.size(); i++) {
                    byte[] sc = subChunks.get(i);
                    if (sc.length < 24) continue;
                    ByteBuffer cb = ByteBuffer.wrap(sc).order(ByteOrder.LITTLE_ENDIAN);
                    int ctype = cb.getShort(0) & 0xffff;
                    if (ctype != 0x0201 || (cb.get(8) & 0xff) != typeId) continue;
                    if (isDefaultConfig(cb, sc.length)) {
                        byte[] rebuilt = rebuildTypeChunkStandard(sc, newEntryCount, finalEntryIdx, keyStrIdx, pathStrIdx);
                        if (rebuilt == null) return null;
                        subChunks.set(i, rebuilt);
                        wroteDefault = true;
                    } else if ((cb.get(9) & 0xff & 0x01) == 0) {
                        byte[] extended = extendNonDefaultTypeChunk(sc, newEntryCount);
                        if (extended == null) return null;
                        subChunks.set(i, extended);
                    }
                }
                if (!wroteDefault) {
                    byte[] defChunk = buildEmptyDefaultTypeChunk(typeId, newEntryCount, finalEntryIdx, keyStrIdx, pathStrIdx);
                    int insertAt = lastTypeChunkIdx >= 0 ? lastTypeChunkIdx + 1 : subChunks.size();
                    subChunks.add(insertAt, defChunk);
                }
            }
        }

        int newTypeStringsOff = pkgHdr;
        int newKeyStringsOff = pkgHdr;
        int cursor = pkgHdr;
        for (int i = 0; i < subChunks.size(); i++) {
            if (i == typePoolIdx) newTypeStringsOff = cursor;
            if (i == keyPoolIdx) newKeyStringsOff = cursor;
            cursor += subChunks.get(i).length;
        }
        int newPkgSize = cursor;
        ByteArrayOutputStream pkgOut = new ByteArrayOutputStream(newPkgSize);
        byte[] newPkgHdr = Arrays.copyOf(pkg, pkgHdr);
        putLe32(newPkgHdr, 4, newPkgSize);
        putLe32(newPkgHdr, 268, newTypeStringsOff);
        putLe32(newPkgHdr, 276, newKeyStringsOff);
        pkgOut.write(newPkgHdr, 0, newPkgHdr.length);
        for (byte[] sc : subChunks) pkgOut.write(sc, 0, sc.length);
        byte[] newPkgBytes = pkgOut.toByteArray();

        ByteArrayOutputStream out = new ByteArrayOutputStream(arsc.length + 256);
        out.write(arsc, 0, tableHdr);
        p = tableHdr;
        while (p + 8 <= total) {
            long sizeL = b.getInt(p + 4) & 0xffffffffL;
            if (sizeL < 8 || (long) p + sizeL > total) break;
            int end = p + (int) sizeL;
            if (p == globalStart) {
                out.write(pathRes.chunk, 0, pathRes.chunk.length);
            } else if (p == pkgStart) {
                out.write(newPkgBytes, 0, newPkgBytes.length);
            } else {
                out.write(arsc, p, end - p);
            }
            p = end;
        }
        byte[] resultBytes = out.toByteArray();
        putLe32(resultBytes, 4, resultBytes.length);
        int resId = (0x7f << 24) | ((typeId & 0xff) << 16) | (finalEntryIdx & 0xffff);
        return new InjectResult(resultBytes, resId);
    }

    private static void putLe16(byte[] dst, int off, int v) {
        dst[off] = (byte) (v & 0xff);
        dst[off + 1] = (byte) ((v >>> 8) & 0xff);
    }

    private static void putLe32(byte[] dst, int off, int v) {
        dst[off] = (byte) (v & 0xff);
        dst[off + 1] = (byte) ((v >>> 8) & 0xff);
        dst[off + 2] = (byte) ((v >>> 16) & 0xff);
        dst[off + 3] = (byte) ((v >>> 24) & 0xff);
    }

    private static void writeLe16(ByteArrayOutputStream o, int v) {
        o.write(v & 0xff);
        o.write((v >>> 8) & 0xff);
    }

    private static void writeLe32(ByteArrayOutputStream o, int v) {
        o.write(v & 0xff);
        o.write((v >>> 8) & 0xff);
        o.write((v >>> 16) & 0xff);
        o.write((v >>> 24) & 0xff);
    }

    private static PoolResult findOrAppendPoolString(byte[] chunk, String value) {
        if (chunk == null || chunk.length < 28 || value == null) return null;
        ByteBuffer cb = ByteBuffer.wrap(chunk).order(ByteOrder.LITTLE_ENDIAN);
        if ((cb.getShort(0) & 0xffff) != 0x0001) return null;
        int hdrSize = cb.getShort(2) & 0xffff;
        if (hdrSize < 28 || hdrSize > chunk.length) return null;
        int count = cb.getInt(8);
        int styleCount = cb.getInt(12);
        int flags = cb.getInt(16);
        long stringsStartL = cb.getInt(20) & 0xffffffffL;
        long stylesStartL = cb.getInt(24) & 0xffffffffL;
        if (count < 0 || styleCount < 0) return null;
        if ((long) hdrSize + (long) count * 4L + (long) styleCount * 4L > chunk.length) return null;

        for (int i = 0; i < count; i++) {
            String s = string(cb, 0, i);
            if (value.equals(s)) return new PoolResult(chunk, i);
        }

        boolean utf8 = (flags & 0x100) != 0;
        if (utf8 && (value.length() > 0x7fff || value.getBytes(StandardCharsets.UTF_8).length > 0x7fff)) {
            return null;
        }
        byte[] encoded = utf8 ? Axml.poolEntry(value) : Axml.poolEntryUtf16(value);

        boolean hasStyles = styleCount > 0 && stylesStartL > 0 && stylesStartL <= chunk.length;
        int strBlockStart;
        int strBlockEnd;
        if (count > 0) {
            if (stringsStartL < (long) hdrSize + (long) count * 4L || stringsStartL > chunk.length) return null;
            strBlockStart = (int) stringsStartL;
            strBlockEnd = hasStyles ? (int) stylesStartL : chunk.length;
            if (strBlockEnd < strBlockStart) return null;
        } else {
            strBlockStart = hdrSize;
            strBlockEnd = hdrSize;
        }
        int oldStrBlockLen = strBlockEnd - strBlockStart;
        int styleDataStart = hasStyles ? (int) stylesStartL : chunk.length;
        int styleDataLen = hasStyles ? (chunk.length - styleDataStart) : 0;

        int newStringsStart = hdrSize + (count + 1) * 4 + styleCount * 4;
        int newStrBlockLen = oldStrBlockLen + encoded.length;
        int newStylesStart = 0;
        int newSize;
        if (hasStyles) {
            int paddedStrLen = (newStrBlockLen + 3) & ~3;
            newStylesStart = newStringsStart + paddedStrLen;
            newSize = (newStylesStart + styleDataLen + 3) & ~3;
        } else {
            newSize = (newStringsStart + newStrBlockLen + 3) & ~3;
        }

        ByteArrayOutputStream o = new ByteArrayOutputStream(newSize);
        byte[] hdr = Arrays.copyOf(chunk, hdrSize);
        putLe32(hdr, 4, newSize);
        putLe32(hdr, 8, count + 1);
        putLe32(hdr, 16, flags & ~1);
        putLe32(hdr, 20, newStringsStart);
        putLe32(hdr, 24, newStylesStart);
        o.write(hdr, 0, hdr.length);
        o.write(chunk, hdrSize, count * 4);
        writeLe32(o, oldStrBlockLen);
        if (styleCount > 0) {
            o.write(chunk, hdrSize + count * 4, styleCount * 4);
        }
        while (o.size() < newStringsStart) o.write(0);
        if (oldStrBlockLen > 0) o.write(chunk, strBlockStart, oldStrBlockLen);
        o.write(encoded, 0, encoded.length);
        if (hasStyles) {
            while (o.size() < newStylesStart) o.write(0);
            o.write(chunk, styleDataStart, styleDataLen);
        }
        while (o.size() < newSize) o.write(0);
        return new PoolResult(o.toByteArray(), count);
    }

    private static boolean isDefaultConfig(ByteBuffer cb, int chunkLen) {
        if (chunkLen < 24) return false;
        int configSize = cb.getInt(20);
        if (configSize < 4 || 20L + configSize > chunkLen) return false;
        for (int i = 24; i < 20 + configSize; i++) {
            if (cb.get(i) != 0) return false;
        }
        return true;
    }

    private static int maxEntryBoundForTypeChunk(ByteBuffer cb, int chunkLen) {
        int flags = cb.get(9) & 0xff;
        int count = cb.getInt(12);
        if (count <= 0) return 0;
        if ((flags & 0x01) != 0) {
            int configSize = cb.getInt(20);
            int offsets = 20 + configSize;
            int max = 0;
            for (int i = 0; i < count && (long) offsets + (long) i * 4L + 4 <= chunkLen; i++) {
                int idx = cb.getShort(offsets + i * 4) & 0xffff;
                if (idx + 1 > max) max = idx + 1;
            }
            return max;
        }
        return count;
    }

    private static int findExistingXmlEntry(List<byte[]> subChunks, int typeId, int keyStrIdx, boolean defaultOnly) {
        for (byte[] sc : subChunks) {
            if (sc.length < 24) continue;
            ByteBuffer cb = ByteBuffer.wrap(sc).order(ByteOrder.LITTLE_ENDIAN);
            if ((cb.getShort(0) & 0xffff) != 0x0201 || (cb.get(8) & 0xff) != typeId) continue;
            if (defaultOnly && !isDefaultConfig(cb, sc.length)) continue;
            int bound = maxEntryBoundForTypeChunk(cb, sc.length);
            long entriesStartL = cb.getInt(16) & 0xffffffffL;
            for (int idx = 0; idx < bound; idx++) {
                long off = entryOffset(cb, 0, idx, sc.length);
                if (off < 0) continue;
                long eL = entriesStartL + off;
                if (eL < entriesStartL || eL + 16 > sc.length) continue;
                int e = (int) eL;
                int entrySize = cb.getShort(e) & 0xffff;
                int entryFlags = cb.getShort(e + 2) & 0xffff;
                if (entrySize < 8 || (entryFlags & 0x05) != 0) continue;
                if (cb.getInt(e + 4) != keyStrIdx) continue;
                long vL = eL + entrySize;
                if (vL + 8 > sc.length) continue;
                int v = (int) vL;
                if ((cb.get(v + 3) & 0xff) == 0x03) return idx;
            }
        }
        return -1;
    }

    private static void updateXmlEntryPath(List<byte[]> subChunks, int typeId, int entryIdx, int keyStrIdx, int pathStrIdx) {
        for (byte[] sc : subChunks) {
            if (sc.length < 24) continue;
            ByteBuffer cb = ByteBuffer.wrap(sc).order(ByteOrder.LITTLE_ENDIAN);
            if ((cb.getShort(0) & 0xffff) != 0x0201 || (cb.get(8) & 0xff) != typeId) continue;
            long off = entryOffset(cb, 0, entryIdx, sc.length);
            if (off < 0) continue;
            long entriesStartL = cb.getInt(16) & 0xffffffffL;
            long eL = entriesStartL + off;
            if (eL < entriesStartL || eL + 16 > sc.length) continue;
            int e = (int) eL;
            int entrySize = cb.getShort(e) & 0xffff;
            int entryFlags = cb.getShort(e + 2) & 0xffff;
            if (entrySize < 8 || (entryFlags & 0x05) != 0) continue;
            if (cb.getInt(e + 4) != keyStrIdx) continue;
            long vL = eL + entrySize;
            if (vL + 8 > sc.length) continue;
            int v = (int) vL;
            if ((cb.get(v + 3) & 0xff) == 0x03) {
                putLe32(sc, v + 4, pathStrIdx);
            }
        }
    }

    private static int entryTotalSize(ByteBuffer cb, int e, int chunkLen) {
        if (e + 8 > chunkLen) return -1;
        int entrySize = cb.getShort(e) & 0xffff;
        int entryFlags = cb.getShort(e + 2) & 0xffff;
        if (entrySize < 8 || (long) e + entrySize > chunkLen) return -1;
        if ((entryFlags & 0x01) != 0) {
            if (entrySize < 16 || e + 16 > chunkLen) return -1;
            long mapCount = cb.getInt(e + 12) & 0xffffffffL;
            long total = (long) entrySize + mapCount * 12L;
            return (long) e + total <= chunkLen ? (int) total : -1;
        }
        if ((long) e + entrySize + 8 > chunkLen) return -1;
        int valSize = cb.getShort(e + entrySize) & 0xffff;
        if (valSize < 8) valSize = 8;
        return (long) e + entrySize + valSize <= chunkLen ? (entrySize + valSize) : -1;
    }

    private static byte[] buildTypeSpecChunk(int typeId, int entryCount) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(16 + entryCount * 4);
        writeLe16(o, 0x0202);
        writeLe16(o, 16);
        writeLe32(o, 16 + entryCount * 4);
        o.write(typeId & 0xff);
        o.write(0);
        writeLe16(o, 0);
        writeLe32(o, entryCount);
        for (int i = 0; i < entryCount; i++) writeLe32(o, 0);
        return o.toByteArray();
    }

    private static byte[] extendTypeSpecChunk(byte[] oldSpec, int newEntryCount) {
        if (oldSpec == null || oldSpec.length < 16) return null;
        ByteBuffer cb = ByteBuffer.wrap(oldSpec).order(ByteOrder.LITTLE_ENDIAN);
        int hdrSize = cb.getShort(2) & 0xffff;
        int oldCount = cb.getInt(12);
        if (hdrSize < 16 || oldCount < 0 || hdrSize + oldCount * 4 > oldSpec.length) return null;
        if (newEntryCount < oldCount) return null;
        int newSize = hdrSize + newEntryCount * 4;
        ByteArrayOutputStream o = new ByteArrayOutputStream(newSize);
        byte[] hdr = Arrays.copyOf(oldSpec, hdrSize);
        putLe32(hdr, 4, newSize);
        putLe32(hdr, 12, newEntryCount);
        o.write(hdr, 0, hdr.length);
        o.write(oldSpec, hdrSize, oldCount * 4);
        for (int i = oldCount; i < newEntryCount; i++) writeLe32(o, 0);
        return o.toByteArray();
    }

    private static byte[] buildEmptyDefaultTypeChunk(int typeId, int entryCount, int putIdx, int keyStrIdx, int pathStrIdx) {
        int hdrSize = 84;
        int entriesStart = hdrSize + entryCount * 4;
        int totalSize = entriesStart + 16;
        ByteArrayOutputStream o = new ByteArrayOutputStream(totalSize);
        writeLe16(o, 0x0201);
        writeLe16(o, hdrSize);
        writeLe32(o, totalSize);
        o.write(typeId & 0xff);
        o.write(0);
        writeLe16(o, 0);
        writeLe32(o, entryCount);
        writeLe32(o, entriesStart);
        writeLe32(o, 64);
        for (int i = 0; i < 60; i++) o.write(0);
        for (int i = 0; i < entryCount; i++) writeLe32(o, i == putIdx ? 0 : -1);
        writeLe16(o, 8);
        writeLe16(o, 0);
        writeLe32(o, keyStrIdx);
        writeLe16(o, 8);
        o.write(0);
        o.write(0x03);
        writeLe32(o, pathStrIdx);
        return o.toByteArray();
    }

    private static byte[] rebuildTypeChunkStandard(byte[] oldChunk, int newEntryCount,
                                                     int putIdx, int keyStrIdx, int pathStrIdx) {
        if (oldChunk == null || oldChunk.length < 24) return null;
        ByteBuffer cb = ByteBuffer.wrap(oldChunk).order(ByteOrder.LITTLE_ENDIAN);
        int hdrSize = cb.getShort(2) & 0xffff;
        if (hdrSize < 24 || hdrSize > oldChunk.length) return null;
        long oldEntriesStartL = cb.getInt(16) & 0xffffffffL;
        if (oldEntriesStartL < hdrSize || oldEntriesStartL > oldChunk.length) return null;
        int oldBound = maxEntryBoundForTypeChunk(cb, oldChunk.length);
        if (newEntryCount < oldBound) return null;

        int[] newOffsets = new int[newEntryCount];
        Arrays.fill(newOffsets, -1);
        ByteArrayOutputStream entries = new ByteArrayOutputStream();
        for (int i = 0; i < oldBound; i++) {
            long off = entryOffset(cb, 0, i, oldChunk.length);
            if (off < 0) continue;
            long eL = oldEntriesStartL + off;
            if (eL < oldEntriesStartL || eL >= oldChunk.length) return null;
            int e = (int) eL;
            int sz = entryTotalSize(cb, e, oldChunk.length);
            if (sz <= 0) return null;
            newOffsets[i] = entries.size();
            entries.write(oldChunk, e, sz);
        }
        if (putIdx >= 0 && putIdx < newEntryCount) {
            newOffsets[putIdx] = entries.size();
            writeLe16(entries, 8);
            writeLe16(entries, 0);
            writeLe32(entries, keyStrIdx);
            writeLe16(entries, 8);
            entries.write(0);
            entries.write(0x03);
            writeLe32(entries, pathStrIdx);
        }
        int newEntriesStart = hdrSize + newEntryCount * 4;
        int newSize = (newEntriesStart + entries.size() + 3) & ~3;
        ByteArrayOutputStream o = new ByteArrayOutputStream(newSize);
        byte[] hdr = Arrays.copyOf(oldChunk, hdrSize);
        hdr[9] = 0;
        putLe32(hdr, 4, newSize);
        putLe32(hdr, 12, newEntryCount);
        putLe32(hdr, 16, newEntriesStart);
        o.write(hdr, 0, hdr.length);
        for (int off : newOffsets) writeLe32(o, off);
        byte[] eb = entries.toByteArray();
        o.write(eb, 0, eb.length);
        while (o.size() < newSize) o.write(0);
        return o.toByteArray();
    }

    private static byte[] extendNonDefaultTypeChunk(byte[] oldChunk, int newEntryCount) {
        if (oldChunk == null || oldChunk.length < 24) return null;
        ByteBuffer cb = ByteBuffer.wrap(oldChunk).order(ByteOrder.LITTLE_ENDIAN);
        int flags = cb.get(9) & 0xff;
        if ((flags & 0x02) != 0) {
            return rebuildTypeChunkStandard(oldChunk, newEntryCount, -1, 0, 0);
        }
        int hdrSize = cb.getShort(2) & 0xffff;
        int oldCount = cb.getInt(12);
        long oldEntriesStartL = cb.getInt(16) & 0xffffffffL;
        if (hdrSize < 24 || oldCount < 0 || oldEntriesStartL < (long) hdrSize + (long) oldCount * 4L
                || oldEntriesStartL > oldChunk.length) {
            return null;
        }
        if (newEntryCount <= oldCount) return oldChunk;
        int delta = (newEntryCount - oldCount) * 4;
        int newEntriesStart = (int) oldEntriesStartL + delta;
        int entriesLen = oldChunk.length - (int) oldEntriesStartL;
        int newSize = (newEntriesStart + entriesLen + 3) & ~3;
        ByteArrayOutputStream o = new ByteArrayOutputStream(newSize);
        byte[] hdr = Arrays.copyOf(oldChunk, hdrSize);
        putLe32(hdr, 4, newSize);
        putLe32(hdr, 12, newEntryCount);
        putLe32(hdr, 16, newEntriesStart);
        o.write(hdr, 0, hdr.length);
        o.write(oldChunk, hdrSize, oldCount * 4);
        for (int i = oldCount; i < newEntryCount; i++) writeLe32(o, -1);
        while (o.size() < newEntriesStart) o.write(0);
        if (entriesLen > 0) o.write(oldChunk, (int) oldEntriesStartL, entriesLen);
        while (o.size() < newSize) o.write(0);
        return o.toByteArray();
    }
}
