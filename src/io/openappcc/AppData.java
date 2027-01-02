package io.openappcc;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Normalizes and rebases open .zip app-data archives (shared_prefs, databases, files, no_backup, app_*).
 */
public final class AppData {
    public static final String META_NAME = "__openappcc_meta.properties";
    public static final String SEED_ASSET = "openappcc_seed.zip";
    public static final String SEED_MARKER = ".openappcc_seeded";
    public static final String UNSUPPORTED_MSG =
            "Unsupported or encrypted archive. Export plain .zip (e.g. via FTP/file backup or openappcc Export Data).";
    public static final String EMPTY_ARCHIVE_MSG =
            "Archive is empty (no restorable app-data files found).";
    public static final String CORRUPT_ARCHIVE_MSG =
            "Archive is corrupt or unreadable (invalid zip structure).";
    static final int MAX_ARCHIVE_ENTRIES = 50_000;
    static final long MAX_XML_ENTRY_BYTES = 16L * 1024L * 1024L;
    static final long MAX_TOTAL_UNCOMPRESSED_BYTES = 512L * 1024L * 1024L;

    private AppData() {
    }

    static boolean hasZipMagic(File file) throws IOException {
        if (file == null || !file.isFile() || file.length() < 4) return false;
        byte[] hdr = new byte[4];
        try (FileInputStream fis = new FileInputStream(file)) {
            if (fis.read(hdr) != 4) return false;
        }
        return hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 0x03 && hdr[3] == 0x04;
    }

    static boolean isEmptyZipMagic(File file) throws IOException {
        if (file == null || !file.isFile() || file.length() < 4) return false;
        byte[] hdr = new byte[4];
        try (FileInputStream fis = new FileInputStream(file)) {
            if (fis.read(hdr) != 4) return false;
        }
        return hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 0x05 && hdr[3] == 0x06;
    }

    private static int le16(byte[] b, int p) {
        return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8);
    }

    private static long le32(byte[] b, int p) {
        return (b[p] & 0xffL) | ((b[p + 1] & 0xffL) << 8)
                | ((b[p + 2] & 0xffL) << 16) | ((b[p + 3] & 0xffL) << 24);
    }

    static Set<String> findSymlinkEntries(File zipFile) {
        Set<String> links = new LinkedHashSet<>();
        if (zipFile == null || !zipFile.isFile()) return links;
        try (RandomAccessFile raf = new RandomAccessFile(zipFile, "r")) {
            long len = raf.length();
            if (len < 22) return links;
            int tailLen = (int) Math.min(len, 65557L);
            byte[] tail = new byte[tailLen];
            raf.seek(len - tailLen);
            raf.readFully(tail);
            long cdOff = -1, cdSize = -1;
            for (int i = tailLen - 22; i >= 0; i--) {
                if (tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
                    int commentLen = le16(tail, i + 20);
                    if (i + 22 + commentLen != tailLen) continue;
                    cdSize = le32(tail, i + 12);
                    cdOff = le32(tail, i + 16);
                    break;
                }
            }
            if (cdOff == 0xffffffffL) {
                throw new IllegalArgumentException("ZIP64 archives are not supported");
            }
            if (cdOff < 0 || cdSize < 0 || cdOff + cdSize > len) return links;
            long pos = cdOff, end = cdOff + cdSize;
            byte[] hdr = new byte[46];
            while (pos + 46 <= end) {
                raf.seek(pos);
                raf.readFully(hdr);
                if (le32(hdr, 0) != 0x02014b50L) break;
                int verMadeBy = le16(hdr, 4);
                int nameLen = le16(hdr, 28);
                int extraLen = le16(hdr, 30);
                int commentLen = le16(hdr, 32);
                long extAttr = le32(hdr, 38);
                long next = pos + 46L + nameLen + extraLen + commentLen;
                if (next > end) break;
                int unixMode = (int) ((extAttr >>> 16) & 0xffff);
                boolean isUnix = ((verMadeBy >>> 8) & 0xff) == 3;
                if (isUnix && (unixMode & 0xf000) == 0xa000) {
                    byte[] nameBytes = new byte[nameLen];
                    raf.readFully(nameBytes);
                    links.add(new String(nameBytes, StandardCharsets.UTF_8));
                }
                pos = next;
            }
        } catch (IOException ex) {
            System.err.println("openappcc: symlink scan failed for " + zipFile.getName() + ": " + ex.getMessage());
        }
        return links;
    }

    static String sanitizeEntryPath(String raw) {
        if (raw == null || raw.isEmpty()) throw new IllegalArgumentException("Empty archive entry path");
        if (raw.indexOf('\0') >= 0) throw new IllegalArgumentException("Unsafe NUL byte in archive path: " + raw);
        String norm = raw.replace('\\', '/');
        if (norm.startsWith("/") || (norm.length() >= 2 && norm.charAt(1) == ':')) {
            throw new IllegalArgumentException("Unsafe absolute path in archive: " + raw);
        }
        String[] parts = norm.split("/");
        StringBuilder sb = new StringBuilder(norm.length());
        for (String p : parts) {
            if (p.isEmpty() || ".".equals(p)) continue;
            if ("..".equals(p)) throw new IllegalArgumentException("Unsafe path traversal in archive: " + raw);
            if (sb.length() > 0) sb.append('/');
            sb.append(p);
        }
        return sb.toString();
    }

    private static final Pattern PKG_NAME_PAT = Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$");

    static boolean isKnownRootPrefixSeg(String seg) {
        return "shared_prefs".equals(seg) || "databases".equals(seg) || "files".equals(seg)
                || "no_backup".equals(seg) || "datastore".equals(seg) || "mmkv".equals(seg)
                || "__de".equals(seg) || "__ext".equals(seg) || "__media".equals(seg)
                || isExcludedTop(seg) || seg.startsWith("app_");
    }

    static boolean isExcludedTop(String seg) {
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

    /** Returns {detectedPkgOrNull, normalizedRelPathOrNull}. */
    static String[] stripDataPrefix(String cleanPath) {
        String[] parts = cleanPath.split("/");
        if (parts.length == 0 || cleanPath.isEmpty()) return new String[]{null, null};
        String p0 = parts[0];

        // Already canonical multi-root prefixes (__ext/, __de/, __media/).
        if ("__ext".equals(p0) || "__de".equals(p0) || "__media".equals(p0)) {
            if (parts.length < 2) return new String[]{null, null};
            if (isExcludedTop(parts[1])) return new String[]{null, null};
            return new String[]{null, cleanPath};
        }

        // External storage layouts: [.../]Android/{data,media,obb}/<pkg>/<rest>.
        for (int i = 0; i + 2 < parts.length; i++) {
            if ("Android".equals(parts[i])
                    && ("data".equals(parts[i + 1]) || "media".equals(parts[i + 1]) || "obb".equals(parts[i + 1]))) {
                String detectedPkg = parts[i + 2];
                if ("obb".equals(parts[i + 1])) return new String[]{detectedPkg, null};
                String mount = "data".equals(parts[i + 1]) ? "__ext" : "__media";
                if (i + 3 >= parts.length) return new String[]{detectedPkg, null};
                if (isExcludedTop(parts[i + 3])) return new String[]{detectedPkg, null};
                return new String[]{detectedPkg, mount + "/" + joinFrom(parts, i + 3)};
            }
        }

        // Device-protected internal storage: data/user_de/<userId>/<pkg>/<rest>.
        if (parts.length >= 4 && "data".equals(p0) && "user_de".equals(parts[1]) && parts[2].matches("\\d+")) {
            String detectedPkg = parts[3];
            if (parts.length == 4 || isExcludedTop(parts[4])) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, "__de/" + joinFrom(parts, 4)};
        }

        // Internal storage: data/data/<pkg>/<rest>.
        if (parts.length >= 3 && "data".equals(p0) && "data".equals(parts[1])) {
            String detectedPkg = parts[2];
            if (parts.length == 3 || isExcludedTop(parts[3])) return new String[]{detectedPkg, null};
            String relStr = joinFrom(parts, 3);
            if (relStr.equals("no_backup/" + SEED_MARKER)) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, relStr};
        }

        // Internal storage: data/user/<userId>/<pkg>/<rest>.
        if (parts.length >= 4 && "data".equals(p0) && "user".equals(parts[1]) && parts[2].matches("\\d+")) {
            String detectedPkg = parts[3];
            if (parts.length == 4 || isExcludedTop(parts[4])) return new String[]{detectedPkg, null};
            String relStr = joinFrom(parts, 4);
            if (relStr.equals("no_backup/" + SEED_MARKER)) return new String[]{detectedPkg, null};
            return new String[]{detectedPkg, relStr};
        }

        // Package-prefixed archive: <pkg>/<knownSubdir>/...
        if (parts.length >= 2 && PKG_NAME_PAT.matcher(p0).matches() && isKnownRootPrefixSeg(parts[1])) {
            if (isExcludedTop(parts[1])) return new String[]{p0, null};
            String relStr = joinFrom(parts, 1);
            if (relStr.equals("no_backup/" + SEED_MARKER)) return new String[]{p0, null};
            return new String[]{p0, relStr};
        }

        // Flat internal layout (preserve all non-excluded dirs & files, including datastore/, mmkv/, etc.).
        if (isExcludedTop(p0)) return new String[]{null, null};
        if (cleanPath.equals("no_backup/" + SEED_MARKER)) return new String[]{null, null};
        return new String[]{null, cleanPath};
    }

    private static boolean matchesQueried(String text, int start, Set<String> queriedPackages) {
        if (queriedPackages == null || queriedPackages.isEmpty()) return false;
        for (String qp : queriedPackages) {
            if (text.startsWith(qp, start)) {
                int after = start + qp.length();
                if (after == text.length()) return true;
                char ch = text.charAt(after);
                if (ch == '.' || ch == '_' || ch == ':' || ch == '/' || ch == '"' || ch == '\'' || ch == '<' || ch == '>' || Character.isWhitespace(ch)) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean isSharedPrefXml(String relPath) {
        String low = relPath.toLowerCase(Locale.US);
        return (relPath.startsWith("shared_prefs/") || relPath.startsWith("__de/shared_prefs/"))
                && low.endsWith(".xml");
    }

    static String rebaseSharedPrefName(String relPath, List<String> srcPkgs, String dstPkg) {
        if (!isSharedPrefXml(relPath)) return relPath;
        String dirPrefix = relPath.startsWith("__de/shared_prefs/") ? "__de/shared_prefs/" : "shared_prefs/";
        String file = relPath.substring(dirPrefix.length());
        for (String src : srcPkgs) {
            if (file.startsWith(src + "_")) {
                return dirPrefix + dstPkg + file.substring(src.length());
            }
            if (file.equals(src + ".xml")) {
                return dirPrefix + dstPkg + ".xml";
            }
        }
        return relPath;
    }

    static String rebaseSharedPrefText(String text, List<String> srcPkgs, String dstPkg, Set<String> queriedPackages) {
        String cur = text;
        for (String src : srcPkgs) {
            Pattern pat = Pattern.compile("(?<![A-Za-z0-9_])" + Pattern.quote(src) + "(?=[._:/\"'<>\\s;]|$)");
            Matcher m = pat.matcher(cur);
            StringBuffer sb = new StringBuffer(cur.length());
            boolean changed = false;
            while (m.find()) {
                if (matchesQueried(cur, m.start(), queriedPackages)) {
                    m.appendReplacement(sb, Matcher.quoteReplacement(m.group()));
                } else {
                    m.appendReplacement(sb, Matcher.quoteReplacement(dstPkg));
                    changed = true;
                }
            }
            if (changed) {
                m.appendTail(sb);
                cur = sb.toString();
            }
        }
        return cur;
    }

    private static byte[] readAllLimited(InputStream in, long maxBytes, String label) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        long total = 0L;
        int r;
        while ((r = in.read(buf)) > 0) {
            total += r;
            if (total > maxBytes) {
                throw new IllegalArgumentException("Archive entry exceeds size limit (" + maxBytes + " bytes): " + label);
            }
            out.write(buf, 0, r);
        }
        return out.toByteArray();
    }

    public static byte[] normalizeZipBytes(File srcZipFile, String origPkg, String dstPkg,
                                           Set<String> queriedPackages) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        normalizeZip(srcZipFile, bos, origPkg, dstPkg, queriedPackages);
        return bos.toByteArray();
    }

    public static int normalizeZip(File srcZipFile, File dstZipFile, String origPkg, String dstPkg,
                                   Set<String> queriedPackages) throws IOException {
        if (dstZipFile.getParentFile() != null) dstZipFile.getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(dstZipFile)) {
            return normalizeZip(srcZipFile, fos, origPkg, dstPkg, queriedPackages);
        }
    }

    static boolean isSqliteSidecar(String relPath) {
        if (relPath == null) return false;
        boolean inDbDir = relPath.startsWith("databases/") || relPath.startsWith("__de/databases/");
        return inDbDir && (relPath.endsWith("-wal") || relPath.endsWith("-shm"));
    }

    public static int normalizeZip(File srcZipFile, java.io.OutputStream outStream, String origPkg, String dstPkg,
                                   Set<String> queriedPackages) throws IOException {
        if (srcZipFile == null || !srcZipFile.isFile()) {
            throw new IllegalArgumentException(CORRUPT_ARCHIVE_MSG);
        }
        if (srcZipFile.length() == 0 || isEmptyZipMagic(srcZipFile)) {
            throw new IllegalArgumentException(EMPTY_ARCHIVE_MSG);
        }
        if (!hasZipMagic(srcZipFile)) {
            throw new IllegalArgumentException(UNSUPPORTED_MSG);
        }
        Set<String> symlinks = findSymlinkEntries(srcZipFile);
        try (ZipFile zip = new ZipFile(srcZipFile)) {
            String metaPkg = null;
            String metaOrig = null;
            List<ZipEntry> dataEntries = new ArrayList<>();
            Map<ZipEntry, String> relByEntry = new LinkedHashMap<>();
            Set<String> allRelPaths = new LinkedHashSet<>();
            String detectedPkg = null;
            int skippedObb = 0;
            int entryCount = 0;

            Enumeration<? extends ZipEntry> it = zip.entries();
            while (it.hasMoreElements()) {
                if (++entryCount > MAX_ARCHIVE_ENTRIES) {
                    throw new IllegalArgumentException("Archive has too many entries (limit " + MAX_ARCHIVE_ENTRIES + ").");
                }
                ZipEntry e = it.nextElement();
                String rawName = e.getName();
                String clean = sanitizeEntryPath(rawName);
                if (e.isDirectory() || clean.isEmpty()) continue;
                if (symlinks.contains(rawName) || symlinks.contains(clean)) continue;
                if (META_NAME.equals(clean)) {
                    try (InputStream in = zip.getInputStream(e)) {
                        String props = new String(readAllLimited(in, MAX_XML_ENTRY_BYTES, META_NAME), StandardCharsets.UTF_8);
                        for (String line : props.split("\\r?\\n")) {
                            if (line.startsWith("package=")) metaPkg = line.substring(8).trim();
                            else if (line.startsWith("original=")) metaOrig = line.substring(9).trim();
                        }
                    }
                    continue;
                }
                String[] stripped = stripDataPrefix(clean);
                if (stripped[0] != null && detectedPkg == null && !stripped[0].isEmpty()) {
                    detectedPkg = stripped[0];
                }
                if (stripped[1] != null) {
                    dataEntries.add(e);
                    relByEntry.put(e, stripped[1]);
                    allRelPaths.add(stripped[1]);
                } else if (clean.startsWith("Android/obb/") || clean.contains("/Android/obb/")) {
                    skippedObb++;
                }
            }
            if (skippedObb > 0) {
                System.err.println("openappcc: skipped " + skippedObb + " Android/obb/ archive entry(s)");
            }

            if (dataEntries.isEmpty()) {
                throw new IllegalArgumentException(EMPTY_ARCHIVE_MSG);
            }

            Set<String> srcSet = new LinkedHashSet<>();
            for (String cand : new String[]{detectedPkg, metaPkg, metaOrig, origPkg}) {
                if (cand != null && !cand.isEmpty() && !cand.equals(dstPkg)
                        && (queriedPackages == null || !queriedPackages.contains(cand))) {
                    srcSet.add(cand);
                }
            }
            List<String> srcPkgs = new ArrayList<>(srcSet);
            srcPkgs.sort(Comparator.comparingInt(String::length).reversed());

            int written = 0;
            long totalUncompressed = 0L;
            Set<String> emitted = new LinkedHashSet<>();
            byte[] buf = new byte[65536];
            try (ZipOutputStream zos = new ZipOutputStream(outStream)) {
                for (ZipEntry e : dataEntries) {
                    String rel = relByEntry.get(e);
                    if (isSqliteSidecar(rel)) {
                        String parentDb = rel.substring(0, rel.length() - 4);
                        if (!allRelPaths.contains(parentDb)) continue;
                    }
                    String outRel = rebaseSharedPrefName(rel, srcPkgs, dstPkg);
                    if (!emitted.add(outRel)) continue;
                    zos.putNextEntry(new ZipEntry(outRel));
                    if (!srcPkgs.isEmpty() && isSharedPrefXml(outRel)) {
                        byte[] raw;
                        try (InputStream in = zip.getInputStream(e)) {
                            raw = readAllLimited(in, MAX_XML_ENTRY_BYTES, outRel);
                        } catch (ZipException ex) {
                            throw new IllegalArgumentException(CORRUPT_ARCHIVE_MSG + " (" + outRel + ")", ex);
                        }
                        byte[] rebasedBytes = rebaseSharedPrefText(new String(raw, StandardCharsets.UTF_8), srcPkgs, dstPkg, queriedPackages)
                                .getBytes(StandardCharsets.UTF_8);
                        if (rebasedBytes.length > MAX_TOTAL_UNCOMPRESSED_BYTES - totalUncompressed) {
                            throw new IllegalArgumentException("Archive exceeds max uncompressed size (" + MAX_TOTAL_UNCOMPRESSED_BYTES + " bytes).");
                        }
                        totalUncompressed += rebasedBytes.length;
                        zos.write(rebasedBytes);
                    } else {
                        try (InputStream in = zip.getInputStream(e)) {
                            int r;
                            while ((r = in.read(buf)) > 0) {
                                if (r > MAX_TOTAL_UNCOMPRESSED_BYTES - totalUncompressed) {
                                    throw new IllegalArgumentException("Archive exceeds max uncompressed size (" + MAX_TOTAL_UNCOMPRESSED_BYTES + " bytes).");
                                }
                                totalUncompressed += r;
                                zos.write(buf, 0, r);
                            }
                        } catch (ZipException ex) {
                            throw new IllegalArgumentException(CORRUPT_ARCHIVE_MSG + " (" + outRel + ")", ex);
                        }
                    }
                    zos.closeEntry();
                    written++;
                }
                if (written == 0) {
                    throw new IllegalArgumentException(EMPTY_ARCHIVE_MSG);
                }
                String effectiveOrig = (origPkg != null && !origPkg.isEmpty())
                        ? origPkg : (metaOrig != null ? metaOrig : (dstPkg != null ? dstPkg : ""));
                String metaText = "package=" + (dstPkg != null ? dstPkg : "") + "\noriginal=" + effectiveOrig + "\n";
                zos.putNextEntry(new ZipEntry(META_NAME));
                zos.write(metaText.getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
            return written;
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (ZipException ex) {
            throw new IllegalArgumentException(CORRUPT_ARCHIVE_MSG, ex);
        } catch (IOException ex) {
            throw new IllegalArgumentException(CORRUPT_ARCHIVE_MSG, ex);
        }
    }
}
