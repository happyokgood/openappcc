package io.openappcc;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ColorMatrix;
import android.graphics.ColorMatrixColorFilter;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffColorFilter;
import android.graphics.Typeface;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.Drawable;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserFactory;

/**
 * Per-clone icon palette tinting, circular index badge, and live preview helper.
 */
public final class Icon {
    public static final int DEFAULT_BADGE_SCALE = 85;

    public static final int[] PALETTE = {
            0xFF2E7D32, // 1 green
            0xFFC62828, // 2 red
            0xFF1565C0, // 3 blue
            0xFFEF6C00, // 4 orange
            0xFF6A1B9A, // 5 purple
            0xFF00838F, // 6 teal
            0xFFAD1457, // 7 pink
            0xFF4E342E, // 8 brown
            0xFF283593, // 9 indigo
            0xFF9E9D24, // 10 lime
            0xFF00897B, // 11 green-teal
            0xFFD84315, // 12 deep orange
    };

    private Icon() {
    }

    public static int color(int number) {
        if (number <= 0) number = 1;
        if (number <= PALETTE.length) return PALETTE[number - 1];
        int base = PALETTE[(number - 1) % PALETTE.length];
        float[] hsv = new float[3];
        Color.colorToHSV(base, hsv);
        hsv[0] = (hsv[0] + (number * 47)) % 360f;
        hsv[1] = Math.min(1f, hsv[1] + 0.05f);
        return Color.HSVToColor(hsv);
    }

    public static boolean isRaster(String name) {
        String n = name.toLowerCase(Locale.US);
        if (n.endsWith(".9.png")) return false;
        return n.endsWith(".png") || n.endsWith(".webp");
    }

    public static Bitmap render(Bitmap src, int number, int strength, boolean badge, boolean safe) {
        return render(src, number, strength, badge, safe, true, false, 0, null);
    }

    public static Bitmap render(Bitmap src, int number, int strength, boolean badge, boolean safe,
                                boolean tint, boolean flipX, int rotateDeg, String badgeText) {
        return render(src, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, true);
    }

    public static Bitmap render(Bitmap src, int number, int strength, boolean badge, boolean safe,
                                boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor) {
        return render(src, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, multiColor, DEFAULT_BADGE_SCALE);
    }

    public static Bitmap render(Bitmap src, int number, int strength, boolean badge, boolean safe,
                                boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                                int badgeScale) {
        return render(src, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, multiColor, badgeScale, 0);
    }

    public static Bitmap render(Bitmap src, int number, int strength, boolean badge, boolean safe,
                                boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                                int badgeScale, int iconPadding) {
        return render(src, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, multiColor,
                badgeScale, iconPadding, 100, false, false);
    }

    public static Bitmap render(Bitmap src, int number, int strength, boolean badge, boolean safe,
                                boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                                int badgeScale, int iconPadding,
                                int saturation, boolean invertColors, boolean flipVertical) {
        if (src == null || src.isRecycled()) return null;
        int w = Math.max(1, src.getWidth());
        int h = Math.max(1, src.getHeight());
        int color = color(multiColor ? number : 1);
        Bitmap out = null;
        try {
            out = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            Canvas canvas = new Canvas(out);
            Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);

            Matrix m = new Matrix();
            int pad = Math.max(0, Math.min(25, iconPadding));
            if (pad > 0) {
                float sc = (100 - pad) / 100f;
                m.postScale(sc, sc, w / 2f, h / 2f);
            }
            int rot = ((rotateDeg % 360) + 360) % 360;
            if (rot != 0) m.postRotate(rot, w / 2f, h / 2f);
            if (flipX || flipVertical) {
                m.postScale(flipX ? -1f : 1f, flipVertical ? -1f : 1f, w / 2f, h / 2f);
            }

            int sat = Math.max(0, Math.min(200, saturation));
            boolean hasColorEdit = sat != 100 || invertColors;
            ColorMatrix baseCm = null;
            if (hasColorEdit) {
                baseCm = new ColorMatrix();
                if (sat != 100) baseCm.setSaturation(sat / 100f);
                if (invertColors) {
                    ColorMatrix inv = new ColorMatrix(new float[]{
                            -1f,  0f,  0f, 0f, 255f,
                             0f, -1f,  0f, 0f, 255f,
                             0f,  0f, -1f, 0f, 255f,
                             0f,  0f,  0f, 1f,   0f
                    });
                    baseCm.postConcat(inv);
                }
                paint.setColorFilter(new ColorMatrixColorFilter(baseCm));
            }
            canvas.drawBitmap(src, m, paint);
            paint.setColorFilter(null);

            if (tint && strength > 0) {
                if (baseCm != null) {
                    ColorMatrix tintCm = new ColorMatrix(baseCm);
                    ColorMatrix tintScale = new ColorMatrix();
                    tintScale.setScale(Color.red(color) / 255f, Color.green(color) / 255f, Color.blue(color) / 255f, 1f);
                    tintCm.postConcat(tintScale);
                    paint.setColorFilter(new ColorMatrixColorFilter(tintCm));
                } else {
                    paint.setColorFilter(new PorterDuffColorFilter(color, PorterDuff.Mode.MULTIPLY));
                }
                paint.setAlpha(Math.max(0, Math.min(255, strength)));
                canvas.drawBitmap(src, m, paint);
                paint.setColorFilter(null);
                paint.setAlpha(255);
            }

            if (badge) {
                float min = Math.min(w, h);
                int scalePct = Math.max(50, Math.min(130, badgeScale));
                float k = scalePct / 100f;
                float radius = (safe ? min * 0.16f : min * 0.36f) * k;
                float safeOff = Math.max(0.08f, 0.30f - (radius / min));
                float cx = safe ? w / 2f + min * safeOff : w - radius * 0.96f;
                float cy = safe ? h / 2f + min * safeOff : h - radius * 0.96f;
                paint.setStyle(Paint.Style.FILL);
                paint.setColor(color);
                canvas.drawCircle(cx, cy, radius, paint);
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(Math.max(2f, radius * 0.10f));
                paint.setColor(Color.WHITE);
                canvas.drawCircle(cx, cy, radius, paint);
                paint.setStyle(Paint.Style.FILL);

                String raw = badgeText != null ? badgeText.trim() : "";
                String text = raw.isEmpty() ? String.valueOf(number)
                        : (raw.length() > 4 ? raw.substring(0, 4) : raw);
                paint.setColor(Color.WHITE);
                paint.setTextAlign(Paint.Align.CENTER);
                paint.setTypeface(Typeface.create(Typeface.DEFAULT, Typeface.BOLD));
                float scale = text.length() <= 1 ? 1.55f : (text.length() == 2 ? 1.20f : (text.length() == 3 ? 0.88f : 0.68f));
                paint.setTextSize(radius * scale);
                Paint.FontMetrics fm = paint.getFontMetrics();
                canvas.drawText(text, cx, cy - (fm.ascent + fm.descent) / 2f, paint);
            }
            return out;
        } catch (OutOfMemoryError | RuntimeException t) {
            if (out != null && out != src) out.recycle();
            return src;
        }
    }

    public static Bitmap paintBitmap(Drawable drawable, int number, int strength, boolean badge) {
        return paintBitmap(drawable, number, strength, badge, true, false, 0, null);
    }

    public static Bitmap paintBitmap(Drawable drawable, int number, int strength, boolean badge,
                                     boolean tint, boolean flipX, int rotateDeg, String badgeText) {
        return paintBitmap(drawable, number, strength, badge, tint, flipX, rotateDeg, badgeText, true);
    }

    public static Bitmap paintBitmap(Drawable drawable, int number, int strength, boolean badge,
                                     boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor) {
        return paintBitmap(drawable, number, strength, badge, tint, flipX, rotateDeg, badgeText, multiColor, DEFAULT_BADGE_SCALE);
    }

    public static Bitmap paintBitmap(Drawable drawable, int number, int strength, boolean badge,
                                     boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                                     int badgeScale) {
        return paintBitmap(drawable, number, strength, badge, tint, flipX, rotateDeg, badgeText, multiColor, badgeScale, 0);
    }

    public static Bitmap paintBitmap(Drawable drawable, int number, int strength, boolean badge,
                                     boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                                     int badgeScale, int iconPadding) {
        return paintBitmap(drawable, number, strength, badge, tint, flipX, rotateDeg, badgeText, multiColor,
                badgeScale, iconPadding, 100, false, false);
    }

    public static Bitmap paintBitmap(Drawable drawable, int number, int strength, boolean badge,
                                     boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                                     int badgeScale, int iconPadding,
                                     int saturation, boolean invertColors, boolean flipVertical) {
        if (drawable == null) return null;
        Bitmap src = null;
        try {
            if (drawable instanceof BitmapDrawable && ((BitmapDrawable) drawable).getBitmap() != null) {
                src = ((BitmapDrawable) drawable).getBitmap();
                if (src.isRecycled()) return null;
            } else {
                int w = drawable.getIntrinsicWidth() > 0 ? drawable.getIntrinsicWidth() : 128;
                int h = drawable.getIntrinsicHeight() > 0 ? drawable.getIntrinsicHeight() : 128;
                src = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
                Canvas c = new Canvas(src);
                drawable.setBounds(0, 0, w, h);
                drawable.draw(c);
            }
            return render(src, number, strength, badge, false, tint, flipX, rotateDeg, badgeText, multiColor,
                    badgeScale, iconPadding, saturation, invertColors, flipVertical);
        } catch (OutOfMemoryError | RuntimeException t) {
            return src;
        }
    }

    public static byte[] paint(byte[] image, int number, int strength, boolean badge, boolean safe) {
        return paint(image, number, strength, badge, safe, true, false, 0, null, true);
    }

    public static byte[] paint(byte[] image, int number, int strength, boolean badge, boolean safe,
                               boolean tint, boolean flipX, int rotateDeg, String badgeText) {
        return paint(image, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, true);
    }

    public static byte[] paint(byte[] image, int number, int strength, boolean badge, boolean safe,
                               boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor) {
        return paint(image, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, multiColor, DEFAULT_BADGE_SCALE);
    }

    public static byte[] paint(byte[] image, int number, int strength, boolean badge, boolean safe,
                               boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                               int badgeScale) {
        return paint(image, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, multiColor, badgeScale, 0);
    }

    public static byte[] paint(byte[] image, int number, int strength, boolean badge, boolean safe,
                               boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                               int badgeScale, int iconPadding) {
        return paint(image, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, multiColor,
                badgeScale, iconPadding, 100, false, false);
    }

    public static byte[] paint(byte[] image, int number, int strength, boolean badge, boolean safe,
                               boolean tint, boolean flipX, int rotateDeg, String badgeText, boolean multiColor,
                               int badgeScale, int iconPadding,
                               int saturation, boolean invertColors, boolean flipVertical) {
        if (image == null || image.length == 0) return image;
        Bitmap src;
        try {
            src = BitmapFactory.decodeByteArray(image, 0, image.length);
        } catch (OutOfMemoryError | RuntimeException t) {
            return image;
        }
        if (src == null) return image;
        Bitmap out = null;
        try {
            out = render(src, number, strength, badge, safe, tint, flipX, rotateDeg, badgeText, multiColor,
                    badgeScale, iconPadding, saturation, invertColors, flipVertical);
            if (out == null) return image;
            ByteArrayOutputStream encoded = new ByteArrayOutputStream(image.length);
            if (!out.compress(Bitmap.CompressFormat.PNG, 100, encoded)) return image;
            return encoded.toByteArray();
        } catch (OutOfMemoryError | RuntimeException t) {
            return image;
        } finally {
            if (out != null && out != src && !out.isRecycled()) out.recycle();
            if (!src.isRecycled()) src.recycle();
        }
    }

    public static byte[] compositeAdaptive(byte[] bgBytes, byte[] fgBytes) {
        Bitmap bg = null;
        Bitmap fg = null;
        Bitmap out = null;
        try {
            if (bgBytes != null && bgBytes.length > 0) {
                bg = BitmapFactory.decodeByteArray(bgBytes, 0, bgBytes.length);
            }
            if (fgBytes != null && fgBytes.length > 0) {
                fg = BitmapFactory.decodeByteArray(fgBytes, 0, fgBytes.length);
            }
            if (bg == null && fg == null) return null;
            int w = Math.max(bg != null ? bg.getWidth() : 0, fg != null ? fg.getWidth() : 0);
            int h = Math.max(bg != null ? bg.getHeight() : 0, fg != null ? fg.getHeight() : 0);
            if (w <= 0) w = 192;
            if (h <= 0) h = 192;
            out = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            Canvas canvas = new Canvas(out);
            Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);
            android.graphics.Rect dst = new android.graphics.Rect(0, 0, w, h);
            if (bg != null) canvas.drawBitmap(bg, null, dst, paint);
            if (fg != null) canvas.drawBitmap(fg, null, dst, paint);
            ByteArrayOutputStream encoded = new ByteArrayOutputStream();
            if (!out.compress(Bitmap.CompressFormat.PNG, 100, encoded)) return null;
            return encoded.toByteArray();
        } catch (OutOfMemoryError | RuntimeException t) {
            return null;
        } finally {
            if (out != null && !out.isRecycled()) out.recycle();
            if (fg != null && !fg.isRecycled()) fg.recycle();
            if (bg != null && !bg.isRecycled()) bg.recycle();
        }
    }

    private static final int MAX_ICON_PACK_ITEMS = 50_000;
    private static final Set<String> SAFE_XML_ENTITIES = new HashSet<>(
            Arrays.asList("amp", "lt", "gt", "quot", "apos"));

    public static Map<String, String> parseIconPackAppFilter(InputStream xml) {
        Map<String, String> out = new LinkedHashMap<>();
        if (xml == null) return out;
        try {
            XmlPullParserFactory factory = XmlPullParserFactory.newInstance();
            factory.setNamespaceAware(false);
            try {
                factory.setFeature("http://xmlpull.org/v1/doc/features.html#process-docdecl", false);
            } catch (Throwable ignored) {
            }
            try {
                factory.setFeature("http://xmlpull.org/v1/doc/features.html#validation", false);
            } catch (Throwable ignored) {
            }
            XmlPullParser parser = factory.newPullParser();
            try {
                parser.setFeature("http://xmlpull.org/v1/doc/features.html#process-docdecl", false);
            } catch (Throwable ignored) {
            }
            parser.setInput(xml, null);
            int event = parser.getEventType();
            while (event != XmlPullParser.END_DOCUMENT) {
                if (event == XmlPullParser.DOCDECL) {
                    out.clear();
                    return out;
                }
                if (event == XmlPullParser.ENTITY_REF) {
                    String ent = parser.getName();
                    if (ent == null || !SAFE_XML_ENTITIES.contains(ent)) {
                        out.clear();
                        return out;
                    }
                }
                if (event == XmlPullParser.START_TAG && "item".equals(parser.getName())) {
                    String comp = parser.getAttributeValue(null, "component");
                    String drawable = parser.getAttributeValue(null, "drawable");
                    if (comp != null && drawable != null) {
                        String c = comp.trim();
                        String d = drawable.trim();
                        if (c.startsWith("ComponentInfo{") && c.endsWith("}")) {
                            c = c.substring("ComponentInfo{".length(), c.length() - 1).trim();
                        }
                        if (!c.isEmpty() && !d.isEmpty() && out.size() < MAX_ICON_PACK_ITEMS) {
                            out.put(c, d);
                        }
                    }
                }
                event = parser.nextToken();
            }
        } catch (Throwable ignored) {
            out.clear();
        }
        return out;
    }
}
