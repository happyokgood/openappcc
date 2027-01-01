package io.openappcc;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.app.UiModeManager;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.PopupMenu;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * openappcc Android UI: 4-tab controller (Installed / Clones / APKs / Settings),
 * Clone Studio dialog with live icon preview, on-device APK Doctor, and split-aware PackageInstaller.
 */
public class MainActivity extends Activity {
    private static final int REQ_PICK_APK = 401;
    private static final int REQ_UNINSTALL = 402;
    private static final int REQ_EXPORT_APK = 403;
    private static final int REQ_PICK_UPDATE_APK = 404;
    private static final int REQ_EXPORT_DATA = 405;
    private static final int REQ_IMPORT_DATA = 406;
    private static final int REQ_PICK_SEED_DATA = 407;
    private static final int REQ_PICK_EXT_TREE = 408;
    private static final int REQ_SAVE_EXT_EXPORT = 409;
    private static final int REQ_REPLACE_UNINSTALL = 410;
    private static final int REQ_EXPORT_PREFS = 411;
    private static final int REQ_IMPORT_PREFS = 412;
    private static final int REQ_PICK_CUSTOM_ICON = 413;
    private static final int REQ_IMPORT_CLONE_KEY = 414;
    private static final int REQ_EXPORT_CLONE_KEY = 415;
    private static final int REQ_CONFIRM_EXPORT_KEY = 416;
    private static final String PREFS = "openappcc_prefs";
    private File pendingExportApk;
    private CloneRow pendingUpdateClone;
    private CloneRow pendingDataClone;
    private CloneRow pendingExtExportClone;
    private Uri pendingExtExportTreeUri;
    private String pendingExtTreeMountPrefix = "";
    private File pendingSeedDataFile;
    private File pendingPreloadedSeedFile;
    private Button pendingSeedDataBtn;
    private File pendingCustomIconFile;
    private Button pendingCustomIconBtn;
    private Runnable pendingCustomIconRefresh;
    private List<File> pendingReplaceFiles;
    private String pendingReplacePkg;
    private File pendingReplaceExportFile;
    private List<List<File>> pendingBatchResignSets;
    private List<String> pendingBatchResignPkgs;
    private char[] pendingExportKeyPass;
    private TextView settingsKeyRingInfoTv;

    static final class AppRow {
        String label, pkg, versionName, sourceDir;
        long versionCode;
        long lastUpdateTime;
        String[] splitDirs;
        boolean isSystem;
        boolean launchable;
        Drawable icon;
        int existingClones;
        int highestCloneNum;
        int copies = 1;
        boolean selected;
    }

    static final class CloneRow {
        String label, pkg, origPkg, sourceDir, versionName, note;
        String[] splitDirs;
        long versionCode;
        int cloneNum;
        boolean hasSpoofSig;
        boolean isOtherTool;
        boolean needsKeyChange;
        Drawable icon;
    }

    static final class CreatedApkRow {
        File dir, baseApk;
        List<File> apkFiles = new ArrayList<>();
        String pkg, origPkg, label, versionName;
        int cloneNum;
        long versionCode, totalBytes, modifiedMs;
        boolean hasSpoofSig;
        boolean installed;
        long installedVersionCode;
        Drawable icon;
    }

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private SharedPreferences prefs;
    private boolean firstResume = true;
    private boolean pendingRefreshOnResume = false;
    private BroadcastReceiver pkgReceiver;

    private final List<AppRow> allApps = new ArrayList<>();
    private final Map<String, AppRow> allAppsByPkg = new HashMap<>();
    private final List<AppRow> shownApps = new ArrayList<>();
    private final List<CloneRow> cloneRows = new ArrayList<>();
    private final List<CloneRow> shownClones = new ArrayList<>();
    private final List<CreatedApkRow> createdApks = new ArrayList<>();
    private final List<CreatedApkRow> shownApks = new ArrayList<>();
    private final java.text.SimpleDateFormat fmtApkDate = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US);

    private boolean showAllApps = false;
    private int appsSortMode = 0; // 0 = A-Z, 1 = Cloned, 2 = Updated
    private int clonesFilter = 0; // 0 = openappcc, 1 = Other Tools, 2 = All, 3 = Upgradable
    private String searchQuery = "";
    private String clonesSearchQuery = "";
    private String apksSearchQuery = "";
    private int currentTab = 0;
    private volatile int installedScanSeq = 0;
    private boolean scanningInstalled = false;
    private volatile int apkScanSeq = 0;
    private boolean scanningApks = false;

    private View tabAppsWrap, tabClonesWrap, tabApksWrap, tabSettingsWrap;
    private TextView tabApps, tabClones, tabApks, tabSettings;
    private View indApps, indClones, indApks, indSettings;
    private View pageApps, pageClones, pageApks, pageSettings;
    private View topScanProgress;
    private TextView topRescanBtn, clonesRefreshBtn, apksRefreshBtn;
    private ListView appsList, clonesList, apksList;
    private View appsLoadingWrap, appsEmptyWrap;
    private TextView appsLoadingTitle, appsLoadingSub, appsEmptyTitle, appsEmptyView, appsEmptyAction;
    private View clonesLoadingWrap, clonesEmptyWrap;
    private TextView clonesLoadingTitle, clonesLoadingSub, clonesEmptyTitle, clonesEmptyView, clonesEmptyAction;
    private View apksLoadingWrap, apksEmptyWrap;
    private TextView apksLoadingTitle, apksLoadingSub, apksEmptyTitle, apksEmptyView, apksEmptyAction;
    private TextView summaryView, clonesSummaryView;
    private TextView apksSummaryView;
    private TextView hintView, btnClearSelection;
    private EditText appsSearchInput, clonesSearchInput, apksSearchInput;
    private TextView chipSortApps;
    private TextView chipClonesOpen, chipClonesUpgradable, chipClonesOther, chipClonesAll;
    private View upgradeAllBanner;
    private TextView upgradeAllTitle;
    private Button clonesUpgradeAllBtn;
    private Button cloneSelectedBtn;
    private EditText numbersInput;
    private AppsAdapter appsAdapter;
    private ClonesAdapter clonesAdapter;
    private CreatedApksAdapter apksAdapter;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        applySavedThemeMode();
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tabApps = findViewById(R.id.tabApps);
        tabClones = findViewById(R.id.tabClones);
        tabApks = findViewById(R.id.tabApks);
        tabSettings = findViewById(R.id.tabSettings);
        indApps = findViewById(R.id.indApps);
        indClones = findViewById(R.id.indClones);
        indApks = findViewById(R.id.indApks);
        indSettings = findViewById(R.id.indSettings);

        pageApps = findViewById(R.id.pageApps);
        pageClones = findViewById(R.id.pageClones);
        pageApks = findViewById(R.id.pageApks);
        pageSettings = findViewById(R.id.pageSettings);

        summaryView = findViewById(R.id.summary);
        clonesSummaryView = findViewById(R.id.clonesSummary);
        apksSummaryView = findViewById(R.id.apksSummary);
        numbersInput = findViewById(R.id.numbers);

        topScanProgress = findViewById(R.id.topScanProgress);
        topRescanBtn = findViewById(R.id.topRescan);
        clonesRefreshBtn = findViewById(R.id.clonesRefresh);
        apksRefreshBtn = findViewById(R.id.apksRefresh);

        appsLoadingWrap = findViewById(R.id.appsLoadingWrap);
        appsLoadingTitle = findViewById(R.id.appsLoadingTitle);
        appsLoadingSub = findViewById(R.id.appsLoadingSub);
        appsEmptyWrap = findViewById(R.id.appsEmptyWrap);
        appsEmptyTitle = findViewById(R.id.appsEmptyTitle);
        appsEmptyView = findViewById(R.id.appsEmpty);
        appsEmptyAction = findViewById(R.id.appsEmptyAction);

        clonesLoadingWrap = findViewById(R.id.clonesLoadingWrap);
        clonesLoadingTitle = findViewById(R.id.clonesLoadingTitle);
        clonesLoadingSub = findViewById(R.id.clonesLoadingSub);
        clonesEmptyWrap = findViewById(R.id.clonesEmptyWrap);
        clonesEmptyTitle = findViewById(R.id.clonesEmptyTitle);
        clonesEmptyView = findViewById(R.id.clonesEmpty);
        clonesEmptyAction = findViewById(R.id.clonesEmptyAction);

        apksLoadingWrap = findViewById(R.id.apksLoadingWrap);
        apksLoadingTitle = findViewById(R.id.apksLoadingTitle);
        apksLoadingSub = findViewById(R.id.apksLoadingSub);
        apksEmptyWrap = findViewById(R.id.apksEmptyWrap);
        apksEmptyTitle = findViewById(R.id.apksEmptyTitle);
        apksEmptyView = findViewById(R.id.apksEmpty);
        apksEmptyAction = findViewById(R.id.apksEmptyAction);

        hintView = findViewById(R.id.hint);
        btnClearSelection = findViewById(R.id.btnClearSelection);
        if (btnClearSelection != null) {
            btnClearSelection.setOnClickListener(v -> {
                for (AppRow r : allApps) r.selected = false;
                if (appsAdapter != null) appsAdapter.notifyDataSetChanged();
                updateSelectionHint();
            });
        }

        tabAppsWrap = findViewById(R.id.tabAppsWrap);
        tabClonesWrap = findViewById(R.id.tabClonesWrap);
        tabApksWrap = findViewById(R.id.tabApksWrap);
        tabSettingsWrap = findViewById(R.id.tabSettingsWrap);
        tabAppsWrap.setOnClickListener(v -> selectTab(0));
        tabClonesWrap.setOnClickListener(v -> selectTab(1));
        tabApksWrap.setOnClickListener(v -> selectTab(2));
        tabSettingsWrap.setOnClickListener(v -> selectTab(3));

        findViewById(R.id.topPickApk).setOnClickListener(v -> openApkPicker());
        findViewById(R.id.pickApk).setOnClickListener(v -> openApkPicker());
        findViewById(R.id.settingsPickApk).setOnClickListener(v -> openApkPicker());
        findViewById(R.id.topRescan).setOnClickListener(v -> {
            scanInstalled();
            scanCreatedApks();
        });
        findViewById(R.id.clonesRefresh).setOnClickListener(v -> scanInstalled());
        findViewById(R.id.apksRefresh).setOnClickListener(v -> scanCreatedApks());
        findViewById(R.id.apksDeleteAll).setOnClickListener(v -> confirmDeleteAllCreatedApks());
        findViewById(R.id.clonesExportOther).setOnClickListener(v -> showOtherToolExportPicker());
        cloneSelectedBtn = findViewById(R.id.cloneSelected);
        cloneSelectedBtn.setOnClickListener(v -> cloneBatchSelected());
        findViewById(R.id.settingsClearCache).setOnClickListener(v -> clearCloneCache());
        findViewById(R.id.settingsExportPrefs).setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("application/json")
                    .putExtra(Intent.EXTRA_TITLE, "openappcc-settings.json");
            startActivityForResult(i, REQ_EXPORT_PREFS);
        });
        findViewById(R.id.settingsImportPrefs).setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("*/*");
            startActivityForResult(i, REQ_IMPORT_PREFS);
        });
        settingsKeyRingInfoTv = findViewById(R.id.settingsKeyRingInfo);
        findViewById(R.id.settingsImportCloneKey).setOnClickListener(v -> launchImportCloneKeyPicker());
        findViewById(R.id.settingsExportCloneKey).setOnClickListener(v -> promptExportCloneKey());

        TextView chipUser = findViewById(R.id.chipUser);
        TextView chipAll = findViewById(R.id.chipAll);
        chipUser.setOnClickListener(v -> {
            showAllApps = false;
            styleChip(chipUser, true);
            styleChip(chipAll, false);
            applyFilter();
        });
        chipAll.setOnClickListener(v -> {
            showAllApps = true;
            styleChip(chipUser, false);
            styleChip(chipAll, true);
            applyFilter();
        });
        appsSortMode = Math.max(0, Math.min(2, prefs.getInt("appsSortMode", 0)));
        chipSortApps = findViewById(R.id.chipSortApps);
        updateSortChipLabel();
        chipSortApps.setOnClickListener(v -> {
            appsSortMode = (appsSortMode + 1) % 3;
            prefs.edit().putInt("appsSortMode", appsSortMode).apply();
            updateSortChipLabel();
            applyFilter();
        });

        upgradeAllBanner = findViewById(R.id.upgradeAllBanner);
        upgradeAllTitle = findViewById(R.id.upgradeAllTitle);
        clonesUpgradeAllBtn = findViewById(R.id.clonesUpgradeAll);
        clonesUpgradeAllBtn.setOnClickListener(v -> confirmUpgradeAllClones());

        chipClonesOpen = findViewById(R.id.chipClonesOpen);
        chipClonesUpgradable = findViewById(R.id.chipClonesUpgradable);
        chipClonesOther = findViewById(R.id.chipClonesOther);
        chipClonesAll = findViewById(R.id.chipClonesAll);
        chipClonesOpen.setOnClickListener(v -> {
            clonesFilter = 0;
            applyClonesFilter();
        });
        chipClonesUpgradable.setOnClickListener(v -> {
            clonesFilter = 3;
            applyClonesFilter();
        });
        chipClonesOther.setOnClickListener(v -> {
            clonesFilter = 1;
            applyClonesFilter();
        });
        chipClonesAll.setOnClickListener(v -> {
            clonesFilter = 2;
            applyClonesFilter();
        });

        EditText search = findViewById(R.id.search);
        appsSearchInput = search;
        View searchClear = findViewById(R.id.searchClear);
        searchClear.setOnClickListener(v -> search.setText(""));
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                searchQuery = s == null ? "" : s.toString().trim().toLowerCase(Locale.US);
                searchClear.setVisibility(searchQuery.isEmpty() ? View.GONE : View.VISIBLE);
                applyFilter();
            }
        });

        EditText clonesSearch = findViewById(R.id.clonesSearch);
        clonesSearchInput = clonesSearch;
        View clonesSearchClear = findViewById(R.id.clonesSearchClear);
        clonesSearchClear.setOnClickListener(v -> clonesSearch.setText(""));
        clonesSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                clonesSearchQuery = s == null ? "" : s.toString().trim().toLowerCase(Locale.US);
                clonesSearchClear.setVisibility(clonesSearchQuery.isEmpty() ? View.GONE : View.VISIBLE);
                applyClonesFilter();
            }
        });

        EditText apksSearch = findViewById(R.id.apksSearch);
        apksSearchInput = apksSearch;
        View apksSearchClear = findViewById(R.id.apksSearchClear);
        apksSearchClear.setOnClickListener(v -> apksSearch.setText(""));
        apksSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                apksSearchQuery = s == null ? "" : s.toString().trim().toLowerCase(Locale.US);
                apksSearchClear.setVisibility(apksSearchQuery.isEmpty() ? View.GONE : View.VISIBLE);
                applyApksFilter();
            }
        });

        appsList = findViewById(R.id.apps);
        appsAdapter = new AppsAdapter();
        appsList.setAdapter(appsAdapter);

        clonesList = findViewById(R.id.clonesList);
        clonesAdapter = new ClonesAdapter();
        clonesList.setAdapter(clonesAdapter);

        apksList = findViewById(R.id.apksList);
        apksAdapter = new CreatedApksAdapter();
        apksList.setAdapter(apksAdapter);

        setupSettings();
        selectTab(0);
        handleShortcutIntent(getIntent());
        registerPackageReceiver();
        worker.execute(this::sweepStalePickedCache);
        scanInstalled();
        scanCreatedApks();
    }

    private void registerPackageReceiver() {
        pkgReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (!uiAlive()) return;
                scanInstalled();
                scanCreatedApks();
            }
        };
        IntentFilter pkgFilter = new IntentFilter();
        pkgFilter.addAction(Intent.ACTION_PACKAGE_ADDED);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_REMOVED);
        pkgFilter.addDataScheme("package");
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            registerReceiver(pkgReceiver, pkgFilter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(pkgReceiver, pkgFilter);
        }
    }

    private boolean uiAlive() {
        return !isFinishing() && !isDestroyed();
    }

    private void safeDismiss(AlertDialog dlg) {
        if (dlg == null) return;
        try {
            if (dlg.isShowing()) dlg.dismiss();
        } catch (Throwable ignored) {
        }
    }

    private boolean isTempPickedFile(File f) {
        if (f == null) return false;
        try {
            String cachePrefix = getCacheDir().getCanonicalPath() + File.separator;
            String clonesPrefix = new File(getCacheDir(), "clones").getCanonicalPath() + File.separator;
            String path = f.getCanonicalPath();
            return path.startsWith(cachePrefix) && !path.startsWith(clonesPrefix)
                    && f.getName().startsWith("picked_");
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void cleanupTempPickedSeed(File f) {
        if (f != null && isTempPickedFile(f) && f.exists()) {
            if (!f.delete()) f.deleteOnExit();
        }
    }

    private void sweepStalePickedCache() {
        long cutoff = System.currentTimeMillis() - (6L * 3600_000L);
        File[] cacheFiles = getCacheDir().listFiles();
        if (cacheFiles == null) return;
        for (File f : cacheFiles) {
            if (!f.getName().startsWith("picked_")) continue;
            if (f.lastModified() > 0L && f.lastModified() < cutoff) {
                if (f.isDirectory()) deleteDir(f);
                else f.delete();
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (firstResume) {
            firstResume = false;
            return;
        }
        if (pendingRefreshOnResume) {
            pendingRefreshOnResume = false;
            scanInstalled();
            scanCreatedApks();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (pkgReceiver != null) {
            try {
                unregisterReceiver(pkgReceiver);
            } catch (Throwable ignored) {
            }
            pkgReceiver = null;
        }
        installedScanSeq++;
        apkScanSeq++;
        worker.shutdownNow();
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    private void styleChip(TextView tv, boolean active) {
        tv.setBackgroundResource(active ? R.drawable.bg_chip_active : R.drawable.bg_chip_idle);
        tv.setTextColor(active ? Color.WHITE : getColor(R.color.text_primary));
        tv.setTypeface(null, active ? Typeface.BOLD : Typeface.NORMAL);
    }

    private void selectTab(int tab) {
        currentTab = tab;
        pageApps.setVisibility(tab == 0 ? View.VISIBLE : View.GONE);
        pageClones.setVisibility(tab == 1 ? View.VISIBLE : View.GONE);
        pageApks.setVisibility(tab == 2 ? View.VISIBLE : View.GONE);
        pageSettings.setVisibility(tab == 3 ? View.VISIBLE : View.GONE);

        tabApps.setTextColor(tab == 0 ? Color.WHITE : getColor(R.color.app_bar_muted));
        tabApps.setTypeface(null, tab == 0 ? Typeface.BOLD : Typeface.NORMAL);
        indApps.setVisibility(tab == 0 ? View.VISIBLE : View.INVISIBLE);

        tabClones.setTextColor(tab == 1 ? Color.WHITE : getColor(R.color.app_bar_muted));
        tabClones.setTypeface(null, tab == 1 ? Typeface.BOLD : Typeface.NORMAL);
        indClones.setVisibility(tab == 1 ? View.VISIBLE : View.INVISIBLE);

        tabApks.setTextColor(tab == 2 ? Color.WHITE : getColor(R.color.app_bar_muted));
        tabApks.setTypeface(null, tab == 2 ? Typeface.BOLD : Typeface.NORMAL);
        indApks.setVisibility(tab == 2 ? View.VISIBLE : View.INVISIBLE);

        tabSettings.setTextColor(tab == 3 ? Color.WHITE : getColor(R.color.app_bar_muted));
        tabSettings.setTypeface(null, tab == 3 ? Typeface.BOLD : Typeface.NORMAL);
        indSettings.setVisibility(tab == 3 ? View.VISIBLE : View.INVISIBLE);

        if (tabAppsWrap != null) tabAppsWrap.setSelected(tab == 0);
        if (tabClonesWrap != null) tabClonesWrap.setSelected(tab == 1);
        if (tabApksWrap != null) tabApksWrap.setSelected(tab == 2);
        if (tabSettingsWrap != null) tabSettingsWrap.setSelected(tab == 3);
    }

    private void updateSortChipLabel() {
        if (chipSortApps == null) return;
        String label = appsSortMode == 1 ? "Sort: Cloned"
                : (appsSortMode == 2 ? "Sort: Updated" : "Sort: A\u2013Z");
        chipSortApps.setText(label);
    }

    private void setupSettings() {
        String ver = "1.8.1";
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (pi != null && pi.versionName != null && !pi.versionName.isEmpty()) ver = pi.versionName;
        } catch (Exception ignored) {
        }
        TextView about = findViewById(R.id.settingsAbout);
        about.setText("Package: io.openappcc v" + ver + "\n"
                + "Engine: AST AXML + ARSC + In-Place DEX + V1/V2/V3 apksig\n"
                + "Data Transfer: Open .zip Export/Import & Seed Bundling\n"
                + "Keystore: per-device RSA-2048 • AndroidKeyStore AES-256-GCM vault\n"
                + "Tip: Import an older openappcc APK/.p12 to upgrade old clones in-place.");
        refreshKeyRingInfo();

        LinearLayout row1 = findViewById(R.id.paletteRow1);
        LinearLayout row2 = findViewById(R.id.paletteRow2);
        row1.removeAllViews();
        row2.removeAllViews();
        for (int i = 1; i <= 12; i++) {
            TextView swatch = new TextView(this);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(36), dp(36));
            lp.setMargins(dp(4), dp(2), dp(4), dp(2));
            swatch.setLayoutParams(lp);
            swatch.setGravity(Gravity.CENTER);
            swatch.setText(String.valueOf(i));
            swatch.setTextColor(Color.WHITE);
            swatch.setTextSize(12f);
            swatch.setTypeface(null, Typeface.BOLD);
            GradientDrawable bg = new GradientDrawable();
            bg.setShape(GradientDrawable.OVAL);
            bg.setColor(Icon.color(i));
            swatch.setBackground(bg);
            (i <= 6 ? row1 : row2).addView(swatch);
        }

        bindPrefSwitch(R.id.defSameLength, "sameLength", true);
        bindPrefSwitch(R.id.defTintIcon, "tintIcon", true);
        bindPrefSwitch(R.id.defBadgeIcon, "badgeIcon", true);
        Spinner defThemeMode = findViewById(R.id.defThemeMode);
        ArrayAdapter<String> themeAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"System", "Light", "Dark"});
        themeAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        defThemeMode.setOnItemSelectedListener(null);
        defThemeMode.setAdapter(themeAdp);
        final int curThemeMode = prefs.getInt("themeMode", 0);
        defThemeMode.setSelection(Math.max(0, Math.min(2, curThemeMode)));
        defThemeMode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (prefs.getInt("themeMode", 0) == position) return;
                prefs.edit().putInt("themeMode", position).apply();
                if (android.os.Build.VERSION.SDK_INT >= 31) {
                    applySavedThemeMode();
                    recreate();
                } else {
                    Toast.makeText(MainActivity.this, "Follows system dark mode on Android 10–11", Toast.LENGTH_SHORT).show();
                }
            }
            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });

        ImageView defBadgePreview = findViewById(R.id.defBadgePreview);
        final Drawable selfIcon = getApplicationInfo().loadIcon(getPackageManager());
        Spinner defBadgeSize = findViewById(R.id.defBadgeSize);
        int[] badgeScaleVals = {70, 85, 100, 115};
        ArrayAdapter<String> badgeSizeAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"Small (70%)", "Normal (85%)", "Large (100%)", "XL (115%)"});
        badgeSizeAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        defBadgeSize.setOnItemSelectedListener(null);
        defBadgeSize.setAdapter(badgeSizeAdp);
        int curScale = prefs.getInt("badgeScale", Icon.DEFAULT_BADGE_SCALE);
        int selIdx = 1;
        for (int i = 0; i < badgeScaleVals.length; i++) {
            if (badgeScaleVals[i] == curScale) {
                selIdx = i;
                break;
            }
        }
        defBadgeSize.setSelection(selIdx);
        Runnable updateDefBadgePreview = () -> {
            int pos = defBadgeSize.getSelectedItemPosition();
            int sc = (pos >= 0 && pos < badgeScaleVals.length) ? badgeScaleVals[pos] : Icon.DEFAULT_BADGE_SCALE;
            Bitmap bmp = Icon.paintBitmap(selfIcon, 1, Cloner.ICON_STRENGTH, true, true, false, 0, "", true, sc);
            if (bmp != null) defBadgePreview.setImageBitmap(bmp);
            else defBadgePreview.setImageDrawable(selfIcon);
        };
        updateDefBadgePreview.run();
        defBadgeSize.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                prefs.edit().putInt("badgeScale", badgeScaleVals[position]).apply();
                updateDefBadgePreview.run();
            }
            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });
        bindPrefSwitch(R.id.defMultiColor, "multiColor", true);
        bindPrefSwitch(R.id.defPatchDex, "patchDex", true);
        bindPrefSwitch(R.id.defRenameClasses, "renameClasses", false);
        bindPrefSwitch(R.id.defSpoofSig, "spoofSignature", true);
        bindPrefSwitch(R.id.defSpoofAndroidId, "spoofAndroidId", false);
        bindPrefSwitch(R.id.defKeepDeviceAbi, "keepDeviceAbiOnly", false);
        bindPrefSwitch(R.id.defCompressNative, "compressNativeLibs", false);
        bindPrefSwitch(R.id.defStandalone, "standalone", false);
        bindPrefSwitch(R.id.defNoAutostart, "noAutostart", false);
        bindPrefSwitch(R.id.defNoCrash, "noCrashReporters", false);
        bindPrefSwitch(R.id.defAutoDeleteApk, "autoDeleteApk", false);
        findViewById(R.id.settingsResetDefaults).setOnClickListener(v -> {
            SharedPreferences.Editor ed = prefs.edit();
            for (String k : new String[]{
                    "sameLength", "tintIcon", "badgeIcon", "badgeScale", "multiColor",
                    "patchDex", "renameClasses", "spoofSignature", "spoofAndroidId",
                    "keepDeviceAbiOnly", "compressNativeLibs", "standalone",
                    "noAutostart", "noCrashReporters", "autoDeleteApk"}) {
                ed.remove(k);
            }
            ed.apply();
            setupSettings();
            Toast.makeText(this, "Global defaults reset (per-app profiles kept)", Toast.LENGTH_SHORT).show();
        });
    }

    private void bindPrefSwitch(int viewId, String key, boolean defVal) {
        Switch sw = findViewById(viewId);
        sw.setOnCheckedChangeListener(null);
        sw.setChecked(prefs.getBoolean(key, defVal));
        sw.setOnCheckedChangeListener((btn, checked) -> prefs.edit().putBoolean(key, checked).apply());
    }

    private static String suggestedPresetLabel(String pkg) {
        if ("com.whatsapp".equals(pkg) || "com.whatsapp.w4b".equals(pkg)) return "WhatsApp";
        if ("org.telegram.messenger".equals(pkg) || "org.telegram.messenger.web".equals(pkg)
                || "org.thunderdog.challegran".equals(pkg)) return "Telegram";
        return "Recommended";
    }

    private Cloner.Options buildSuggestedOptions(String pkg) {
        String preset = suggestedPresetLabel(pkg);
        boolean isWhatsApp = "WhatsApp".equals(preset);
        Cloner.Options o = new Cloner.Options();
        o.sameLength = true;
        o.tintIcon = true;
        o.badgeIcon = true;
        o.badgeScale = prefs.getInt("badgeScale", Icon.DEFAULT_BADGE_SCALE);
        o.multiColor = true;
        o.patchDex = true;
        o.renameClasses = false;
        o.spoofSignature = true;
        o.spoofAndroidId = isWhatsApp;
        o.noWearable = isWhatsApp;
        o.noCrashReporters = isWhatsApp;
        o.standalone = false;
        o.compressNativeLibs = false;
        o.keepDeviceAbiOnly = !"Recommended".equals(preset);
        return o;
    }

    private Cloner.Options defaultOptions() {
        Cloner.Options o = new Cloner.Options();
        o.sameLength = prefs.getBoolean("sameLength", true);
        o.tintIcon = prefs.getBoolean("tintIcon", true);
        o.badgeIcon = prefs.getBoolean("badgeIcon", true);
        o.badgeScale = prefs.getInt("badgeScale", Icon.DEFAULT_BADGE_SCALE);
        o.multiColor = prefs.getBoolean("multiColor", true);
        o.patchDex = prefs.getBoolean("patchDex", true);
        o.renameClasses = prefs.getBoolean("renameClasses", false);
        o.spoofSignature = prefs.getBoolean("spoofSignature", true);
        o.spoofAndroidId = prefs.getBoolean("spoofAndroidId", false);
        o.keepDeviceAbiOnly = prefs.getBoolean("keepDeviceAbiOnly", false);
        o.compressNativeLibs = prefs.getBoolean("compressNativeLibs", false);
        o.standalone = prefs.getBoolean("standalone", false);
        o.noAutostart = prefs.getBoolean("noAutostart", false);
        o.noCrashReporters = prefs.getBoolean("noCrashReporters", false);
        return o;
    }

    private boolean hasAppOptions(String pkg) {
        return pkg != null && prefs.getBoolean("app:" + pkg + ":saved", false);
    }

    private Cloner.Options loadAppOptions(String primaryPkg, String fallbackPkg) {
        String scope = hasAppOptions(primaryPkg) ? primaryPkg : (hasAppOptions(fallbackPkg) ? fallbackPkg : null);
        Cloner.Options d = defaultOptions();
        if (scope == null) return d;
        String p = "app:" + scope + ":";
        d.sameLength = prefs.getBoolean(p + "sameLength", d.sameLength);
        d.tintIcon = prefs.getBoolean(p + "tintIcon", d.tintIcon);
        d.badgeIcon = prefs.getBoolean(p + "badgeIcon", d.badgeIcon);
        d.multiColor = prefs.getBoolean(p + "multiColor", d.multiColor);
        d.flipIcon = prefs.getBoolean(p + "flipIcon", false);
        d.rotateIcon = prefs.getInt(p + "rotateIcon", 0);
        d.badgeText = prefs.getString(p + "badgeText", "");
        d.customVersionName = prefs.getString(p + "customVersionName", "");
        d.patchDex = prefs.getBoolean(p + "patchDex", d.patchDex);
        d.renameClasses = prefs.getBoolean(p + "renameClasses", d.renameClasses);
        d.spoofSignature = prefs.getBoolean(p + "spoofSignature", d.spoofSignature);
        d.spoofAndroidId = prefs.getBoolean(p + "spoofAndroidId", d.spoofAndroidId);
        d.keepDeviceAbiOnly = prefs.getBoolean(p + "keepDeviceAbiOnly", d.keepDeviceAbiOnly);
        d.compressNativeLibs = prefs.getBoolean(p + "compressNativeLibs", d.compressNativeLibs);
        d.stripSharedUid = prefs.getBoolean(p + "stripSharedUid", false);
        d.minTargetSdk = prefs.getInt(p + "minTargetSdk", 0);
        d.standalone = prefs.getBoolean(p + "standalone", d.standalone);
        d.noAutostart = prefs.getBoolean(p + "noAutostart", d.noAutostart);
        d.noWidgets = prefs.getBoolean(p + "noWidgets", false);
        d.noAppDefaults = prefs.getBoolean(p + "noAppDefaults", false);
        d.noWearable = prefs.getBoolean(p + "noWearable", false);
        d.noCrashReporters = prefs.getBoolean(p + "noCrashReporters", d.noCrashReporters);
        d.excludeRecents = prefs.getBoolean(p + "excludeRecents", false);
        d.noBackup = prefs.getBoolean(p + "noBackup", false);
        d.debuggable = prefs.getBoolean(p + "debuggable", false);
        d.screenshotMode = prefs.getString(p + "screenshotMode", null);
        d.customLocale = prefs.getString(p + "customLocale", "");
        d.customModel = prefs.getString(p + "customModel", "");
        d.rotationLock = prefs.getString(p + "rotationLock", null);
        d.badgeScale = prefs.getInt(p + "badgeScale", d.badgeScale);
        d.keepAbi = prefs.getString(p + "keepAbi", null);
        d.customVersionCode = prefs.getString(p + "customVersionCode", "");
        d.largeHeap = prefs.getBoolean(p + "largeHeap", false);
        d.supportsRtl = prefs.getString(p + "supportsRtl", null);
        d.maxAspect = prefs.getBoolean(p + "maxAspect", false);
        d.resizeableActivity = prefs.getBoolean(p + "resizeableActivity", false);
        d.disableHardwareAccel = prefs.getBoolean(p + "disableHardwareAccel", false);
        d.installLocation = prefs.getInt(p + "installLocation", -1);
        d.stripInternet = prefs.getBoolean(p + "stripInternet", false);
        d.stripNotifications = prefs.getBoolean(p + "stripNotifications", false);
        d.noCleartextTraffic = prefs.getBoolean(p + "noCleartextTraffic", false);
        d.webViewOptOut = prefs.getBoolean(p + "webViewOptOut", false);
        d.iconPadding = prefs.getInt(p + "iconPadding", 0);
        d.removeLauncherIcon = prefs.getBoolean(p + "removeLauncherIcon", false);
        d.stripCameraMic = prefs.getBoolean(p + "stripCameraMic", false);
        d.stripWakeNfcUsb = prefs.getBoolean(p + "stripWakeNfcUsb", false);
        d.noRelayoutOnRotate = prefs.getBoolean(p + "noRelayoutOnRotate", false);
        d.showOnLockScreen = prefs.getBoolean(p + "showOnLockScreen", false);
        d.enablePip = prefs.getBoolean(p + "enablePip", false);
        d.singleProcess = prefs.getBoolean(p + "singleProcess", false);
        d.keepScreenOn = prefs.getBoolean(p + "keepScreenOn", false);
        d.immersiveMode = prefs.getBoolean(p + "immersiveMode", false);
        d.clearCacheOnExit = prefs.getBoolean(p + "clearCacheOnExit", false);
        d.webViewDebug = prefs.getBoolean(p + "webViewDebug", false);
        d.jvmProxy = prefs.getString(p + "jvmProxy", "");
        d.buildProps = prefs.getString(p + "buildProps", "");
        d.forceCloseOnExit = prefs.getBoolean(p + "forceCloseOnExit", false);
        d.lockPinHash = prefs.getString(p + "lockPinHash", null);
        d.biometricLock = prefs.getBoolean(p + "biometricLock", false);
        d.exposeDocumentsProvider = prefs.getBoolean(p + "exposeDocumentsProvider", false);
        d.trustUserCa = prefs.getBoolean(p + "trustUserCa", false);
        d.iconSaturation = prefs.getInt(p + "iconSaturation", 100);
        d.invertIcon = prefs.getBoolean(p + "invertIcon", false);
        d.flipIconVertical = prefs.getBoolean(p + "flipIconVertical", false);
        d.cloneNote = prefs.getString(p + "cloneNote", "");
        d.confirmExit = prefs.getBoolean(p + "confirmExit", false);
        d.statusBarColor = prefs.getString(p + "statusBarColor", "");
        d.navBarColor = prefs.getString(p + "navBarColor", "");
        d.screenBrightness = prefs.getInt(p + "screenBrightness", -1);
        d.fontScalePct = prefs.getInt(p + "fontScalePct", 100);
        d.welcomeMessage = prefs.getString(p + "welcomeMessage", "");
        d.customUserAgent = prefs.getString(p + "customUserAgent", "");
        d.expiryDate = prefs.getString(p + "expiryDate", "");
        d.incognitoKeyboard = prefs.getBoolean(p + "incognitoKeyboard", false);
        d.minimizeOnBack = prefs.getBoolean(p + "minimizeOnBack", false);
        d.exitTimerMinutes = prefs.getInt(p + "exitTimerMinutes", 0);
        d.muteNotifications = prefs.getBoolean(p + "muteNotifications", false);
        d.v1SigningOnly = prefs.getBoolean(p + "v1SigningOnly", false);
        d.ignoreCrashes = prefs.getBoolean(p + "ignoreCrashes", false);
        d.disableStrictMode = prefs.getBoolean(p + "disableStrictMode", false);
        d.clipboardTimeoutSec = prefs.getInt(p + "clipboardTimeoutSec", 0);
        d.disableCustomTabs = prefs.getBoolean(p + "disableCustomTabs", false);
        d.documentLaunchMode = prefs.getString(p + "documentLaunchMode", null);
        return d;
    }

    private void saveAppOptions(String pkg, Cloner.Options o) {
        if (pkg == null || pkg.isEmpty() || o == null) return;
        String p = "app:" + pkg + ":";
        prefs.edit()
                .putBoolean(p + "saved", true)
                .putBoolean(p + "sameLength", o.sameLength)
                .putBoolean(p + "tintIcon", o.tintIcon)
                .putBoolean(p + "badgeIcon", o.badgeIcon)
                .putBoolean(p + "multiColor", o.multiColor)
                .putBoolean(p + "flipIcon", o.flipIcon)
                .putInt(p + "rotateIcon", o.rotateIcon)
                .putString(p + "badgeText", o.badgeText != null ? o.badgeText : "")
                .putString(p + "customVersionName", o.customVersionName != null ? o.customVersionName : "")
                .putBoolean(p + "patchDex", o.patchDex)
                .putBoolean(p + "renameClasses", o.renameClasses)
                .putBoolean(p + "spoofSignature", o.spoofSignature)
                .putBoolean(p + "spoofAndroidId", o.spoofAndroidId)
                .putBoolean(p + "keepDeviceAbiOnly", o.keepDeviceAbiOnly)
                .putBoolean(p + "compressNativeLibs", o.compressNativeLibs)
                .putBoolean(p + "stripSharedUid", o.stripSharedUid)
                .putInt(p + "minTargetSdk", o.minTargetSdk)
                .putBoolean(p + "standalone", o.standalone)
                .putBoolean(p + "noAutostart", o.noAutostart)
                .putBoolean(p + "noWidgets", o.noWidgets)
                .putBoolean(p + "noAppDefaults", o.noAppDefaults)
                .putBoolean(p + "noWearable", o.noWearable)
                .putBoolean(p + "noCrashReporters", o.noCrashReporters)
                .putBoolean(p + "excludeRecents", o.excludeRecents)
                .putBoolean(p + "noBackup", o.noBackup)
                .putBoolean(p + "debuggable", o.debuggable)
                .putString(p + "screenshotMode", o.screenshotMode)
                .putString(p + "customLocale", o.customLocale != null ? o.customLocale : "")
                .putString(p + "customModel", o.customModel != null ? o.customModel : "")
                .putString(p + "rotationLock", o.rotationLock)
                .putInt(p + "badgeScale", o.badgeScale)
                .putString(p + "keepAbi", o.keepAbi)
                .putString(p + "customVersionCode", o.customVersionCode != null ? o.customVersionCode : "")
                .putBoolean(p + "largeHeap", o.largeHeap)
                .putString(p + "supportsRtl", o.supportsRtl)
                .putBoolean(p + "maxAspect", o.maxAspect)
                .putBoolean(p + "resizeableActivity", o.resizeableActivity)
                .putBoolean(p + "disableHardwareAccel", o.disableHardwareAccel)
                .putInt(p + "installLocation", o.installLocation)
                .putBoolean(p + "stripInternet", o.stripInternet)
                .putBoolean(p + "stripNotifications", o.stripNotifications)
                .putBoolean(p + "noCleartextTraffic", o.noCleartextTraffic)
                .putBoolean(p + "webViewOptOut", o.webViewOptOut)
                .putInt(p + "iconPadding", o.iconPadding)
                .putBoolean(p + "removeLauncherIcon", o.removeLauncherIcon)
                .putBoolean(p + "stripCameraMic", o.stripCameraMic)
                .putBoolean(p + "stripWakeNfcUsb", o.stripWakeNfcUsb)
                .putBoolean(p + "noRelayoutOnRotate", o.noRelayoutOnRotate)
                .putBoolean(p + "showOnLockScreen", o.showOnLockScreen)
                .putBoolean(p + "enablePip", o.enablePip)
                .putBoolean(p + "singleProcess", o.singleProcess)
                .putBoolean(p + "keepScreenOn", o.keepScreenOn)
                .putBoolean(p + "immersiveMode", o.immersiveMode)
                .putBoolean(p + "clearCacheOnExit", o.clearCacheOnExit)
                .putBoolean(p + "webViewDebug", o.webViewDebug)
                .putString(p + "jvmProxy", o.jvmProxy != null ? o.jvmProxy : "")
                .putString(p + "buildProps", o.buildProps != null ? o.buildProps : "")
                .putBoolean(p + "forceCloseOnExit", o.forceCloseOnExit)
                .putString(p + "lockPinHash", o.lockPinHash)
                .putBoolean(p + "biometricLock", o.biometricLock)
                .putBoolean(p + "exposeDocumentsProvider", o.exposeDocumentsProvider)
                .putBoolean(p + "trustUserCa", o.trustUserCa)
                .putInt(p + "iconSaturation", o.iconSaturation)
                .putBoolean(p + "invertIcon", o.invertIcon)
                .putBoolean(p + "flipIconVertical", o.flipIconVertical)
                .putString(p + "cloneNote", o.cloneNote != null ? o.cloneNote : "")
                .putBoolean(p + "confirmExit", o.confirmExit)
                .putString(p + "statusBarColor", o.statusBarColor != null ? o.statusBarColor : "")
                .putString(p + "navBarColor", o.navBarColor != null ? o.navBarColor : "")
                .putInt(p + "screenBrightness", o.screenBrightness)
                .putInt(p + "fontScalePct", o.fontScalePct)
                .putString(p + "welcomeMessage", o.welcomeMessage != null ? o.welcomeMessage : "")
                .putString(p + "customUserAgent", o.customUserAgent != null ? o.customUserAgent : "")
                .putString(p + "expiryDate", o.expiryDate != null ? o.expiryDate : "")
                .putBoolean(p + "incognitoKeyboard", o.incognitoKeyboard)
                .putBoolean(p + "minimizeOnBack", o.minimizeOnBack)
                .putInt(p + "exitTimerMinutes", o.exitTimerMinutes)
                .putBoolean(p + "muteNotifications", o.muteNotifications)
                .putBoolean(p + "v1SigningOnly", o.v1SigningOnly)
                .putBoolean(p + "ignoreCrashes", o.ignoreCrashes)
                .putBoolean(p + "disableStrictMode", o.disableStrictMode)
                .putInt(p + "clipboardTimeoutSec", o.clipboardTimeoutSec)
                .putBoolean(p + "disableCustomTabs", o.disableCustomTabs)
                .putString(p + "documentLaunchMode", o.documentLaunchMode)
                .apply();
    }

    private void resetAppOptions(String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        String prefix = "app:" + pkg + ":";
        SharedPreferences.Editor ed = prefs.edit();
        for (String k : prefs.getAll().keySet()) {
            if (k.startsWith(prefix)) ed.remove(k);
        }
        ed.apply();
    }

    private void syncTopScanBar() {
        boolean busy = scanningInstalled || scanningApks;
        if (topScanProgress != null) {
            topScanProgress.setVisibility(busy ? View.VISIBLE : View.GONE);
        }
        if (topRescanBtn != null) {
            topRescanBtn.setText(busy ? "Scanning\u2026" : "Rescan");
            topRescanBtn.setEnabled(!busy);
            topRescanBtn.setAlpha(busy ? 0.65f : 1f);
        }
        if (clonesRefreshBtn != null) {
            clonesRefreshBtn.setText(scanningInstalled ? "Scanning\u2026" : "Refresh Clones");
            clonesRefreshBtn.setEnabled(!scanningInstalled);
            clonesRefreshBtn.setAlpha(scanningInstalled ? 0.65f : 1f);
        }
        if (apksRefreshBtn != null) {
            apksRefreshBtn.setText(scanningApks ? "Scanning\u2026" : "Refresh");
            apksRefreshBtn.setEnabled(!scanningApks);
            apksRefreshBtn.setAlpha(scanningApks ? 0.65f : 1f);
        }
    }

    private void syncAppsPageState() {
        if (scanningInstalled && allApps.isEmpty()) {
            if (appsLoadingWrap != null) appsLoadingWrap.setVisibility(View.VISIBLE);
            if (appsList != null) appsList.setVisibility(View.GONE);
            if (appsEmptyWrap != null) appsEmptyWrap.setVisibility(View.GONE);
            else if (appsEmptyView != null) appsEmptyView.setVisibility(View.GONE);
            return;
        }
        if (appsLoadingWrap != null) appsLoadingWrap.setVisibility(View.GONE);
        if (shownApps.isEmpty()) {
            if (appsList != null) appsList.setVisibility(View.GONE);
            String title;
            String body;
            String actionText = null;
            View.OnClickListener actionClick = null;
            if (!searchQuery.isEmpty()) {
                title = "No Apps Match Search";
                body = "No installed apps match \"" + searchQuery + "\".";
                actionText = "Clear Search";
                actionClick = v -> {
                    if (appsSearchInput != null) appsSearchInput.setText("");
                };
            } else if (!showAllApps) {
                title = "No User Apps Found";
                body = "Switch to All Apps to view system and preinstalled packages.";
                actionText = "Show All Apps";
                actionClick = v -> {
                    showAllApps = true;
                    TextView chipUser = findViewById(R.id.chipUser);
                    TextView chipAll = findViewById(R.id.chipAll);
                    if (chipUser != null) styleChip(chipUser, false);
                    if (chipAll != null) styleChip(chipAll, true);
                    applyFilter();
                };
            } else {
                title = "No Apps Found";
                body = "No installed applications were returned by the system.";
            }
            if (appsEmptyTitle != null) appsEmptyTitle.setText(title);
            if (appsEmptyView != null) appsEmptyView.setText(body);
            if (appsEmptyAction != null) {
                if (actionText != null) {
                    appsEmptyAction.setText(actionText);
                    appsEmptyAction.setOnClickListener(actionClick);
                    appsEmptyAction.setVisibility(View.VISIBLE);
                } else {
                    appsEmptyAction.setOnClickListener(null);
                    appsEmptyAction.setVisibility(View.GONE);
                }
            }
            if (appsEmptyWrap != null) appsEmptyWrap.setVisibility(View.VISIBLE);
            else if (appsEmptyView != null) appsEmptyView.setVisibility(View.VISIBLE);
        } else {
            if (appsEmptyWrap != null) appsEmptyWrap.setVisibility(View.GONE);
            else if (appsEmptyView != null) appsEmptyView.setVisibility(View.GONE);
            if (appsList != null) appsList.setVisibility(View.VISIBLE);
        }
    }

    private void syncClonesPageState() {
        if (scanningInstalled && cloneRows.isEmpty()) {
            if (clonesLoadingWrap != null) clonesLoadingWrap.setVisibility(View.VISIBLE);
            if (clonesList != null) clonesList.setVisibility(View.GONE);
            if (clonesEmptyWrap != null) clonesEmptyWrap.setVisibility(View.GONE);
            else if (clonesEmptyView != null) clonesEmptyView.setVisibility(View.GONE);
            return;
        }
        if (clonesLoadingWrap != null) clonesLoadingWrap.setVisibility(View.GONE);
        if (shownClones.isEmpty()) {
            if (clonesList != null) clonesList.setVisibility(View.GONE);
            String title;
            String body;
            String actionText = null;
            View.OnClickListener actionClick = null;
            if (!clonesSearchQuery.isEmpty()) {
                title = "No Matching Clones";
                body = "No clones match \"" + clonesSearchQuery + "\".";
                actionText = "Clear Search";
                actionClick = v -> {
                    if (clonesSearchInput != null) clonesSearchInput.setText("");
                };
            } else if (clonesFilter == 3) {
                title = "All Clones Up to Date";
                body = "Clones appear here when a newer app version is installed or a signing key change is needed.";
                actionText = "Show All openappcc Clones";
                actionClick = v -> {
                    clonesFilter = 0;
                    applyClonesFilter();
                };
            } else if (clonesFilter == 1) {
                title = "No Other-Tool Clones";
                body = "No other-tool clones detected.";
            } else {
                title = "No Clones Installed Yet";
                body = "Tap any app on the Installed tab to customize and clone it.";
                actionText = "Browse Installed Apps";
                actionClick = v -> selectTab(0);
            }
            if (clonesEmptyTitle != null) clonesEmptyTitle.setText(title);
            if (clonesEmptyView != null) clonesEmptyView.setText(body);
            if (clonesEmptyAction != null) {
                if (actionText != null) {
                    clonesEmptyAction.setText(actionText);
                    clonesEmptyAction.setOnClickListener(actionClick);
                    clonesEmptyAction.setVisibility(View.VISIBLE);
                } else {
                    clonesEmptyAction.setOnClickListener(null);
                    clonesEmptyAction.setVisibility(View.GONE);
                }
            }
            if (clonesEmptyWrap != null) clonesEmptyWrap.setVisibility(View.VISIBLE);
            else if (clonesEmptyView != null) clonesEmptyView.setVisibility(View.VISIBLE);
        } else {
            if (clonesEmptyWrap != null) clonesEmptyWrap.setVisibility(View.GONE);
            else if (clonesEmptyView != null) clonesEmptyView.setVisibility(View.GONE);
            if (clonesList != null) clonesList.setVisibility(View.VISIBLE);
        }
    }

    private void syncApksPageState() {
        if (scanningApks && createdApks.isEmpty()) {
            if (apksLoadingWrap != null) apksLoadingWrap.setVisibility(View.VISIBLE);
            if (apksList != null) apksList.setVisibility(View.GONE);
            if (apksEmptyWrap != null) apksEmptyWrap.setVisibility(View.GONE);
            else if (apksEmptyView != null) apksEmptyView.setVisibility(View.GONE);
            return;
        }
        if (apksLoadingWrap != null) apksLoadingWrap.setVisibility(View.GONE);
        if (shownApks.isEmpty()) {
            if (apksList != null) apksList.setVisibility(View.GONE);
            String title;
            String body;
            String actionText;
            View.OnClickListener actionClick;
            if (!apksSearchQuery.isEmpty()) {
                title = "No Matching APKs";
                body = "No created APKs match \"" + apksSearchQuery + "\".";
                actionText = "Clear Search";
                actionClick = v -> {
                    if (apksSearchInput != null) apksSearchInput.setText("");
                };
            } else {
                title = "No Staged APKs Yet";
                body = "Built APKs appear here after cloning.";
                actionText = "Browse Installed Apps";
                actionClick = v -> selectTab(0);
            }
            if (apksEmptyTitle != null) apksEmptyTitle.setText(title);
            if (apksEmptyView != null) apksEmptyView.setText(body);
            if (apksEmptyAction != null) {
                apksEmptyAction.setText(actionText);
                apksEmptyAction.setOnClickListener(actionClick);
                apksEmptyAction.setVisibility(View.VISIBLE);
            }
            if (apksEmptyWrap != null) apksEmptyWrap.setVisibility(View.VISIBLE);
            else if (apksEmptyView != null) apksEmptyView.setVisibility(View.VISIBLE);
        } else {
            if (apksEmptyWrap != null) apksEmptyWrap.setVisibility(View.GONE);
            else if (apksEmptyView != null) apksEmptyView.setVisibility(View.GONE);
            if (apksList != null) apksList.setVisibility(View.VISIBLE);
        }
    }

    private void scanInstalled() {
        if (worker.isShutdown()) return;
        final int seq = ++installedScanSeq;
        scanningInstalled = true;
        if (allApps.isEmpty() && summaryView != null) summaryView.setText(R.string.summary_loading);
        if (appsLoadingTitle != null && allApps.isEmpty()) {
            appsLoadingTitle.setText("Loading installed apps\u2026");
        }
        if (appsLoadingSub != null && allApps.isEmpty()) {
            appsLoadingSub.setText("Reading package list\u2026");
        }
        if (clonesLoadingTitle != null && cloneRows.isEmpty()) {
            clonesLoadingTitle.setText("Scanning clones\u2026");
        }
        if (clonesLoadingSub != null && cloneRows.isEmpty()) {
            clonesLoadingSub.setText("Inspecting installed packages\u2026");
        }
        syncTopScanBar();
        syncAppsPageState();
        syncClonesPageState();
        worker.execute(() -> {
            try {
                PackageManager pm = getPackageManager();
                List<ApplicationInfo> apps = pm.getInstalledApplications(PackageManager.GET_META_DATA);
                final int total = apps.size();
                int idx = 0;

                List<AppRow> scannedApps = new ArrayList<>();
                List<CloneRow> scannedClones = new ArrayList<>();
                Map<String, Integer> cloneCountByOrig = new HashMap<>();
                Map<String, Integer> maxNumByOrig = new HashMap<>();

                for (ApplicationInfo ai : apps) {
                    if (seq != installedScanSeq) return;
                    idx++;
                    if (idx % 25 == 0 || idx == total) {
                        final int curIdx = idx;
                        runOnUiThread(() -> {
                            if (!uiAlive() || seq != installedScanSeq) return;
                            if (appsLoadingSub != null && allApps.isEmpty()) {
                                appsLoadingSub.setText("Scanned " + curIdx + " / " + total + " packages\u2026");
                            }
                            if (clonesLoadingSub != null && cloneRows.isEmpty()) {
                                clonesLoadingSub.setText("Inspecting packages (" + curIdx + " / " + total + ")\u2026");
                            }
                        });
                    }
                    if (getPackageName().equals(ai.packageName)) continue;
                    int cloneNum = 0;
                    String origPkg = null;
                    boolean isOtherTool = false;
                    if (ai.metaData != null) {
                        cloneNum = ai.metaData.getInt("io.openappcc.CLONE", 0);
                        origPkg = ai.metaData.getString("io.openappcc.ORIGINAL");
                        if (cloneNum <= 0) {
                            boolean hasOtherMeta = false;
                            int extNum = 0;
                            String extOrig = null;
                            for (String key : ai.metaData.keySet()) {
                                if (key == null || key.startsWith("io.openappcc.")) continue;
                                if (key.endsWith(".cloneNumber")) {
                                    hasOtherMeta = true;
                                    extNum = ai.metaData.getInt(key, 1);
                                } else if (key.endsWith(".originalPackageName")) {
                                    hasOtherMeta = true;
                                    extOrig = decodeExternalOrigPkg(ai.metaData.getString(key));
                                }
                            }
                            if (hasOtherMeta) {
                                isOtherTool = true;
                                cloneNum = extNum > 0 ? extNum : 1;
                                origPkg = extOrig;
                            }
                        }
                    }
                    if (cloneNum > 0) {
                        CloneRow cr = new CloneRow();
                        cr.pkg = ai.packageName;
                        cr.origPkg = origPkg != null ? origPkg : "(unknown)";
                        cr.cloneNum = cloneNum;
                        cr.isOtherTool = isOtherTool;
                        cr.sourceDir = ai.sourceDir;
                        cr.splitDirs = ai.splitSourceDirs;
                        cr.label = String.valueOf(ai.loadLabel(pm));
                        cr.icon = ai.loadIcon(pm);
                        cr.hasSpoofSig = !isOtherTool && ai.metaData != null && ai.metaData.containsKey("io.openappcc.ORIGINAL_SIG");
                        if (!isOtherTool && ai.metaData != null) {
                            String noteVal = ai.metaData.getString("io.openappcc.NOTE");
                            cr.note = noteVal != null ? noteVal.trim() : "";
                        }
                        try {
                            PackageInfo cpi = pm.getPackageInfo(ai.packageName, 0);
                            cr.versionName = cpi.versionName != null ? cpi.versionName : "";
                            cr.versionCode = cpi.getLongVersionCode();
                        } catch (Exception ignored) {
                            cr.versionName = "";
                        }
                        scannedClones.add(cr);

                        if (!isOtherTool && origPkg != null) {
                            cloneCountByOrig.put(origPkg, cloneCountByOrig.getOrDefault(origPkg, 0) + 1);
                            maxNumByOrig.put(origPkg, Math.max(maxNumByOrig.getOrDefault(origPkg, 0), cloneNum));
                        }
                        continue;
                    }

                    AppRow row = new AppRow();
                    row.pkg = ai.packageName;
                    row.label = String.valueOf(ai.loadLabel(pm));
                    row.sourceDir = ai.sourceDir;
                    row.splitDirs = ai.splitSourceDirs;
                    row.isSystem = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                            && (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
                    row.launchable = pm.getLaunchIntentForPackage(ai.packageName) != null;
                    row.icon = ai.loadIcon(pm);
                    try {
                        PackageInfo pi = pm.getPackageInfo(ai.packageName, 0);
                        row.versionName = pi.versionName;
                        row.versionCode = pi.getLongVersionCode();
                        row.lastUpdateTime = pi.lastUpdateTime;
                    } catch (Exception ignored) {
                        row.versionName = "";
                    }
                    scannedApps.add(row);
                }

                if (seq != installedScanSeq) return;

                for (AppRow r : scannedApps) {
                    r.existingClones = cloneCountByOrig.getOrDefault(r.pkg, 0);
                    r.highestCloneNum = maxNumByOrig.getOrDefault(r.pkg, 0);
                }

                List<String> ownClonePkgs = new ArrayList<>();
                for (CloneRow cr : scannedClones) {
                    if (!cr.isOtherTool && cr.pkg != null) ownClonePkgs.add(cr.pkg);
                }
                Set<String> missingKeyPkgs = Cloner.findPackagesMissingKey(this, ownClonePkgs);
                for (CloneRow cr : scannedClones) {
                    cr.needsKeyChange = !cr.isOtherTool && missingKeyPkgs.contains(cr.pkg);
                }
                final String keyRingDesc = Cloner.describeKeyRing(this, new HashSet<>(ownClonePkgs));

                Collections.sort(scannedApps, (a, b) -> {
                    int c = Boolean.compare(b.launchable, a.launchable);
                    return c != 0 ? c : a.label.compareToIgnoreCase(b.label);
                });
                Collections.sort(scannedClones, (a, b) -> {
                    int c = Boolean.compare(a.isOtherTool, b.isOtherTool);
                    if (c != 0) return c;
                    c = a.label.compareToIgnoreCase(b.label);
                    return c != 0 ? c : Integer.compare(a.cloneNum, b.cloneNum);
                });

                if (seq != installedScanSeq) return;
                runOnUiThread(() -> {
                    if (!uiAlive() || seq != installedScanSeq) return;
                    scanningInstalled = false;
                    Map<String, Boolean> prevSelected = new HashMap<>();
                    Map<String, Integer> prevCopies = new HashMap<>();
                    for (AppRow old : allApps) {
                        if (old.selected) prevSelected.put(old.pkg, Boolean.TRUE);
                        if (old.copies > 1) prevCopies.put(old.pkg, old.copies);
                    }
                    for (AppRow nr : scannedApps) {
                        if (Boolean.TRUE.equals(prevSelected.get(nr.pkg))) nr.selected = true;
                        Integer c = prevCopies.get(nr.pkg);
                        if (c != null) nr.copies = c;
                    }
                    allApps.clear();
                    allApps.addAll(scannedApps);
                    allAppsByPkg.clear();
                    for (AppRow ar : allApps) allAppsByPkg.put(ar.pkg, ar);
                    cloneRows.clear();
                    cloneRows.addAll(scannedClones);
                    boolean hasUserApp = false;
                    for (AppRow r : allApps) {
                        if (!r.isSystem) {
                            hasUserApp = true;
                            break;
                        }
                    }
                    if (!showAllApps && !hasUserApp && !allApps.isEmpty()) {
                        showAllApps = true;
                        styleChip(findViewById(R.id.chipUser), false);
                        styleChip(findViewById(R.id.chipAll), true);
                    }
                    int otherCount = 0;
                    for (CloneRow c : cloneRows) {
                        if (c.isOtherTool) otherCount++;
                    }
                    int openCount = cloneRows.size() - otherCount;
                    tabClones.setText(openCount == 0 ? getString(R.string.tab_clones) : "Clones (" + openCount + ")");
                    clonesSummaryView.setText(openCount + " openappcc clone(s)"
                            + (otherCount > 0 ? " • " + otherCount + " Other Tools" : ""));
                    if (settingsKeyRingInfoTv != null) settingsKeyRingInfoTv.setText(keyRingDesc);
                    applyClonesFilter();
                    applyFilter();
                    updateSelectionHint();
                    syncTopScanBar();
                });
            } catch (Throwable ignored) {
                runOnUiThread(() -> {
                    if (!uiAlive() || seq != installedScanSeq) return;
                    scanningInstalled = false;
                    syncTopScanBar();
                    syncAppsPageState();
                    syncClonesPageState();
                });
            }
        });
    }

    private void applyFilter() {
        shownApps.clear();
        for (AppRow r : allApps) {
            if (!showAllApps && r.isSystem) continue;
            if (!searchQuery.isEmpty()) {
                boolean hit = r.label.toLowerCase(Locale.US).contains(searchQuery)
                        || r.pkg.toLowerCase(Locale.US).contains(searchQuery);
                if (!hit) continue;
            }
            shownApps.add(r);
        }
        Collections.sort(shownApps, (a, b) -> {
            if (appsSortMode == 1) {
                int c = Integer.compare(b.existingClones, a.existingClones);
                if (c != 0) return c;
                c = Boolean.compare(hasAppOptions(b.pkg), hasAppOptions(a.pkg));
                if (c != 0) return c;
            } else if (appsSortMode == 2) {
                int c = Long.compare(b.lastUpdateTime, a.lastUpdateTime);
                if (c != 0) return c;
            }
            int c = Boolean.compare(b.launchable, a.launchable);
            return c != 0 ? c : a.label.compareToIgnoreCase(b.label);
        });
        appsAdapter.notifyDataSetChanged();
        tabApps.setText(allApps.isEmpty() ? getString(R.string.tab_installed) : "Installed (" + shownApps.size() + ")");
        summaryView.setText(shownApps.size() + " apps shown (" + cloneRows.size() + " clones installed)");
        syncAppsPageState();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShortcutIntent(intent);
    }

    private void handleShortcutIntent(Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        String act = intent.getAction();
        if ("io.openappcc.action.APPS".equals(act)) selectTab(0);
        else if ("io.openappcc.action.CLONES".equals(act)) selectTab(1);
        else if ("io.openappcc.action.APKS".equals(act)) selectTab(2);
        else if ("io.openappcc.action.PICK_APK".equals(act)) openApkPicker();
    }

    private static String makeSaltedPinHash(String pin) throws Exception {
        byte[] salt = new byte[16];
        new java.security.SecureRandom().nextBytes(salt);
        StringBuilder sb = new StringBuilder(32);
        for (byte b : salt) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        String saltHex = sb.toString();
        return saltHex + ":" + Cloner.sha256Hex((saltHex + ":" + pin).getBytes(StandardCharsets.UTF_8));
    }

    private void applySavedThemeMode() {
        if (android.os.Build.VERSION.SDK_INT >= 31 && prefs != null) {
            int m = prefs.getInt("themeMode", 0);
            UiModeManager um = (UiModeManager) getSystemService(UI_MODE_SERVICE);
            if (um != null) {
                int target = m == 1 ? UiModeManager.MODE_NIGHT_NO
                        : (m == 2 ? UiModeManager.MODE_NIGHT_YES : UiModeManager.MODE_NIGHT_AUTO);
                um.setApplicationNightMode(target);
            }
        }
    }

    private void updateSelectionHint() {
        int cnt = 0;
        for (AppRow r : allApps) {
            if (r.selected) cnt++;
        }
        if (cloneSelectedBtn != null) {
            cloneSelectedBtn.setText(cnt > 0 ? ("Clone " + cnt + " Selected") : getString(R.string.clone_selected));
        }
        if (hintView != null) {
            hintView.setText(cnt > 0 ? (cnt + " app(s) selected for batch cloning") : getString(R.string.pick_app));
        }
        if (btnClearSelection != null) {
            if (cnt > 0) {
                btnClearSelection.setVisibility(View.VISIBLE);
                btnClearSelection.setText("Clear (" + cnt + ")");
            } else {
                btnClearSelection.setVisibility(View.GONE);
            }
        }
    }

    private boolean isCloneVersionOutdated(CloneRow c) {
        if (c == null || c.origPkg == null || c.versionCode <= 0) return false;
        AppRow orig = allAppsByPkg.get(c.origPkg);
        return orig != null && orig.versionCode > c.versionCode;
    }

    private boolean isCloneUpgradable(CloneRow c) {
        if (c == null) return false;
        if (isCloneVersionOutdated(c)) return true;
        return !c.isOtherTool && c.needsKeyChange;
    }

    private void applyClonesFilter() {
        shownClones.clear();
        int otherCount = 0;
        int upgradableCount = 0;
        int upgradableOpenCount = 0;
        for (CloneRow c : cloneRows) {
            if (c.isOtherTool) otherCount++;
            boolean upgradable = isCloneUpgradable(c);
            if (upgradable) {
                upgradableCount++;
                if (!c.isOtherTool) upgradableOpenCount++;
            }
            if (clonesFilter == 0 && c.isOtherTool) continue;
            if (clonesFilter == 1 && !c.isOtherTool) continue;
            if (clonesFilter == 3 && !upgradable) continue;
            if (!clonesSearchQuery.isEmpty()) {
                boolean hit = c.label.toLowerCase(Locale.US).contains(clonesSearchQuery)
                        || c.pkg.toLowerCase(Locale.US).contains(clonesSearchQuery)
                        || (c.origPkg != null && c.origPkg.toLowerCase(Locale.US).contains(clonesSearchQuery))
                        || (c.note != null && c.note.toLowerCase(Locale.US).contains(clonesSearchQuery));
                if (!hit) continue;
            }
            shownClones.add(c);
        }
        int openCount = cloneRows.size() - otherCount;
        if (chipClonesOpen != null && chipClonesUpgradable != null && chipClonesOther != null && chipClonesAll != null) {
            chipClonesOpen.setText("openappcc (" + openCount + ")");
            chipClonesUpgradable.setText("Upgradable (" + upgradableCount + ")");
            chipClonesOther.setText("Other Tools (" + otherCount + ")");
            chipClonesAll.setText("All (" + cloneRows.size() + ")");
            styleChip(chipClonesOpen, clonesFilter == 0);
            styleChip(chipClonesUpgradable, clonesFilter == 3);
            styleChip(chipClonesOther, clonesFilter == 1);
            styleChip(chipClonesAll, clonesFilter == 2);
        }
        if (upgradeAllBanner != null && upgradeAllTitle != null && clonesUpgradeAllBtn != null) {
            boolean showBanner = upgradableOpenCount > 0 && clonesFilter != 1;
            upgradeAllBanner.setVisibility(showBanner ? View.VISIBLE : View.GONE);
            if (showBanner) {
                upgradeAllTitle.setText(upgradableOpenCount == 1
                        ? "1 openappcc clone ready to upgrade"
                        : upgradableOpenCount + " openappcc clones ready to upgrade");
                clonesUpgradeAllBtn.setText("Upgrade All (" + upgradableOpenCount + ")");
            }
        }
        tabClones.setText(openCount == 0 ? getString(R.string.tab_clones) : "Clones (" + openCount + ")");
        clonesAdapter.notifyDataSetChanged();
        syncClonesPageState();
    }

    private void applyApksFilter() {
        shownApks.clear();
        for (CreatedApkRow r : createdApks) {
            if (!apksSearchQuery.isEmpty()) {
                boolean hit = r.label.toLowerCase(Locale.US).contains(apksSearchQuery)
                        || r.pkg.toLowerCase(Locale.US).contains(apksSearchQuery)
                        || (r.origPkg != null && r.origPkg.toLowerCase(Locale.US).contains(apksSearchQuery));
                if (!hit) continue;
            }
            shownApks.add(r);
        }
        if (apksAdapter != null) apksAdapter.notifyDataSetChanged();
        syncApksPageState();
    }

    static List<Integer> parseNumbers(String raw, int nextFree, int fallbackCount) {
        LinkedHashSet<Integer> nums = new LinkedHashSet<>();
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty()) {
            for (int i = 0; i < Math.max(1, fallbackCount); i++) nums.add(nextFree + i);
            return new ArrayList<>(nums);
        }
        for (String part : s.split(",")) {
            String t = part.trim();
            if (t.isEmpty()) continue;
            int dash = t.indexOf('-');
            if (dash > 0) {
                try {
                    int a = Integer.parseInt(t.substring(0, dash).trim());
                    int b = Integer.parseInt(t.substring(dash + 1).trim());
                    int lo = Math.max(1, Math.min(a, b));
                    int hi = Math.min(lo + 19, Math.max(a, b));
                    for (int n = lo; n <= hi; n++) nums.add(n);
                } catch (NumberFormatException ignored) {
                }
            } else {
                try {
                    int v = Integer.parseInt(t);
                    if (v >= 1) nums.add(v);
                } catch (NumberFormatException ignored) {
                }
            }
        }
        if (nums.isEmpty()) nums.add(nextFree);
        return new ArrayList<>(nums);
    }

    private void openCloneStudio(AppRow app, File externalApk) {
        openCloneStudio(app, externalApk, null);
    }

    private void openCloneStudio(AppRow app, File externalApk, CloneRow updateTarget) {
        openCloneStudio(app, externalApk, updateTarget, null);
    }

    private void openCloneStudio(AppRow app, File externalApk, CloneRow updateTarget, File preloadedSeed) {
        View view = getLayoutInflater().inflate(R.layout.dialog_clone, null);
        ImageView previewIcon = view.findViewById(R.id.dlgPreviewIcon);
        TextView appNameTv = view.findViewById(R.id.dlgAppName);
        TextView origPkgTv = view.findViewById(R.id.dlgOrigPkg);
        TextView targetPkgTv = view.findViewById(R.id.dlgTargetPkg);
        EditText rangeEt = view.findViewById(R.id.dlgNumberRange);
        EditText labelEt = view.findViewById(R.id.dlgLabel);
        EditText customPkgEt = view.findViewById(R.id.dlgCustomPkg);
        EditText versionNameEt = view.findViewById(R.id.dlgVersionName);
        EditText versionCodeEt = view.findViewById(R.id.dlgVersionCode);
        EditText cloneNoteEt = view.findViewById(R.id.dlgCloneNote);
        EditText badgeTextEt = view.findViewById(R.id.dlgBadgeText);

        Switch swSameLength = view.findViewById(R.id.swSameLength);
        Switch swTintIcon = view.findViewById(R.id.swTintIcon);
        Switch swBadgeIcon = view.findViewById(R.id.swBadgeIcon);
        Switch swMultiColor = view.findViewById(R.id.swMultiColor);
        Switch swFlipIcon = view.findViewById(R.id.swFlipIcon);
        Switch swFlipIconV = view.findViewById(R.id.swFlipIconVertical);
        Switch swInvertIcon = view.findViewById(R.id.swInvertIcon);
        SeekBar sbIconSat = view.findViewById(R.id.sbIconSaturation);
        TextView txtIconSat = view.findViewById(R.id.txtIconSaturation);
        Spinner spRotateIcon = view.findViewById(R.id.spRotateIcon);
        Spinner spBadgeSize = view.findViewById(R.id.spBadgeSize);
        Spinner spIconPadding = view.findViewById(R.id.spIconPadding);
        Switch swRemoveLauncher = view.findViewById(R.id.swRemoveLauncher);
        Switch swSingleProcess = view.findViewById(R.id.swSingleProcess);
        Switch swPatchDex = view.findViewById(R.id.swPatchDex);
        Switch swRenameClasses = view.findViewById(R.id.swRenameClasses);
        Switch swSpoofSig = view.findViewById(R.id.swSpoofSig);
        Switch swKeepDeviceAbi = view.findViewById(R.id.swKeepDeviceAbi);
        Spinner spKeepAbi = view.findViewById(R.id.spKeepAbi);
        Switch swCompressNative = view.findViewById(R.id.swCompressNative);
        Switch swV1Only = view.findViewById(R.id.swV1SigningOnly);
        Switch swExportOnly = view.findViewById(R.id.swExportOnly);
        Switch swStripUid = view.findViewById(R.id.swStripSharedUid);
        Spinner spMinSdk = view.findViewById(R.id.spMinSdk);
        Spinner spInstallLocation = view.findViewById(R.id.spInstallLocation);
        Switch swLargeHeap = view.findViewById(R.id.swLargeHeap);
        Button btnPickCustomIcon = view.findViewById(R.id.btnPickCustomIcon);
        pendingCustomIconFile = null;
        pendingCustomIconBtn = btnPickCustomIcon;
        Button btnPickSeedData = view.findViewById(R.id.btnPickSeedData);
        pendingSeedDataFile = preloadedSeed;
        pendingSeedDataBtn = btnPickSeedData;
        if (preloadedSeed != null) {
            btnPickSeedData.setText("Initial App Data (.zip): Selected (tap to clear)");
        }
        btnPickSeedData.setOnClickListener(v -> {
            if (pendingSeedDataFile != null) {
                cleanupTempPickedSeed(pendingSeedDataFile);
                pendingSeedDataFile = null;
                btnPickSeedData.setText("Initial App Data (.zip): None");
                Toast.makeText(this, "Cleared initial app data archive", Toast.LENGTH_SHORT).show();
            } else {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*");
                startActivityForResult(i, REQ_PICK_SEED_DATA);
            }
        });

        Switch swStandalone = view.findViewById(R.id.swStandalone);
        Switch swNoAuto = view.findViewById(R.id.swNoAutostart);
        Switch swNoWid = view.findViewById(R.id.swNoWidgets);
        Switch swNoDef = view.findViewById(R.id.swNoAppDefaults);
        Switch swNoWear = view.findViewById(R.id.swNoWearable);
        Switch swNoCrash = view.findViewById(R.id.swNoCrash);
        Switch swExRec = view.findViewById(R.id.swExcludeRecents);
        Switch swNoBack = view.findViewById(R.id.swNoBackup);
        Switch swDebug = view.findViewById(R.id.swDebuggable);
        Switch swSpoofAndroidId = view.findViewById(R.id.swSpoofAndroidId);
        Spinner spScreenshots = view.findViewById(R.id.spScreenshots);
        EditText customLocaleEt = view.findViewById(R.id.dlgCustomLocale);
        EditText customModelEt = view.findViewById(R.id.dlgCustomModel);
        Spinner spRotation = view.findViewById(R.id.spRotation);
        Spinner spSupportsRtl = view.findViewById(R.id.spSupportsRtl);
        Switch swMaxAspect = view.findViewById(R.id.swMaxAspect);
        Switch swResizeable = view.findViewById(R.id.swResizeable);
        Switch swDisableHwAccel = view.findViewById(R.id.swDisableHwAccel);
        Switch swStripInternet = view.findViewById(R.id.swStripInternet);
        Switch swStripNotif = view.findViewById(R.id.swStripNotif);
        Switch swNoCleartext = view.findViewById(R.id.swNoCleartext);
        Switch swTrustUserCa = view.findViewById(R.id.swTrustUserCa);
        Switch swExposeDocs = view.findViewById(R.id.swExposeDocs);
        Switch swWebViewOptOut = view.findViewById(R.id.swWebViewOptOut);
        Switch swStripCameraMic = view.findViewById(R.id.swStripCameraMic);
        Switch swStripWakeNfcUsb = view.findViewById(R.id.swStripWakeNfcUsb);
        Switch swNoRelayout = view.findViewById(R.id.swNoRelayout);
        Switch swShowLockScreen = view.findViewById(R.id.swShowLockScreen);
        Switch swEnablePip = view.findViewById(R.id.swEnablePip);
        Switch swKeepScreenOn = view.findViewById(R.id.swKeepScreenOn);
        Switch swImmersive = view.findViewById(R.id.swImmersive);
        Switch swClearOnExit = view.findViewById(R.id.swClearOnExit);
        Switch swForceCloseExit = view.findViewById(R.id.swForceCloseExit);
        Switch swBiometricLock = view.findViewById(R.id.swBiometricLock);
        EditText lockPinEt = view.findViewById(R.id.dlgLockPin);
        Switch swWebViewDebug = view.findViewById(R.id.swWebViewDebug);
        EditText jvmProxyEt = view.findViewById(R.id.dlgJvmProxy);
        EditText buildPropsEt = view.findViewById(R.id.dlgBuildProps);

        Spinner spDocLaunch = view.findViewById(R.id.spDocLaunchMode);
        EditText statusBarColorEt = view.findViewById(R.id.dlgStatusBarColor);
        View swatchStatusBar = view.findViewById(R.id.swatchStatusBar);
        EditText navBarColorEt = view.findViewById(R.id.dlgNavBarColor);
        View swatchNavBar = view.findViewById(R.id.swatchNavBar);
        SeekBar sbBrightness = view.findViewById(R.id.sbBrightness);
        TextView txtBrightness = view.findViewById(R.id.txtBrightness);
        SeekBar sbFontScale = view.findViewById(R.id.sbFontScale);
        TextView txtFontScale = view.findViewById(R.id.txtFontScale);
        EditText welcomeMsgEt = view.findViewById(R.id.dlgWelcomeMsg);
        EditText customUaEt = view.findViewById(R.id.dlgCustomUserAgent);
        Switch swDisableCustomTabs = view.findViewById(R.id.swDisableCustomTabs);
        EditText expiryDateEt = view.findViewById(R.id.dlgExpiryDate);
        Switch swIncognitoKb = view.findViewById(R.id.swIncognitoKb);
        EditText clipTimeoutEt = view.findViewById(R.id.dlgClipboardTimeout);
        Switch swConfirmExit = view.findViewById(R.id.swConfirmExit);
        Switch swMinimizeBack = view.findViewById(R.id.swMinimizeOnBack);
        EditText exitTimerEt = view.findViewById(R.id.dlgExitTimerMin);
        Switch swMuteNotifs = view.findViewById(R.id.swMuteNotifs);
        Switch swIgnoreCrashes = view.findViewById(R.id.swIgnoreCrashes);
        Switch swNoStrictMode = view.findViewById(R.id.swDisableStrictMode);

        final GradientDrawable statusSwatchBg = new GradientDrawable();
        statusSwatchBg.setShape(GradientDrawable.OVAL);
        statusSwatchBg.setStroke(dp(1), getColor(R.color.border_input));
        swatchStatusBar.setBackground(statusSwatchBg);
        final GradientDrawable navSwatchBg = new GradientDrawable();
        navSwatchBg.setShape(GradientDrawable.OVAL);
        navSwatchBg.setStroke(dp(1), getColor(R.color.border_input));
        swatchNavBar.setBackground(navSwatchBg);

        ArrayAdapter<String> iconRotAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"0°", "90°", "180°", "270°"});
        iconRotAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spRotateIcon.setAdapter(iconRotAdp);

        final int[] badgeScaleVals = {70, 85, 100, 115};
        ArrayAdapter<String> badgeSizeAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"Small (70%)", "Normal (85%)", "Large (100%)", "XL (115%)"});
        badgeSizeAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spBadgeSize.setAdapter(badgeSizeAdp);

        final int[] paddingVals = {0, 5, 10, 15, 20, 25};
        ArrayAdapter<String> padAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"0%", "5%", "10%", "15%", "20%", "25%"});
        padAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spIconPadding.setAdapter(padAdp);

        final String[] abiVals = {null, "device", "arm64-v8a", "armeabi-v7a", "x86_64"};
        ArrayAdapter<String> abiAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"All ABIs", "Device Primary", "arm64-v8a", "armeabi-v7a", "x86_64"});
        abiAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spKeepAbi.setAdapter(abiAdp);

        ArrayAdapter<String> instLocAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"No change", "Auto (0)", "Prefer External (2)"});
        instLocAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spInstallLocation.setAdapter(instLocAdp);

        ArrayAdapter<String> rtlAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"No change", "True", "False"});
        rtlAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spSupportsRtl.setAdapter(rtlAdp);

        ArrayAdapter<String> sdkAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"Off (keep)", "API 31 (Android 12)", "API 34 (Android 14)"});
        sdkAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spMinSdk.setAdapter(sdkAdp);

        ArrayAdapter<String> rotAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"Off", "Portrait", "Landscape"});
        rotAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spRotation.setAdapter(rotAdp);

        ArrayAdapter<String> shotAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"Default", "Allow", "Block"});
        shotAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spScreenshots.setAdapter(shotAdp);

        final String[] docLaunchVals = {null, "intoExisting", "always", "never"};
        ArrayAdapter<String> docLaunchAdp = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item,
                new String[]{"No change", "Into Existing", "Always", "Never"});
        docLaunchAdp.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spDocLaunch.setAdapter(docLaunchAdp);

        final Cloner.Options[] currentOptsRef = new Cloner.Options[1];
        Cloner.Options initOpts = updateTarget != null
                ? loadAppOptions(updateTarget.pkg, app.pkg)
                : loadAppOptions(app.pkg, null);
        currentOptsRef[0] = initOpts;
        Runnable syncSwatches = () -> {
            updateColorSwatch(statusSwatchBg, statusBarColorEt.getText().toString().trim());
            updateColorSwatch(navSwatchBg, navBarColorEt.getText().toString().trim());
        };
        java.util.function.Consumer<Cloner.Options> applyControls = (o) -> {
            currentOptsRef[0] = o;
            swSameLength.setChecked(o.sameLength);
            swTintIcon.setChecked(o.tintIcon);
            swBadgeIcon.setChecked(o.badgeIcon);
            swMultiColor.setChecked(o.multiColor);
            swFlipIcon.setChecked(o.flipIcon);
            swFlipIconV.setChecked(o.flipIconVertical);
            swInvertIcon.setChecked(o.invertIcon);
            int satClamped = Math.max(0, Math.min(200, o.iconSaturation));
            sbIconSat.setProgress(satClamped);
            txtIconSat.setText(satClamped + "%");
            spRotateIcon.setSelection(Math.max(0, Math.min(3, (o.rotateIcon / 90) % 4)));
            badgeTextEt.setText(o.badgeText != null ? o.badgeText : "");
            versionNameEt.setText(o.customVersionName != null ? o.customVersionName : "");
            versionCodeEt.setText(o.customVersionCode != null ? o.customVersionCode : "");
            cloneNoteEt.setText(o.cloneNote != null ? o.cloneNote : "");
            int bsIdx = 1;
            for (int bi = 0; bi < badgeScaleVals.length; bi++) {
                if (badgeScaleVals[bi] == o.badgeScale) {
                    bsIdx = bi;
                    break;
                }
            }
            spBadgeSize.setSelection(bsIdx);
            int abiIdx = 0;
            if (o.keepAbi != null && !o.keepAbi.isEmpty()) {
                for (int ai = 2; ai < abiVals.length; ai++) {
                    if (o.keepAbi.equals(abiVals[ai])) {
                        abiIdx = ai;
                        break;
                    }
                }
            } else if (o.keepDeviceAbiOnly) {
                abiIdx = 1;
            }
            spKeepAbi.setSelection(abiIdx);
            spInstallLocation.setSelection(o.installLocation == 0 ? 1 : (o.installLocation == 2 ? 2 : 0));
            swLargeHeap.setChecked(o.largeHeap);
            swPatchDex.setChecked(o.patchDex);
            swRenameClasses.setChecked(o.renameClasses);
            swSpoofSig.setChecked(o.spoofSignature);
            swSpoofAndroidId.setChecked(o.spoofAndroidId);
            swKeepDeviceAbi.setChecked(o.keepDeviceAbiOnly);
            swCompressNative.setChecked(o.compressNativeLibs);
            swV1Only.setChecked(o.v1SigningOnly);
            swStripUid.setChecked(o.stripSharedUid);
            spMinSdk.setSelection(o.minTargetSdk == 31 ? 1 : (o.minTargetSdk == 34 ? 2 : 0));
            swStandalone.setChecked(o.standalone);
            swNoAuto.setChecked(o.noAutostart);
            swNoWid.setChecked(o.noWidgets);
            swNoDef.setChecked(o.noAppDefaults);
            swNoWear.setChecked(o.noWearable);
            swNoCrash.setChecked(o.noCrashReporters);
            swExRec.setChecked(o.excludeRecents);
            swNoBack.setChecked(o.noBackup);
            swDebug.setChecked(o.debuggable);
            spScreenshots.setSelection("allow".equals(o.screenshotMode) ? 1 : ("block".equals(o.screenshotMode) ? 2 : 0));
            customLocaleEt.setText(o.customLocale != null ? o.customLocale : "");
            customModelEt.setText(o.customModel != null ? o.customModel : "");
            spRotation.setSelection("portrait".equals(o.rotationLock) ? 1 : ("landscape".equals(o.rotationLock) ? 2 : 0));
            spSupportsRtl.setSelection("true".equals(o.supportsRtl) ? 1 : ("false".equals(o.supportsRtl) ? 2 : 0));
            int dlIdx = 0;
            for (int di = 1; di < docLaunchVals.length; di++) {
                if (docLaunchVals[di].equals(o.documentLaunchMode)) {
                    dlIdx = di;
                    break;
                }
            }
            spDocLaunch.setSelection(dlIdx);
            statusBarColorEt.setText(o.statusBarColor != null ? o.statusBarColor : "");
            navBarColorEt.setText(o.navBarColor != null ? o.navBarColor : "");
            syncSwatches.run();
            int briProg = (o.screenBrightness >= 1 && o.screenBrightness <= 100) ? o.screenBrightness : 0;
            sbBrightness.setProgress(briProg);
            txtBrightness.setText(briProg == 0 ? "Default" : (briProg + "%"));
            int fsClamped = Math.max(75, Math.min(150, o.fontScalePct));
            sbFontScale.setProgress(fsClamped - 75);
            txtFontScale.setText(fsClamped + "%");
            welcomeMsgEt.setText(o.welcomeMessage != null ? o.welcomeMessage : "");
            customUaEt.setText(o.customUserAgent != null ? o.customUserAgent : "");
            swDisableCustomTabs.setChecked(o.disableCustomTabs);
            expiryDateEt.setText(o.expiryDate != null ? o.expiryDate : "");
            swIncognitoKb.setChecked(o.incognitoKeyboard);
            clipTimeoutEt.setText(o.clipboardTimeoutSec > 0 ? String.valueOf(o.clipboardTimeoutSec) : "");
            swConfirmExit.setChecked(o.confirmExit);
            swMinimizeBack.setChecked(o.minimizeOnBack);
            exitTimerEt.setText(o.exitTimerMinutes > 0 ? String.valueOf(o.exitTimerMinutes) : "");
            swMuteNotifs.setChecked(o.muteNotifications);
            swIgnoreCrashes.setChecked(o.ignoreCrashes);
            swNoStrictMode.setChecked(o.disableStrictMode);
            swMaxAspect.setChecked(o.maxAspect);
            swResizeable.setChecked(o.resizeableActivity);
            swDisableHwAccel.setChecked(o.disableHardwareAccel);
            swStripInternet.setChecked(o.stripInternet);
            swStripNotif.setChecked(o.stripNotifications);
            swNoCleartext.setChecked(o.noCleartextTraffic);
            swTrustUserCa.setChecked(o.trustUserCa);
            swExposeDocs.setChecked(o.exposeDocumentsProvider);
            swWebViewOptOut.setChecked(o.webViewOptOut);
            int padIdx = 0;
            for (int pi = 0; pi < paddingVals.length; pi++) {
                if (paddingVals[pi] == o.iconPadding) {
                    padIdx = pi;
                    break;
                }
            }
            spIconPadding.setSelection(padIdx);
            swRemoveLauncher.setChecked(o.removeLauncherIcon);
            swSingleProcess.setChecked(o.singleProcess);
            swStripCameraMic.setChecked(o.stripCameraMic);
            swStripWakeNfcUsb.setChecked(o.stripWakeNfcUsb);
            swNoRelayout.setChecked(o.noRelayoutOnRotate);
            swShowLockScreen.setChecked(o.showOnLockScreen);
            swEnablePip.setChecked(o.enablePip);
            swKeepScreenOn.setChecked(o.keepScreenOn);
            swImmersive.setChecked(o.immersiveMode);
            swClearOnExit.setChecked(o.clearCacheOnExit);
            swForceCloseExit.setChecked(o.forceCloseOnExit);
            swBiometricLock.setChecked(o.biometricLock);
            lockPinEt.setText("");
            lockPinEt.setHint(o.lockPinHash != null && !o.lockPinHash.isEmpty()
                    ? "App Lock PIN set (enter new or 'clear')"
                    : "App Lock PIN/Password (blank = none)");
            swWebViewDebug.setChecked(o.webViewDebug);
            jvmProxyEt.setText(o.jvmProxy != null ? o.jvmProxy : "");
            buildPropsEt.setText(o.buildProps != null ? o.buildProps : "");
        };
        applyControls.accept(initOpts);
        if (updateTarget != null) {
            rangeEt.setText(String.valueOf(updateTarget.cloneNum));
            labelEt.setText(updateTarget.label);
            customPkgEt.setText(updateTarget.pkg);
            boolean hasExplicitSigPref = prefs.contains("app:" + updateTarget.pkg + ":spoofSignature")
                    || prefs.contains("app:" + app.pkg + ":spoofSignature");
            if (!hasExplicitSigPref && (updateTarget.hasSpoofSig || updateTarget.isOtherTool)) {
                swSpoofSig.setChecked(true);
            }
        }

        int nextFree = updateTarget != null ? updateTarget.cloneNum : Math.max(1, app.highestCloneNum + 1);
        appNameTv.setText(app.label);
        origPkgTv.setText(app.pkg);

        Runnable refreshPreview = () -> {
            List<Integer> nums = parseNumbers(rangeEt.getText().toString(), nextFree, 1);
            int previewNum = nums.get(0);
            String customPkg = customPkgEt.getText().toString().trim();
            if (!customPkg.isEmpty()) {
                if (isValidPackage(customPkg)) {
                    targetPkgTv.setText("-> " + customPkg);
                } else {
                    targetPkgTv.setText("Invalid custom package ID");
                }
            } else {
                try {
                    String tgt = Cloner.generatePackage(app.pkg, previewNum, swSameLength.isChecked());
                    targetPkgTv.setText("-> " + tgt + (nums.size() > 1 ? " (+" + (nums.size() - 1) + " more)" : ""));
                } catch (Exception ex) {
                    targetPkgTv.setText("Invalid package: " + ex.getMessage());
                }
            }
            boolean tint = swTintIcon.isChecked();
            boolean badge = swBadgeIcon.isChecked();
            boolean multi = swMultiColor.isChecked();
            boolean flip = swFlipIcon.isChecked();
            boolean flipV = swFlipIconV.isChecked();
            boolean invert = swInvertIcon.isChecked();
            int sat = sbIconSat.getProgress();
            int rotDeg = spRotateIcon.getSelectedItemPosition() * 90;
            String bText = badgeTextEt.getText().toString().trim();
            boolean drawBadge = badge || !bText.isEmpty();
            int padPos = spIconPadding.getSelectedItemPosition();
            int padPct = (padPos >= 0 && padPos < paddingVals.length) ? paddingVals[padPos] : 0;
            Drawable baseIcon = app.icon;
            if (pendingCustomIconFile != null && pendingCustomIconFile.isFile()) {
                Bitmap cBmp = android.graphics.BitmapFactory.decodeFile(pendingCustomIconFile.getAbsolutePath());
                if (cBmp != null) baseIcon = new android.graphics.drawable.BitmapDrawable(getResources(), cBmp);
            }
            if ((tint || drawBadge || flip || flipV || invert || sat != 100 || rotDeg != 0 || padPct > 0 || pendingCustomIconFile != null) && baseIcon != null) {
                int bsPos = spBadgeSize.getSelectedItemPosition();
                int badgeScale = (bsPos >= 0 && bsPos < badgeScaleVals.length)
                        ? badgeScaleVals[bsPos] : Icon.DEFAULT_BADGE_SCALE;
                Bitmap bmp = Icon.paintBitmap(baseIcon, previewNum, Cloner.ICON_STRENGTH, drawBadge, tint, flip, rotDeg, bText, multi, badgeScale, padPct, sat, invert, flipV);
                if (bmp != null) previewIcon.setImageBitmap(bmp);
                else previewIcon.setImageDrawable(baseIcon);
            } else {
                previewIcon.setImageDrawable(baseIcon);
            }
        };

        TextView cNext = view.findViewById(R.id.dlgChipNext);
        TextView c1 = view.findViewById(R.id.dlgChip1);
        TextView c2 = view.findViewById(R.id.dlgChip2);
        TextView c3 = view.findViewById(R.id.dlgChip3);
        TextView c13 = view.findViewById(R.id.dlgChip13);
        TextView[] chips = {cNext, c1, c2, c3, c13};
        String[] chipVals = {"", "1", "2", "3", "1-3"};
        for (int i = 0; i < chips.length; i++) {
            final int idx = i;
            chips[i].setOnClickListener(v -> {
                for (int j = 0; j < chips.length; j++) styleChip(chips[j], j == idx);
                rangeEt.setText(chipVals[idx]);
                if (updateTarget != null && updateTarget.pkg.equals(customPkgEt.getText().toString().trim())
                        && !String.valueOf(updateTarget.cloneNum).equals(chipVals[idx])) {
                    customPkgEt.setText("");
                }
                refreshPreview.run();
            });
        }

        TextWatcher previewWatcher = new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { refreshPreview.run(); }
        };
        rangeEt.addTextChangedListener(previewWatcher);
        customPkgEt.addTextChangedListener(previewWatcher);
        badgeTextEt.addTextChangedListener(previewWatcher);
        swSameLength.setOnCheckedChangeListener((b, c) -> refreshPreview.run());
        swTintIcon.setOnCheckedChangeListener((b, c) -> refreshPreview.run());
        swBadgeIcon.setOnCheckedChangeListener((b, c) -> refreshPreview.run());
        swMultiColor.setOnCheckedChangeListener((b, c) -> refreshPreview.run());
        swFlipIcon.setOnCheckedChangeListener((b, c) -> refreshPreview.run());
        swFlipIconV.setOnCheckedChangeListener((b, c) -> refreshPreview.run());
        swInvertIcon.setOnCheckedChangeListener((b, c) -> refreshPreview.run());
        sbIconSat.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar sb, int p, boolean fromUser) {
                txtIconSat.setText(p + "%");
                if (fromUser) refreshPreview.run();
            }
            @Override public void onStartTrackingTouch(SeekBar sb) {}
            @Override public void onStopTrackingTouch(SeekBar sb) { refreshPreview.run(); }
        });
        sbBrightness.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar sb, int p, boolean fromUser) {
                txtBrightness.setText(p == 0 ? "Default" : (p + "%"));
            }
            @Override public void onStartTrackingTouch(SeekBar sb) {}
            @Override public void onStopTrackingTouch(SeekBar sb) {}
        });
        sbFontScale.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar sb, int p, boolean fromUser) {
                txtFontScale.setText((75 + p) + "%");
            }
            @Override public void onStartTrackingTouch(SeekBar sb) {}
            @Override public void onStopTrackingTouch(SeekBar sb) {}
        });
        TextWatcher swatchWatcher = new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { syncSwatches.run(); }
        };
        statusBarColorEt.addTextChangedListener(swatchWatcher);
        navBarColorEt.addTextChangedListener(swatchWatcher);
        swExposeDocs.setOnClickListener(v -> {
            if (!swExposeDocs.isChecked()) return;
            new AlertDialog.Builder(this)
                    .setTitle("Expose Clone Data in Files App?")
                    .setMessage("This adds a DocumentsProvider protected by MANAGE_DOCUMENTS so the system Files app can read, create, and delete this clone's internal/external app data. Only enable for apps you need to inspect or back up.")
                    .setPositiveButton("Enable", null)
                    .setNegativeButton("Cancel", (d, w) -> swExposeDocs.setChecked(false))
                    .setOnCancelListener(d -> swExposeDocs.setChecked(false))
                    .show();
        });
        spRotateIcon.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View v, int pos, long id) { refreshPreview.run(); }
            @Override public void onNothingSelected(AdapterView<?> parent) {}
        });
        spBadgeSize.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View v, int pos, long id) { refreshPreview.run(); }
            @Override public void onNothingSelected(AdapterView<?> parent) {}
        });
        spIconPadding.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View v, int pos, long id) { refreshPreview.run(); }
            @Override public void onNothingSelected(AdapterView<?> parent) {}
        });
        final StudioBlock[] blocks = {
                new StudioBlock(view.findViewById(R.id.blkIdentityHeader), view.findViewById(R.id.blkIdentityBody),
                        view.findViewById(R.id.blkIdentityCount), view.findViewById(R.id.blkIdentityChevron), true),
                new StudioBlock(view.findViewById(R.id.blkIconHeader), view.findViewById(R.id.blkIconBody),
                        view.findViewById(R.id.blkIconCount), view.findViewById(R.id.blkIconChevron), true),
                new StudioBlock(view.findViewById(R.id.blkPkgHeader), view.findViewById(R.id.blkPkgBody),
                        view.findViewById(R.id.blkPkgCount), view.findViewById(R.id.blkPkgChevron), false),
                new StudioBlock(view.findViewById(R.id.blkDisplayHeader), view.findViewById(R.id.blkDisplayBody),
                        view.findViewById(R.id.blkDisplayCount), view.findViewById(R.id.blkDisplayChevron), false),
                new StudioBlock(view.findViewById(R.id.blkPrivacyHeader), view.findViewById(R.id.blkPrivacyBody),
                        view.findViewById(R.id.blkPrivacyCount), view.findViewById(R.id.blkPrivacyChevron), false),
                new StudioBlock(view.findViewById(R.id.blkLifecycleHeader), view.findViewById(R.id.blkLifecycleBody),
                        view.findViewById(R.id.blkLifecycleCount), view.findViewById(R.id.blkLifecycleChevron), false)
        };
        EditText optFilterEt = view.findViewById(R.id.dlgOptionFilter);
        View optFilterClear = view.findViewById(R.id.dlgOptionFilterClear);
        TextView chipActiveOnly = view.findViewById(R.id.chipActiveOnly);
        View filterEmptyWrap = view.findViewById(R.id.dlgFilterEmptyWrap);
        View filterResetBtn = view.findViewById(R.id.dlgFilterResetBtn);
        final boolean[] activeOnlyFlag = {false};
        final int[] defaultScaleIdx = {1};
        for (int bi = 0; bi < badgeScaleVals.length; bi++) {
            if (badgeScaleVals[bi] == Icon.DEFAULT_BADGE_SCALE) {
                defaultScaleIdx[0] = bi;
                break;
            }
        }
        final Cloner.Options baseDef = defaultOptions();
        Runnable refreshBlockStates = () -> {
            String q = optFilterEt.getText() == null ? "" : optFilterEt.getText().toString().trim().toLowerCase(Locale.US);
            if (optFilterClear != null) optFilterClear.setVisibility(q.isEmpty() ? View.GONE : View.VISIBLE);
            boolean filtering = !q.isEmpty() || activeOnlyFlag[0];
            int totalHits = 0;
            for (int bi = 0; bi < blocks.length; bi++) {
                StudioBlock blk = blocks[bi];
                View card = blk.header != null && blk.header.getParent() instanceof View
                        ? (View) blk.header.getParent() : null;
                int activeCount = countActiveInBlock(blk.body, baseDef, defaultScaleIdx[0],
                        currentOptsRef[0] != null ? currentOptsRef[0].lockPinHash : null,
                        pendingCustomIconFile != null, pendingSeedDataFile != null);
                if (filtering) {
                    int hits = filterBlockRows(blk.body, q, activeOnlyFlag[0], baseDef, defaultScaleIdx[0],
                            currentOptsRef[0] != null ? currentOptsRef[0].lockPinHash : null,
                            pendingCustomIconFile != null, pendingSeedDataFile != null);
                    totalHits += hits;
                    if (card != null) card.setVisibility(hits > 0 ? View.VISIBLE : View.GONE);
                    blk.setExpanded(hits > 0);
                    blk.countPill.setText(hits == 1 ? "1 hit" : hits + " hits");
                } else {
                    if (card != null) card.setVisibility(View.VISIBLE);
                    filterBlockRows(blk.body, "", false, baseDef, defaultScaleIdx[0],
                            currentOptsRef[0] != null ? currentOptsRef[0].lockPinHash : null,
                            pendingCustomIconFile != null, pendingSeedDataFile != null);
                    blk.setExpanded(blk.expanded);
                    blk.countPill.setText(activeCount + " active");
                }
            }
            if (filterEmptyWrap != null) {
                filterEmptyWrap.setVisibility(filtering && totalHits == 0 ? View.VISIBLE : View.GONE);
            }
        };
        if (filterResetBtn != null) {
            filterResetBtn.setOnClickListener(v -> {
                activeOnlyFlag[0] = false;
                styleChip(chipActiveOnly, false);
                optFilterEt.setText("");
                for (int bi = 0; bi < blocks.length; bi++) {
                    blocks[bi].expanded = bi < 2;
                }
                refreshBlockStates.run();
            });
        }
        for (StudioBlock blk : blocks) {
            blk.header.setOnClickListener(v -> {
                boolean next = blk.body.getVisibility() != View.VISIBLE;
                blk.expanded = next;
                blk.setExpanded(next);
            });
        }
        chipActiveOnly.setOnClickListener(v -> {
            activeOnlyFlag[0] = !activeOnlyFlag[0];
            styleChip(chipActiveOnly, activeOnlyFlag[0]);
            if (!activeOnlyFlag[0] && optFilterEt.getText().toString().trim().isEmpty()) {
                for (StudioBlock blk : blocks) blk.expanded = blk.defaultExpanded;
            }
            refreshBlockStates.run();
        });
        optFilterClear.setOnClickListener(v -> optFilterEt.setText(""));
        optFilterEt.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                if (s == null || s.toString().trim().isEmpty()) {
                    if (!activeOnlyFlag[0]) {
                        for (StudioBlock blk : blocks) blk.expanded = blk.defaultExpanded;
                    }
                }
                refreshBlockStates.run();
            }
        });
        view.findViewById(R.id.btnCopyFrom).setOnClickListener(v ->
                showCopyFromDialog(app.pkg, updateTarget != null ? updateTarget.pkg : null, copied -> {
                    applyControls.accept(copied);
                    refreshPreview.run();
                    refreshBlockStates.run();
                }));

        Button btnSuggested = view.findViewById(R.id.btnApplySuggested);
        String presetTag = suggestedPresetLabel(app.pkg);
        btnSuggested.setText("Suggested (" + presetTag + ")");
        btnSuggested.setOnClickListener(v -> {
            Cloner.Options rec = buildSuggestedOptions(app.pkg);
            applyControls.accept(rec);
            refreshPreview.run();
            refreshBlockStates.run();
            Toast.makeText(this, "Applied " + presetTag + " suggested settings", Toast.LENGTH_SHORT).show();
        });
        view.findViewById(R.id.btnPresetMinimal).setOnClickListener(v -> {
            Cloner.Options m = new Cloner.Options();
            m.badgeScale = prefs.getInt("badgeScale", Icon.DEFAULT_BADGE_SCALE);
            applyControls.accept(m);
            refreshPreview.run();
            refreshBlockStates.run();
            Toast.makeText(this, "Applied Minimal preset", Toast.LENGTH_SHORT).show();
        });
        view.findViewById(R.id.btnPresetPrivacy).setOnClickListener(v -> {
            Cloner.Options pv = new Cloner.Options();
            pv.badgeScale = prefs.getInt("badgeScale", Icon.DEFAULT_BADGE_SCALE);
            pv.spoofSignature = true;
            pv.spoofAndroidId = true;
            pv.noCrashReporters = true;
            pv.noAutostart = true;
            pv.noBackup = true;
            pv.excludeRecents = true;
            pv.noCleartextTraffic = true;
            pv.webViewOptOut = true;
            pv.screenshotMode = "block";
            pv.incognitoKeyboard = true;
            pv.clipboardTimeoutSec = 60;
            applyControls.accept(pv);
            refreshPreview.run();
            refreshBlockStates.run();
            Toast.makeText(this, "Applied Privacy preset", Toast.LENGTH_SHORT).show();
        });
        view.findViewById(R.id.btnResetAppDefaults).setOnClickListener(v -> {
            resetAppOptions(app.pkg);
            if (updateTarget != null) resetAppOptions(updateTarget.pkg);
            applyControls.accept(defaultOptions());
            refreshPreview.run();
            refreshBlockStates.run();
            appsAdapter.notifyDataSetChanged();
            Toast.makeText(this, "Reset settings for " + (updateTarget != null ? updateTarget.label : app.label) + " to defaults", Toast.LENGTH_SHORT).show();
        });
        refreshPreview.run();
        refreshBlockStates.run();

        AlertDialog dlg = new AlertDialog.Builder(this)
                .setTitle(updateTarget != null
                        ? (updateTarget.isOtherTool ? "Upgrade to openappcc #" + updateTarget.cloneNum : "Upgrade / Edit #" + updateTarget.cloneNum)
                        : "Clone Studio")
                .setView(view)
                .setNegativeButton("Cancel", null)
                .setNeutralButton("Doctor", null)
                .setPositiveButton(updateTarget != null
                        ? (updateTarget.isOtherTool ? "Build & Upgrade" : "Upgrade & Install")
                        : "Clone & Install", null)
                .create();

        pendingCustomIconRefresh = refreshPreview;
        btnPickCustomIcon.setOnClickListener(v -> {
            if (pendingCustomIconFile != null) {
                cleanupTempPickedSeed(pendingCustomIconFile);
                pendingCustomIconFile = null;
                btnPickCustomIcon.setText("Custom Icon Image: Default");
                refreshPreview.run();
                Toast.makeText(this, "Cleared custom icon", Toast.LENGTH_SHORT).show();
            } else {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("image/*");
                startActivityForResult(i, REQ_PICK_CUSTOM_ICON);
            }
        });

        dlg.setOnDismissListener(d -> {
            if (pendingSeedDataBtn == btnPickSeedData) {
                pendingSeedDataBtn = null;
            }
            if (pendingSeedDataFile != null) {
                cleanupTempPickedSeed(pendingSeedDataFile);
                pendingSeedDataFile = null;
            }
            if (pendingCustomIconBtn == btnPickCustomIcon) {
                pendingCustomIconBtn = null;
                pendingCustomIconRefresh = null;
            }
            if (pendingCustomIconFile != null) {
                cleanupTempPickedSeed(pendingCustomIconFile);
                pendingCustomIconFile = null;
            }
        });

        dlg.setOnShowListener(d -> {
            Button posBtn = dlg.getButton(AlertDialog.BUTTON_POSITIVE);
            Runnable syncPosLabel = () -> posBtn.setText(swExportOnly.isChecked()
                    ? (updateTarget != null ? "Build & Export" : "Clone & Export")
                    : (updateTarget != null ? (updateTarget.isOtherTool ? "Build & Upgrade" : "Upgrade & Install") : "Clone & Install"));
            syncPosLabel.run();
            swExportOnly.setOnCheckedChangeListener((b, c) -> syncPosLabel.run());
            dlg.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
                File f = externalApk != null ? externalApk : new File(app.sourceDir);
                showDoctorDialog(app.label, f, externalApk != null ? null : app.splitDirs);
            });
            posBtn.setOnClickListener(v -> {
                String customPkg = customPkgEt.getText().toString().trim();
                if (!customPkg.isEmpty() && !isValidPackage(customPkg)) {
                    Toast.makeText(this, "Invalid custom package ID: " + customPkg, Toast.LENGTH_LONG).show();
                    return;
                }
                List<Integer> nums = customPkg.isEmpty()
                        ? parseNumbers(rangeEt.getText().toString(), nextFree, 1)
                        : Collections.singletonList(parseNumbers(rangeEt.getText().toString(), nextFree, 1).get(0));
                String customLbl = labelEt.getText().toString().trim();
                Cloner.Options opts = new Cloner.Options();
                opts.sameLength = swSameLength.isChecked();
                opts.tintIcon = swTintIcon.isChecked();
                opts.badgeIcon = swBadgeIcon.isChecked();
                int bsSel = spBadgeSize.getSelectedItemPosition();
                opts.badgeScale = (bsSel >= 0 && bsSel < badgeScaleVals.length)
                        ? badgeScaleVals[bsSel] : prefs.getInt("badgeScale", Icon.DEFAULT_BADGE_SCALE);
                opts.multiColor = swMultiColor.isChecked();
                opts.flipIcon = swFlipIcon.isChecked();
                opts.flipIconVertical = swFlipIconV.isChecked();
                opts.invertIcon = swInvertIcon.isChecked();
                opts.iconSaturation = Math.max(0, Math.min(200, sbIconSat.getProgress()));
                opts.rotateIcon = spRotateIcon.getSelectedItemPosition() * 90;
                opts.badgeText = badgeTextEt.getText().toString().trim();
                opts.customVersionName = versionNameEt.getText().toString().trim();
                opts.customVersionCode = versionCodeEt.getText().toString().trim();
                opts.cloneNote = cloneNoteEt.getText().toString().trim();
                if (!customPkg.isEmpty()) opts.overridePackage = customPkg;
                opts.patchDex = swPatchDex.isChecked();
                opts.renameClasses = swRenameClasses.isChecked();
                opts.spoofSignature = swSpoofSig.isChecked();
                int abiSel = spKeepAbi.getSelectedItemPosition();
                opts.keepDeviceAbiOnly = (abiSel == 1) || (abiSel == 0 && swKeepDeviceAbi.isChecked());
                opts.keepAbi = (abiSel >= 2 && abiSel < abiVals.length) ? abiVals[abiSel] : null;
                opts.compressNativeLibs = swCompressNative.isChecked();
                opts.v1SigningOnly = swV1Only.isChecked();
                opts.stripSharedUid = swStripUid.isChecked();
                int instLocSel = spInstallLocation.getSelectedItemPosition();
                opts.installLocation = instLocSel == 1 ? 0 : (instLocSel == 2 ? 2 : -1);
                opts.largeHeap = swLargeHeap.isChecked();
                int sdkSel = spMinSdk.getSelectedItemPosition();
                opts.minTargetSdk = sdkSel == 1 ? 31 : (sdkSel == 2 ? 34 : 0);
                opts.standalone = swStandalone.isChecked();
                opts.noAutostart = swNoAuto.isChecked();
                opts.noWidgets = swNoWid.isChecked();
                opts.noAppDefaults = swNoDef.isChecked();
                opts.noWearable = swNoWear.isChecked();
                opts.noCrashReporters = swNoCrash.isChecked();
                opts.excludeRecents = swExRec.isChecked();
                opts.noBackup = swNoBack.isChecked();
                opts.debuggable = swDebug.isChecked();
                opts.spoofAndroidId = swSpoofAndroidId.isChecked();
                int shotSel = spScreenshots.getSelectedItemPosition();
                opts.screenshotMode = shotSel == 1 ? "allow" : (shotSel == 2 ? "block" : null);
                opts.customLocale = customLocaleEt.getText().toString().trim();
                opts.customModel = customModelEt.getText().toString().trim();
                int rotSel = spRotation.getSelectedItemPosition();
                opts.rotationLock = rotSel == 1 ? "portrait" : (rotSel == 2 ? "landscape" : null);
                int rtlSel = spSupportsRtl.getSelectedItemPosition();
                opts.supportsRtl = rtlSel == 1 ? "true" : (rtlSel == 2 ? "false" : null);
                opts.maxAspect = swMaxAspect.isChecked();
                opts.resizeableActivity = swResizeable.isChecked();
                opts.disableHardwareAccel = swDisableHwAccel.isChecked();
                opts.stripInternet = swStripInternet.isChecked();
                opts.stripNotifications = swStripNotif.isChecked();
                opts.noCleartextTraffic = swNoCleartext.isChecked();
                opts.trustUserCa = swTrustUserCa.isChecked();
                opts.exposeDocumentsProvider = swExposeDocs.isChecked();
                opts.webViewOptOut = swWebViewOptOut.isChecked();
                int padSel = spIconPadding.getSelectedItemPosition();
                opts.iconPadding = (padSel >= 0 && padSel < paddingVals.length) ? paddingVals[padSel] : 0;
                opts.removeLauncherIcon = swRemoveLauncher.isChecked();
                opts.singleProcess = swSingleProcess.isChecked();
                opts.stripCameraMic = swStripCameraMic.isChecked();
                opts.stripWakeNfcUsb = swStripWakeNfcUsb.isChecked();
                opts.noRelayoutOnRotate = swNoRelayout.isChecked();
                opts.showOnLockScreen = swShowLockScreen.isChecked();
                opts.enablePip = swEnablePip.isChecked();
                opts.keepScreenOn = swKeepScreenOn.isChecked();
                opts.immersiveMode = swImmersive.isChecked();
                opts.clearCacheOnExit = swClearOnExit.isChecked();
                opts.forceCloseOnExit = swForceCloseExit.isChecked();
                opts.biometricLock = swBiometricLock.isChecked();
                String rawPin = lockPinEt.getText() != null ? lockPinEt.getText().toString().trim() : "";
                if ("clear".equalsIgnoreCase(rawPin)) {
                    opts.lockPinHash = null;
                } else if (!rawPin.isEmpty()) {
                    try {
                        opts.lockPinHash = makeSaltedPinHash(rawPin);
                    } catch (Throwable pt) {
                        Toast.makeText(this, "Failed to hash PIN: " + pt.getMessage(), Toast.LENGTH_SHORT).show();
                        return;
                    }
                } else {
                    opts.lockPinHash = currentOptsRef[0] != null ? currentOptsRef[0].lockPinHash : initOpts.lockPinHash;
                }
                int dlSel = spDocLaunch.getSelectedItemPosition();
                opts.documentLaunchMode = (dlSel >= 1 && dlSel < docLaunchVals.length) ? docLaunchVals[dlSel] : null;
                opts.statusBarColor = statusBarColorEt.getText().toString().trim();
                opts.navBarColor = navBarColorEt.getText().toString().trim();
                int bri = sbBrightness.getProgress();
                opts.screenBrightness = (bri >= 1 && bri <= 100) ? bri : -1;
                opts.fontScalePct = Math.max(75, Math.min(150, 75 + sbFontScale.getProgress()));
                opts.welcomeMessage = welcomeMsgEt.getText().toString().trim();
                opts.customUserAgent = customUaEt.getText().toString().trim();
                opts.disableCustomTabs = swDisableCustomTabs.isChecked();
                opts.expiryDate = expiryDateEt.getText().toString().trim();
                opts.incognitoKeyboard = swIncognitoKb.isChecked();
                opts.clipboardTimeoutSec = parseNonNegInt(clipTimeoutEt.getText().toString().trim());
                opts.confirmExit = swConfirmExit.isChecked();
                opts.minimizeOnBack = swMinimizeBack.isChecked();
                opts.exitTimerMinutes = parseNonNegInt(exitTimerEt.getText().toString().trim());
                opts.muteNotifications = swMuteNotifs.isChecked();
                opts.ignoreCrashes = swIgnoreCrashes.isChecked();
                opts.disableStrictMode = swNoStrictMode.isChecked();
                opts.customIconFile = pendingCustomIconFile;
                pendingCustomIconFile = null;
                pendingCustomIconBtn = null;
                pendingCustomIconRefresh = null;
                opts.webViewDebug = swWebViewDebug.isChecked();
                opts.jvmProxy = jvmProxyEt.getText().toString().trim();
                opts.buildProps = buildPropsEt.getText().toString().trim();
                opts.customLabel = customLbl;
                opts.seedDataFile = pendingSeedDataFile;
                pendingSeedDataFile = null;
                pendingSeedDataBtn = null;
                saveAppOptions(app.pkg, opts);
                if (updateTarget != null) saveAppOptions(updateTarget.pkg, opts);
                appsAdapter.notifyDataSetChanged();
                boolean exportOnly = swExportOnly.isChecked();
                dlg.dismiss();
                runCloneTasks(Collections.singletonList(app), nums, opts, externalApk, "", exportOnly);
            });
        });
        dlg.show();
    }

    private void cloneBatchSelected() {
        List<AppRow> chosen = new ArrayList<>();
        for (AppRow r : shownApps) {
            if (r.selected) chosen.add(r);
        }
        if (chosen.isEmpty()) {
            Toast.makeText(this, "Tick one or more apps, or tap a card for Clone Studio", Toast.LENGTH_SHORT).show();
            return;
        }
        String rangeText = numbersInput.getText().toString();
        runCloneTasks(chosen, null, null, null, rangeText);
    }

    private void runCloneTasks(List<AppRow> apps, List<Integer> explicitNums, Cloner.Options template, File externalApk) {
        runCloneTasks(apps, explicitNums, template, externalApk, "");
    }

    private static boolean isValidPackage(String pkg) {
        return pkg != null && pkg.matches("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$");
    }

    private static String decodeExternalOrigPkg(String raw) {
        if (raw == null || raw.trim().isEmpty()) return null;
        String s = raw.trim();
        if (isValidPackage(s)) return s;
        try {
            byte[] decoded = Base64.decode(s, Base64.DEFAULT);
            String pkg = new String(decoded, StandardCharsets.UTF_8).trim();
            return isValidPackage(pkg) ? pkg : null;
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private void runCloneTasks(List<AppRow> apps, List<Integer> explicitNums, Cloner.Options template,
                                File externalApk, String rangeText) {
        runCloneTasks(apps, explicitNums, template, externalApk, rangeText, false);
    }

    private void runCloneTasks(List<AppRow> apps, List<Integer> explicitNums, Cloner.Options template,
                                File externalApk, String rangeText, boolean exportOnly) {
        int totalTasks = 0;
        for (AppRow a : apps) {
            int nf = Math.max(1, a.highestCloneNum + 1);
            totalTasks += (explicitNums != null ? explicitNums : parseNumbers(rangeText, nf, a.copies)).size();
        }
        final int finalTotal = Math.max(1, totalTasks);
        final AtomicBoolean cancelFlag = new AtomicBoolean(false);
        View pView = getLayoutInflater().inflate(R.layout.dialog_progress, null);
        TextView progStatus = pView.findViewById(R.id.progStatus);
        TextView progStage = pView.findViewById(R.id.progStage);
        ProgressBar progBar = pView.findViewById(R.id.progBatchBar);
        TextView progLabel = pView.findViewById(R.id.progBatchLabel);
        TextView progPct = pView.findViewById(R.id.progBatchPct);
        progBar.setMax(finalTotal);
        progBar.setProgress(0);
        progLabel.setText("0 / " + finalTotal);
        if (progPct != null) {
            progPct.setVisibility(View.VISIBLE);
            progPct.setText("0%");
        }

        AlertDialog progress = new AlertDialog.Builder(this)
                .setTitle(exportOnly ? "Building APK" : "Cloning")
                .setView(pView)
                .setCancelable(false)
                .setNegativeButton("Cancel after current", null)
                .create();
        progress.setOnShowListener(d -> {
            Button cancelBtn = progress.getButton(AlertDialog.BUTTON_NEGATIVE);
            cancelBtn.setOnClickListener(v -> {
                cancelFlag.set(true);
                cancelBtn.setEnabled(false);
                cancelBtn.setText("Canceling...");
            });
        });
        progress.show();

        final Handler stageHandler = new Handler(Looper.getMainLooper());
        final AtomicBoolean active = new AtomicBoolean(true);
        final Runnable stagePoller = new Runnable() {
            @Override
            public void run() {
                if (!active.get() || !uiAlive() || !progress.isShowing()) return;
                progStage.setText("Stage: " + Cloner.Result.stage);
                stageHandler.postDelayed(this, 350);
            }
        };
        stageHandler.postDelayed(stagePoller, 350);

        worker.execute(() -> {
            File stageRoot = new File(getCacheDir(), "clones");
            stageRoot.mkdirs();
            int ok = 0;
            int done = 0;
            StringBuilder errors = new StringBuilder();
            File exportedFile = null;
            String exportedPkg = null;
            List<File> replaceFiles = null;
            String replacePkg = null;
            File replaceExportFile = null;
            boolean replaceHasSeed = false;

            outer:
            for (AppRow app : apps) {
                int nextFree = Math.max(1, app.highestCloneNum + 1);
                List<Integer> nums = explicitNums != null
                        ? explicitNums
                        : parseNumbers(rangeText, nextFree, app.copies);

                for (int num : nums) {
                    if (cancelFlag.get()) break outer;
                    final int curDone = done;
                    runOnUiThread(() -> {
                        if (uiAlive() && progress.isShowing()) {
                            progStatus.setText(app.label + " #" + num);
                            progStage.setText("Stage: " + Cloner.Result.stage);
                            progBar.setProgress(curDone);
                            progLabel.setText(curDone + " / " + finalTotal);
                            if (progPct != null) {
                                progPct.setText(Math.round(curDone * 100f / finalTotal) + "%");
                            }
                        }
                    });
                    try {
                        Cloner.Options baseOpts = template != null ? template : loadAppOptions(app.pkg, null);
                        Cloner.Options opts = copyOptions(baseOpts);
                        opts.cloneNumber = num;
                        if (opts.customLabel == null || opts.customLabel.isEmpty()) {
                            opts.customLabel = app.label + " " + num;
                        } else if (nums.size() > 1) {
                            opts.customLabel = opts.customLabel + " " + num;
                        }

                        File srcBase = externalApk != null ? externalApk : new File(app.sourceDir);
                        File batchDir = new File(stageRoot, app.pkg + "_" + num + "_" + System.currentTimeMillis());
                        batchDir.mkdirs();

                        File outBase = new File(batchDir, "base.apk");
                        Cloner.Result res = Cloner.clone(this, srcBase, outBase, opts);
                        saveAppOptions(res.newPackage, opts);
                        List<File> installFiles = new ArrayList<>();
                        installFiles.add(res.file);

                        if (externalApk == null && app.splitDirs != null) {
                            String targetAbi = (opts.keepAbi != null && !opts.keepAbi.isEmpty()) ? opts.keepAbi : null;
                            if (targetAbi == null && opts.keepDeviceAbiOnly) {
                                String[] abis = android.os.Build.SUPPORTED_ABIS;
                                if (abis != null && abis.length > 0) targetAbi = abis[0];
                            }
                            int spIdx = 0;
                            for (String spPath : app.splitDirs) {
                                spIdx++;
                                File spSrc = new File(spPath);
                                if (targetAbi != null && Cloner.shouldSkipAbiSplit(spSrc, targetAbi)) continue;
                                Cloner.Options spOpts = copyOptions(opts);
                                spOpts.isSplit = true;
                                spOpts.iconRoles = res.iconRoles;
                                spOpts.customLabel = null;
                                spOpts.customVersionName = null;
                                spOpts.overridePackage = res.newPackage;
                                String spName = spSrc.getName().endsWith(".apk") && !"base.apk".equals(spSrc.getName())
                                        ? spSrc.getName() : ("split" + spIdx + ".apk");
                                File outSp = new File(batchDir, spName);
                                Cloner.Result spRes = Cloner.clone(this, spSrc, outSp, spOpts);
                                installFiles.add(spRes.file);
                            }
                        }

                        ok++;
                        if (exportOnly) {
                            if (installFiles.size() > 1) {
                                File bundleZip = new File(batchDir, res.newPackage + ".apks");
                                try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(new FileOutputStream(bundleZip))) {
                                    byte[] zbuf = new byte[65536];
                                    for (File f : installFiles) {
                                        zos.putNextEntry(new java.util.zip.ZipEntry(f.getName()));
                                        try (FileInputStream fis = new FileInputStream(f)) {
                                            int r;
                                            while ((r = fis.read(zbuf)) > 0) zos.write(zbuf, 0, r);
                                        }
                                        zos.closeEntry();
                                    }
                                }
                                exportedFile = bundleZip;
                            } else {
                                exportedFile = res.file;
                            }
                            exportedPkg = res.newPackage;
                        } else if (hasDifferentInstalledSigner(res.newPackage)) {
                            File bundleOut = res.file;
                            if (installFiles.size() > 1) {
                                File bundleZip = new File(batchDir, res.newPackage + ".apks");
                                try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(new FileOutputStream(bundleZip))) {
                                    byte[] zbuf = new byte[65536];
                                    for (File f : installFiles) {
                                        zos.putNextEntry(new java.util.zip.ZipEntry(f.getName()));
                                        try (FileInputStream fis = new FileInputStream(f)) {
                                            int r;
                                            while ((r = fis.read(zbuf)) > 0) zos.write(zbuf, 0, r);
                                        }
                                        zos.closeEntry();
                                    }
                                }
                                bundleOut = bundleZip;
                            }
                            replaceFiles = installFiles;
                            replacePkg = res.newPackage;
                            replaceExportFile = bundleOut;
                            replaceHasSeed = (opts.seedDataFile != null);
                        } else {
                            String installedPkg = res.newPackage;
                            runOnUiThread(() -> installSet(installFiles, installedPkg));
                        }
                    } catch (Throwable t) {
                        errors.append(app.label).append(" #").append(num).append(" (")
                                .append(Cloner.Result.stage).append("): ").append(t.getMessage()).append('\n');
                    } finally {
                        done++;
                        final int dNow = done;
                        runOnUiThread(() -> {
                            if (uiAlive() && progress.isShowing()) {
                                progBar.setProgress(dNow);
                                progLabel.setText(dNow + " / " + finalTotal);
                                if (progPct != null) {
                                    progPct.setText(Math.round(dNow * 100f / finalTotal) + "%");
                                }
                            }
                        });
                    }
                }
            }

            active.set(false);
            stageHandler.removeCallbacks(stagePoller);
            if (template != null && template.seedDataFile != null) {
                cleanupTempPickedSeed(template.seedDataFile);
            }
            if (template != null && template.customIconFile != null) {
                cleanupTempPickedSeed(template.customIconFile);
            }
            final int okCount = ok;
            final boolean wasCanceled = cancelFlag.get();
            final String errText = errors.toString().trim();
            final File finalExportFile = exportedFile;
            final String finalExportPkg = exportedPkg;
            final List<File> finalReplaceFiles = replaceFiles;
            final String finalReplacePkg = replacePkg;
            final File finalReplaceExportFile = replaceExportFile;
            final boolean finalReplaceHasSeed = replaceHasSeed;
            runOnUiThread(() -> {
                safeDismiss(progress);
                if (!uiAlive()) return;
                if (!errText.isEmpty()) {
                    new AlertDialog.Builder(this)
                            .setTitle("Clone Finished (" + okCount + " ok" + (wasCanceled ? ", canceled" : "") + ")")
                            .setMessage(errText)
                            .setNeutralButton("Copy Log", (d, w) -> {
                                ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                                if (cm != null) {
                                    cm.setPrimaryClip(ClipData.newPlainText("openappcc error", errText));
                                    Toast.makeText(this, "Error log copied", Toast.LENGTH_SHORT).show();
                                }
                            })
                            .setPositiveButton("OK", null)
                            .show();
                } else if (wasCanceled) {
                    Toast.makeText(this, "Canceled after " + okCount + " clone(s)", Toast.LENGTH_SHORT).show();
                } else if (exportOnly && finalExportFile != null) {
                    launchExportPicker(finalExportFile, finalExportPkg);
                } else if (finalReplaceFiles != null && finalReplacePkg != null) {
                    showReplaceSignerDialog(finalReplaceFiles, finalReplacePkg, finalReplaceExportFile, finalReplaceHasSeed);
                } else {
                    Toast.makeText(this, "Staged " + okCount + " clone(s) for install", Toast.LENGTH_SHORT).show();
                }
                scanInstalled();
                scanCreatedApks();
            });
        });
    }

    private void launchExportPicker(File apkFile, String pkgName) {
        pendingExportApk = apkFile;
        boolean isBundle = apkFile != null && apkFile.getName().endsWith(".apks");
        String ext = isBundle ? ".apks" : ".apk";
        String mime = isBundle ? "application/zip" : "application/vnd.android.package-archive";
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType(mime)
                .putExtra(Intent.EXTRA_TITLE, (pkgName != null ? pkgName : "clone") + ext);
        startActivityForResult(i, REQ_EXPORT_APK);
    }

    private Cloner.Options copyOptions(Cloner.Options src) {
        Cloner.Options o = new Cloner.Options();
        o.cloneNumber = src.cloneNumber;
        o.customLabel = src.customLabel;
        o.sameLength = src.sameLength;
        o.tintIcon = src.tintIcon;
        o.badgeIcon = src.badgeIcon;
        o.badgeScale = src.badgeScale;
        o.multiColor = src.multiColor;
        o.flipIcon = src.flipIcon;
        o.rotateIcon = src.rotateIcon;
        o.badgeText = src.badgeText;
        o.customVersionName = src.customVersionName;
        o.patchDex = src.patchDex;
        o.renameClasses = src.renameClasses;
        o.spoofSignature = src.spoofSignature;
        o.spoofAndroidId = src.spoofAndroidId;
        o.screenshotMode = src.screenshotMode;
        o.customLocale = src.customLocale;
        o.customModel = src.customModel;
        o.keepDeviceAbiOnly = src.keepDeviceAbiOnly;
        o.compressNativeLibs = src.compressNativeLibs;
        o.keepAbi = src.keepAbi;
        o.standalone = src.standalone;
        o.stripSharedUid = src.stripSharedUid;
        o.minTargetSdk = src.minTargetSdk;
        o.noAutostart = src.noAutostart;
        o.noWidgets = src.noWidgets;
        o.noAppDefaults = src.noAppDefaults;
        o.noWearable = src.noWearable;
        o.noCrashReporters = src.noCrashReporters;
        o.rotationLock = src.rotationLock;
        o.excludeRecents = src.excludeRecents;
        o.debuggable = src.debuggable;
        o.noBackup = src.noBackup;
        o.customVersionCode = src.customVersionCode;
        o.largeHeap = src.largeHeap;
        o.supportsRtl = src.supportsRtl;
        o.maxAspect = src.maxAspect;
        o.resizeableActivity = src.resizeableActivity;
        o.disableHardwareAccel = src.disableHardwareAccel;
        o.installLocation = src.installLocation;
        o.stripInternet = src.stripInternet;
        o.stripNotifications = src.stripNotifications;
        o.noCleartextTraffic = src.noCleartextTraffic;
        o.webViewOptOut = src.webViewOptOut;
        o.iconPadding = src.iconPadding;
        o.removeLauncherIcon = src.removeLauncherIcon;
        o.stripCameraMic = src.stripCameraMic;
        o.stripWakeNfcUsb = src.stripWakeNfcUsb;
        o.noRelayoutOnRotate = src.noRelayoutOnRotate;
        o.showOnLockScreen = src.showOnLockScreen;
        o.enablePip = src.enablePip;
        o.singleProcess = src.singleProcess;
        o.keepScreenOn = src.keepScreenOn;
        o.immersiveMode = src.immersiveMode;
        o.clearCacheOnExit = src.clearCacheOnExit;
        o.forceCloseOnExit = src.forceCloseOnExit;
        o.lockPinHash = src.lockPinHash;
        o.biometricLock = src.biometricLock;
        o.exposeDocumentsProvider = src.exposeDocumentsProvider;
        o.trustUserCa = src.trustUserCa;
        o.customIconFile = src.customIconFile;
        o.webViewDebug = src.webViewDebug;
        o.jvmProxy = src.jvmProxy;
        o.buildProps = src.buildProps;
        o.isSplit = src.isSplit;
        o.overridePackage = src.overridePackage;
        o.seedDataFile = src.seedDataFile;
        o.hookDex = src.hookDex;
        o.managerCertSha256 = src.managerCertSha256;
        o.iconSaturation = src.iconSaturation;
        o.invertIcon = src.invertIcon;
        o.flipIconVertical = src.flipIconVertical;
        o.cloneNote = src.cloneNote;
        o.confirmExit = src.confirmExit;
        o.statusBarColor = src.statusBarColor;
        o.navBarColor = src.navBarColor;
        o.screenBrightness = src.screenBrightness;
        o.fontScalePct = src.fontScalePct;
        o.welcomeMessage = src.welcomeMessage;
        o.customUserAgent = src.customUserAgent;
        o.expiryDate = src.expiryDate;
        o.incognitoKeyboard = src.incognitoKeyboard;
        o.minimizeOnBack = src.minimizeOnBack;
        o.exitTimerMinutes = src.exitTimerMinutes;
        o.muteNotifications = src.muteNotifications;
        o.v1SigningOnly = src.v1SigningOnly;
        o.ignoreCrashes = src.ignoreCrashes;
        o.disableStrictMode = src.disableStrictMode;
        o.clipboardTimeoutSec = src.clipboardTimeoutSec;
        o.disableCustomTabs = src.disableCustomTabs;
        o.documentLaunchMode = src.documentLaunchMode;
        if (src.iconRoles != null) o.iconRoles = new java.util.LinkedHashMap<>(src.iconRoles);
        return o;
    }

    private void installSet(List<File> files, String pkg) {
        try {
            PackageInstaller pi = getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams sp =
                    new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            // Never call setAppPackageName(): PackageManager verifies against the APK manifest directly.
            long total = 0;
            for (File f : files) total += f.length();
            sp.setSize(total);
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                sp.setRequestUpdateOwnership(true);
            }
            int id = pi.createSession(sp);
            PackageInstaller.Session session = pi.openSession(id);
            try {
                int n = 0;
                byte[] buf = new byte[65536];
                for (File f : files) {
                    n++;
                    String name = n == 1 ? "base.apk" : (f.getName().endsWith(".apk") ? f.getName() : ("split" + n + ".apk"));
                    OutputStream out = session.openWrite(name, 0, f.length());
                    FileInputStream in = new FileInputStream(f);
                    try {
                        int r;
                        while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
                        out.flush();
                        session.fsync(out);
                    } finally {
                        in.close();
                        out.close();
                    }
                }
                Intent cb = new Intent(this, InstallReceiver.class).setAction(InstallReceiver.ACTION);
                if (prefs.getBoolean("autoDeleteApk", false)) {
                    String[] delPaths = new String[files.size()];
                    for (int i = 0; i < files.size(); i++) delPaths[i] = files.get(i).getAbsolutePath();
                    cb.putExtra(InstallReceiver.EXTRA_AUTO_DELETE_PATHS, delPaths);
                }
                PendingIntent pending = PendingIntent.getBroadcast(
                        this, id, cb, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
                pendingRefreshOnResume = true;
                session.commit(pending.getIntentSender());
            } finally {
                session.close();
            }
        } catch (Throwable t) {
            Toast.makeText(this, "Install session failed for " + pkg + ": " + t.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void showOtherToolExportPicker() {
        List<CloneRow> extClones = new ArrayList<>();
        for (CloneRow c : cloneRows) {
            if (c.isOtherTool) extClones.add(c);
        }
        if (extClones.isEmpty()) {
            new AlertDialog.Builder(this)
                    .setTitle("No other-tool clones found")
                    .setMessage("No clones from other tools were detected. Tap Refresh Clones after installing one.")
                    .setPositiveButton("OK", null)
                    .show();
            return;
        }
        String[] labels = new String[extClones.size()];
        for (int i = 0; i < extClones.size(); i++) {
            CloneRow c = extClones.get(i);
            labels[i] = c.label + " (EXT #" + c.cloneNum + " • " + c.pkg + ")";
        }
        new AlertDialog.Builder(this)
                .setTitle("Select Other-Tool Clone")
                .setItems(labels, (d, idx) -> showOtherToolMigrateDialog(extClones.get(idx)))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void launchImportCloneKeyPicker() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*");
        startActivityForResult(i, REQ_IMPORT_CLONE_KEY);
    }

    private void promptExportCloneKey() {
        android.app.KeyguardManager km = (android.app.KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        if (km != null && km.isDeviceSecure()) {
            try {
                android.hardware.biometrics.BiometricPrompt.Builder b =
                        new android.hardware.biometrics.BiometricPrompt.Builder(this)
                                .setTitle("Unlock Clone Key Export")
                                .setSubtitle("Confirm your device lock to export the signing key");
                if (android.os.Build.VERSION.SDK_INT >= 30) {
                    b.setAllowedAuthenticators(
                            android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK
                                    | android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL);
                } else {
                    b.setDeviceCredentialAllowed(true);
                }
                b.build().authenticate(
                        new android.os.CancellationSignal(),
                        getMainExecutor(),
                        new android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(android.hardware.biometrics.BiometricPrompt.AuthenticationResult result) {
                                runOnUiThread(() -> {
                                    if (uiAlive()) showExportCloneKeyPasswordDialog();
                                });
                            }

                            @Override
                            public void onAuthenticationError(int errorCode, CharSequence errString) {
                                runOnUiThread(() -> {
                                    if (!uiAlive()) return;
                                    if (errorCode == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED
                                            || errorCode == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                                        return;
                                    }
                                    if (errorCode == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS
                                            || errorCode == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT
                                            || errorCode == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE) {
                                        Intent confirm = km.createConfirmDeviceCredentialIntent(
                                                "Unlock Clone Key Export",
                                                "Confirm your device lock to export the signing key");
                                        if (confirm != null) {
                                            startActivityForResult(confirm, REQ_CONFIRM_EXPORT_KEY);
                                            return;
                                        }
                                    }
                                    Toast.makeText(MainActivity.this, "Authentication failed: " + errString, Toast.LENGTH_SHORT).show();
                                });
                            }
                        });
                return;
            } catch (Throwable ignored) {
                Intent confirm = km.createConfirmDeviceCredentialIntent(
                        "Unlock Clone Key Export",
                        "Confirm your device lock to export the signing key");
                if (confirm != null) {
                    startActivityForResult(confirm, REQ_CONFIRM_EXPORT_KEY);
                    return;
                }
            }
        }
        showExportCloneKeyPasswordDialog();
    }

    private void showExportCloneKeyPasswordDialog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        box.setPadding(pad, dp(8), pad, dp(4));
        EditText pwEt = new EditText(this);
        pwEt.setHint("Export password (min 8 chars)");
        pwEt.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText pwConfirmEt = new EditText(this);
        pwConfirmEt.setHint("Confirm export password");
        pwConfirmEt.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        box.addView(pwEt);
        box.addView(pwConfirmEt);
        AlertDialog dlg = new AlertDialog.Builder(this)
                .setTitle("Export Clone Key (.p12)")
                .setMessage("Choose a strong password to encrypt your clone-signing key backup. Keep it safe so future installs can upgrade existing clones in-place.")
                .setView(box)
                .setPositiveButton("Save .p12", (d, w) -> {
                    String pw = pwEt.getText() != null ? pwEt.getText().toString() : "";
                    String pw2 = pwConfirmEt.getText() != null ? pwConfirmEt.getText().toString() : "";
                    if (pw.length() < 8) {
                        Toast.makeText(this, "Password must be at least 8 characters", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (!pw.equals(pw2)) {
                        Toast.makeText(this, "Passwords do not match", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    pendingExportKeyPass = pw.toCharArray();
                    Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("application/x-pkcs12")
                            .putExtra(Intent.EXTRA_TITLE, "openappcc-clone-key.p12");
                    startActivityForResult(i, REQ_EXPORT_CLONE_KEY);
                })
                .setNegativeButton("Cancel", null)
                .create();
        if (dlg.getWindow() != null) {
            dlg.getWindow().setFlags(
                    android.view.WindowManager.LayoutParams.FLAG_SECURE,
                    android.view.WindowManager.LayoutParams.FLAG_SECURE);
        }
        dlg.show();
    }

    private void refreshKeyRingInfo() {
        final Set<String> ownPkgs = new HashSet<>();
        for (CloneRow c : cloneRows) {
            if (!c.isOtherTool && c.pkg != null) ownPkgs.add(c.pkg);
        }
        final boolean needDesc = settingsKeyRingInfoTv != null;
        worker.execute(() -> {
            final Set<String> missing = Cloner.findPackagesMissingKey(this, ownPkgs);
            final String desc = needDesc ? Cloner.describeKeyRing(this, ownPkgs) : null;
            runOnUiThread(() -> {
                if (!uiAlive()) return;
                if (settingsKeyRingInfoTv != null && desc != null) {
                    settingsKeyRingInfoTv.setText(desc);
                }
                for (CloneRow c : cloneRows) {
                    c.needsKeyChange = !c.isOtherTool && missing.contains(c.pkg);
                }
                if (clonesAdapter != null) applyClonesFilter();
            });
        });
    }

    private boolean isInstalledOpenappccClone(String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        for (CloneRow c : cloneRows) {
            if (pkg.equals(c.pkg)) return !c.isOtherTool;
        }
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, PackageManager.GET_META_DATA);
            return ai != null && ai.metaData != null && ai.metaData.containsKey("io.openappcc.CLONE");
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean isPackageInstalled(String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        try {
            getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean hasDifferentInstalledSigner(String pkg) {
        return !Cloner.hasMatchingKeyForInstalledPackage(this, pkg);
    }

    private void backupAndReplaceOldClone(List<File> files, String pkg, File exportFile, boolean hasSeed) {
        if (hasSeed || files == null || files.isEmpty()) {
            startActivityForResult(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg)),
                    REQ_REPLACE_UNINSTALL);
            return;
        }
        AlertDialog busy = showBusyDialog("Backing Up Clone Data", "Exporting data from " + pkg + " before replace...");
        worker.execute(() -> {
            File tmpSeed = new File(getCacheDir(), "auto_backup_" + System.nanoTime() + ".zip");
            try {
                Uri srcUri = Uri.parse("content://" + pkg + ".openappcc.bootstrap/export");
                long total = 0;
                try (InputStream in = getContentResolver().openInputStream(srcUri);
                     FileOutputStream out = new FileOutputStream(tmpSeed)) {
                    if (in == null) throw new IllegalStateException("No data export endpoint");
                    byte[] buf = new byte[65536];
                    int r;
                    while ((r = in.read(buf)) > 0) {
                        out.write(buf, 0, r);
                        total += r;
                    }
                    out.flush();
                }
                if (total < 22 || !AppData.hasZipMagic(tmpSeed)) {
                    throw new IllegalStateException("Exported archive is empty or invalid");
                }
                Cloner.Options saved = loadAppOptions(pkg, null);
                Cloner.bundleSeedIntoApk(this, files.get(0), tmpSeed, pkg, saved.v1SigningOnly);
                final long backedUp = total;
                runOnUiThread(() -> {
                    safeDismiss(busy);
                    if (!uiAlive()) return;
                    Toast.makeText(this, "Backed up " + formatBytes(backedUp) + " into replacement APK", Toast.LENGTH_LONG).show();
                    startActivityForResult(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg)),
                            REQ_REPLACE_UNINSTALL);
                });
            } catch (Throwable t) {
                final String reason = t.getMessage() != null ? t.getMessage() : "unavailable";
                runOnUiThread(() -> {
                    safeDismiss(busy);
                    if (!uiAlive()) return;
                    new AlertDialog.Builder(this)
                            .setTitle("Auto-Backup Unavailable")
                            .setMessage("Could not export data from " + pkg + " (" + reason + ").\n\n"
                                    + "Uninstalling without a backup will clear its internal app data. Continue?")
                            .setPositiveButton("Uninstall & Install", (d, w) ->
                                    startActivityForResult(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg)),
                                            REQ_REPLACE_UNINSTALL))
                            .setNegativeButton("Cancel", (d, w) -> {
                                pendingReplaceFiles = null;
                                pendingReplacePkg = null;
                                pendingReplaceExportFile = null;
                            })
                            .show();
                });
            } finally {
                if (tmpSeed.exists()) tmpSeed.delete();
            }
        });
    }

    private void showReplaceSignerDialog(List<File> files, String pkg, File exportFile, boolean hasSeed) {
        pendingReplaceFiles = files;
        pendingReplacePkg = pkg;
        pendingReplaceExportFile = exportFile;
        pendingBatchResignSets = null;
        pendingBatchResignPkgs = null;
        if (isInstalledOpenappccClone(pkg)) {
            String msg = "This clone (" + pkg + ") was signed by an earlier openappcc build with a different key.\n\n"
                    + "To upgrade IN-PLACE without uninstalling:\n"
                    + "Tap 'Import Old APK / Key' and pick that older openappcc-release.apk (from Downloads or GitHub Actions artifacts) or its .p12 key. openappcc saves it permanently in your key ring and installs this update immediately.\n\n"
                    + "Only use 'Backup & Replace' if the old APK/key is gone.";
            new AlertDialog.Builder(this)
                    .setTitle("Import Old Build Key (No Uninstall)")
                    .setMessage(msg)
                    .setPositiveButton("Import Old APK / Key", (d, w) -> launchImportCloneKeyPicker())
                    .setNeutralButton("Backup & Replace", (d, w) -> backupAndReplaceOldClone(files, pkg, exportFile, hasSeed))
                    .setNegativeButton("Cancel", (d, w) -> {
                        pendingReplaceFiles = null;
                        pendingReplacePkg = null;
                        pendingReplaceExportFile = null;
                    })
                    .show();
            return;
        }
        String msg = "The new openappcc build for " + pkg + " is ready.\n\n"
                + "Because the installed app is signed with a different key (other tool), "
                + "Android requires a one-time uninstall before installing the openappcc replacement. "
                + "Future updates will install in-place.\n\n"
                + (hasSeed
                        ? "Your Initial App Data (.zip) backup is bundled and will unpack automatically on first launch."
                        : "WARNING: No Initial App Data (.zip) is bundled. Uninstalling clears the old clone's internal app data.");
        new AlertDialog.Builder(this)
                .setTitle("Complete Upgrade to openappcc")
                .setMessage(msg)
                .setPositiveButton("Uninstall & Install", (d, w) ->
                        startActivityForResult(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg)),
                                REQ_REPLACE_UNINSTALL))
                .setNeutralButton("Save APK First", (d, w) -> {
                    if (exportFile != null && exportFile.exists()) {
                        launchExportPicker(exportFile, pkg);
                    }
                })
                .setNegativeButton("Cancel", (d, w) -> {
                    pendingReplaceFiles = null;
                    pendingReplacePkg = null;
                    pendingReplaceExportFile = null;
                })
                .show();
    }

    private void showBatchKeyImportDialog(List<List<File>> sets, List<String> pkgs) {
        pendingBatchResignSets = sets;
        pendingBatchResignPkgs = pkgs;
        pendingReplaceFiles = null;
        pendingReplacePkg = null;
        pendingReplaceExportFile = null;
        new AlertDialog.Builder(this)
                .setTitle("Import Old Build Key (" + pkgs.size() + " clone(s))")
                .setMessage(pkgs.size() + " clone upgrade(s) were signed by an earlier openappcc build with a different key.\n\n"
                        + "Pick that older openappcc-release.apk or .p12 key once to re-sign and upgrade all " + pkgs.size()
                        + " clone(s) IN-PLACE without uninstalling.")
                .setPositiveButton("Import Old APK / Key", (d, w) -> launchImportCloneKeyPicker())
                .setNegativeButton("Cancel", (d, w) -> {
                    pendingBatchResignSets = null;
                    pendingBatchResignPkgs = null;
                })
                .show();
    }

    private void handleCloneKeyImportResult(final File tmpKeyFile, String manualPass, String manualAlias) {
        final AlertDialog busy = showBusyDialog("Importing Clone Key", "Reading signing key...");
        worker.execute(() -> {
            try {
                final Cloner.ImportedKeyResult imp = Cloner.importCloneKey(this, tmpKeyFile, manualPass, manualAlias);
                tmpKeyFile.delete();
                final List<List<File>> batchSets = pendingBatchResignSets;
                final List<String> batchPkgs = pendingBatchResignPkgs;
                final List<File> singleFiles = pendingReplaceFiles;
                final String singlePkg = pendingReplacePkg;
                if (batchSets != null && batchPkgs != null && !batchPkgs.isEmpty()) {
                    List<List<File>> matchedSets = new ArrayList<>();
                    List<String> matchedPkgs = new ArrayList<>();
                    List<List<File>> stillMissSets = new ArrayList<>();
                    List<String> stillMissPkgs = new ArrayList<>();
                    for (int i = 0; i < batchPkgs.size(); i++) {
                        String p = batchPkgs.get(i);
                        List<File> f = batchSets.get(i);
                        if (Cloner.hasMatchingKeyForInstalledPackage(this, p)) {
                            Cloner.Options po = loadAppOptions(p, null);
                            Cloner.resignApksForPackage(this, f, p, po.v1SigningOnly);
                            matchedSets.add(f);
                            matchedPkgs.add(p);
                        } else {
                            stillMissSets.add(f);
                            stillMissPkgs.add(p);
                        }
                    }
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        if (!uiAlive()) return;
                        refreshKeyRingInfo();
                        if (!matchedPkgs.isEmpty()) {
                            for (int i = 0; i < matchedPkgs.size(); i++) {
                                installSet(matchedSets.get(i), matchedPkgs.get(i));
                            }
                            Toast.makeText(this, "Key matched " + matchedPkgs.size() + " clone(s)! Installing in-place...", Toast.LENGTH_LONG).show();
                        }
                        if (!stillMissPkgs.isEmpty()) {
                            pendingBatchResignSets = stillMissSets;
                            pendingBatchResignPkgs = stillMissPkgs;
                            new AlertDialog.Builder(this)
                                    .setTitle("Additional Key Needed")
                                    .setMessage("Saved key " + imp.sha256Hex.substring(0, 12).toUpperCase(Locale.US)
                                            + " (" + imp.totalKeys + " total).\n\n"
                                            + stillMissPkgs.size() + " clone(s) still need another older APK/key.")
                                    .setPositiveButton("Import Another", (d, w) -> launchImportCloneKeyPicker())
                                    .setNegativeButton("Done", (d, w) -> {
                                        pendingBatchResignSets = null;
                                        pendingBatchResignPkgs = null;
                                    })
                                    .show();
                        } else {
                            pendingBatchResignSets = null;
                            pendingBatchResignPkgs = null;
                        }
                    });
                    return;
                }
                if (singleFiles != null && singlePkg != null) {
                    boolean matches = Cloner.hasMatchingKeyForInstalledPackage(this, singlePkg);
                    if (matches) {
                        Cloner.Options po = loadAppOptions(singlePkg, null);
                        Cloner.resignApksForPackage(this, singleFiles, singlePkg, po.v1SigningOnly);
                    }
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        if (!uiAlive()) return;
                        refreshKeyRingInfo();
                        if (matches) {
                            pendingReplaceFiles = null;
                            pendingReplacePkg = null;
                            pendingReplaceExportFile = null;
                            Toast.makeText(this, "Key matched! Installing in-place upgrade...", Toast.LENGTH_LONG).show();
                            installSet(singleFiles, singlePkg);
                        } else {
                            new AlertDialog.Builder(this)
                                    .setTitle("Key Saved — Different Signer")
                                    .setMessage("Imported key " + imp.sha256Hex.substring(0, 12).toUpperCase(Locale.US)
                                            + " (" + imp.totalKeys + " saved), but it does not match " + singlePkg
                                            + "'s installed certificate.\n\nTry picking a different older openappcc-release.apk or .p12 key.")
                                    .setPositiveButton("Pick Another", (d, w) -> launchImportCloneKeyPicker())
                                    .setNegativeButton("Cancel", null)
                                    .show();
                        }
                    });
                    return;
                }
                runOnUiThread(() -> {
                    safeDismiss(busy);
                    if (!uiAlive()) return;
                    refreshKeyRingInfo();
                    Toast.makeText(this,
                            (imp.alreadyPresent ? "Key already in ring: " : "Imported key: ")
                                    + imp.sha256Hex.substring(0, 12).toUpperCase(Locale.US)
                                    + " (" + imp.totalKeys + " saved)",
                            Toast.LENGTH_LONG).show();
                });
            } catch (Cloner.KeyPasswordRequiredException needPw) {
                runOnUiThread(() -> {
                    safeDismiss(busy);
                    if (!uiAlive()) {
                        tmpKeyFile.delete();
                        return;
                    }
                    LinearLayout box = new LinearLayout(this);
                    box.setOrientation(LinearLayout.VERTICAL);
                    int pad = dp(16);
                    box.setPadding(pad, dp(8), pad, dp(4));
                    EditText passEt = new EditText(this);
                    passEt.setHint("Keystore password");
                    passEt.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
                    EditText aliasEt = new EditText(this);
                    aliasEt.setHint("Key alias (optional, auto-detect)");
                    aliasEt.setInputType(android.text.InputType.TYPE_CLASS_TEXT);
                    box.addView(passEt);
                    box.addView(aliasEt);
                    new AlertDialog.Builder(this)
                            .setTitle("Enter Keystore Password")
                            .setMessage(needPw.getMessage())
                            .setView(box)
                            .setPositiveButton("Unlock & Import", (d, w) -> {
                                String pw = passEt.getText() != null ? passEt.getText().toString() : "";
                                String al = aliasEt.getText() != null ? aliasEt.getText().toString().trim() : "";
                                handleCloneKeyImportResult(tmpKeyFile, pw, al.isEmpty() ? null : al);
                            })
                            .setNegativeButton("Cancel", (d, w) -> tmpKeyFile.delete())
                            .setOnCancelListener(d -> tmpKeyFile.delete())
                            .show();
                });
            } catch (Throwable t) {
                tmpKeyFile.delete();
                runOnUiThread(() -> {
                    safeDismiss(busy);
                    if (!uiAlive()) return;
                    new AlertDialog.Builder(this)
                            .setTitle("Key Import Failed")
                            .setMessage(t.getMessage())
                            .setPositiveButton("OK", null)
                            .show();
                });
            }
        });
    }

    private void startUpgradeForOtherTool(CloneRow cr, File preloadedSeed) {
        AppRow matchedOrig = null;
        for (AppRow a : allApps) {
            if (a.pkg.equals(cr.origPkg)) {
                matchedOrig = a;
                break;
            }
        }
        if (matchedOrig != null) {
            openCloneStudio(matchedOrig, null, cr, preloadedSeed);
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Upgrade " + cr.label)
                .setMessage("Original app (" + cr.origPkg + ") is not installed. Pick the original APK or XAPK to build the openappcc replacement for " + cr.pkg + ".")
                .setPositiveButton("Pick APK / XAPK", (d, w) -> {
                    pendingUpdateClone = cr;
                    pendingPreloadedSeedFile = preloadedSeed;
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("*/*");
                    startActivityForResult(i, REQ_PICK_UPDATE_APK);
                })
                .setNegativeButton("Cancel", (d, w) -> {
                    if (preloadedSeed != null) preloadedSeed.delete();
                })
                .show();
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1024L * 1024L) {
            return String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0));
        }
        return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
    }

    private void showOtherToolMigrateDialog(CloneRow cr) {
        List<CloneRow> targets = new ArrayList<>();
        for (CloneRow c : cloneRows) {
            if (!c.isOtherTool && (c.origPkg.equals(cr.origPkg) || "(unknown)".equals(cr.origPkg))) {
                targets.add(c);
            }
        }
        String[] options = {
                "Upgrade to openappcc (Same Package ID)",
                "Export Internal Data Folder / Provider (.zip)",
                "Export External Android/data Folder (.zip — Media/DBs)",
                "Export External Android/media Folder (.zip)",
                "Import .zip into openappcc Clone"
        };
        new AlertDialog.Builder(this)
                .setTitle("Migrate: " + cr.label + " (EXT #" + cr.cloneNum + ")")
                .setItems(options, (d, which) -> {
                    if (which == 0) {
                        startUpgradeForOtherTool(cr, null);
                    } else if (which == 1) {
                        launchOtherToolTreePicker(cr, "");
                    } else if (which == 2) {
                        launchOtherToolTreePicker(cr, "__ext");
                    } else if (which == 3) {
                        launchOtherToolTreePicker(cr, "__media");
                    } else if (which == 4) {
                        pickImportTargetForOtherTool(cr, targets);
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void launchOtherToolTreePicker(CloneRow cr, String mountPrefix) {
        pendingExtExportClone = cr;
        pendingExtExportTreeUri = null;
        pendingExtTreeMountPrefix = mountPrefix != null ? mountPrefix : "";
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION);
        try {
            if ("__ext".equals(pendingExtTreeMountPrefix)) {
                i.putExtra(DocumentsContract.EXTRA_INITIAL_URI,
                        Uri.parse("content://com.android.externalstorage.documents/document/primary%3AAndroid%2Fdata%2F" + Uri.encode(cr.pkg)));
            } else if ("__media".equals(pendingExtTreeMountPrefix)) {
                i.putExtra(DocumentsContract.EXTRA_INITIAL_URI,
                        Uri.parse("content://com.android.externalstorage.documents/document/primary%3AAndroid%2Fmedia%2F" + Uri.encode(cr.pkg)));
            } else {
                Intent query = new Intent("android.content.action.DOCUMENTS_PROVIDER").setPackage(cr.pkg);
                List<ResolveInfo> providers = getPackageManager().queryIntentContentProviders(query, 0);
                if (providers != null) {
                    for (ResolveInfo ri : providers) {
                        if (ri.providerInfo != null && ri.providerInfo.authority != null
                                && !ri.providerInfo.authority.isEmpty()) {
                            i.putExtra(DocumentsContract.EXTRA_INITIAL_URI,
                                    DocumentsContract.buildRootsUri(ri.providerInfo.authority));
                            break;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        startActivityForResult(i, REQ_PICK_EXT_TREE);
    }

    private void pickImportTargetForOtherTool(CloneRow cr, List<CloneRow> targets) {
        if (targets.isEmpty()) {
            new AlertDialog.Builder(this)
                    .setTitle("No openappcc Target Clone")
                    .setMessage("Create an openappcc clone of " + cr.origPkg
                            + " first (tap Clone on this card or pick the app on the Installed tab). "
                            + "You can also pick the .zip inside Clone Studio as Initial App Data (.zip).")
                    .setPositiveButton("OK", null)
                    .show();
            return;
        }
        if (targets.size() == 1) {
            pendingDataClone = targets.get(0);
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("*/*");
            startActivityForResult(i, REQ_IMPORT_DATA);
            return;
        }
        String[] names = new String[targets.size()];
        for (int i = 0; i < targets.size(); i++) {
            CloneRow t = targets.get(i);
            names[i] = t.label + " (#" + t.cloneNum + " • " + t.pkg + ")";
        }
        new AlertDialog.Builder(this)
                .setTitle("Select Target openappcc Clone")
                .setItems(names, (d2, idx) -> {
                    pendingDataClone = targets.get(idx);
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("*/*");
                    startActivityForResult(i, REQ_IMPORT_DATA);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private static boolean isSafeDocSegment(String name) {
        return name != null && !name.isEmpty()
                && !".".equals(name) && !"..".equals(name)
                && name.indexOf('/') < 0 && name.indexOf('\\') < 0;
    }

    private void exportDocTreeDir(Uri treeUri, String parentDocId, String prefix,
                                  ZipOutputStream zos, Set<String> seen, int[] count, byte[] buf)
            throws java.io.IOException {
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
        String[] projection = {
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE
        };
        Cursor cursor = getContentResolver().query(childrenUri, projection, null, null, null);
        if (cursor == null) return;
        try {
            int idCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID);
            int nameCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME);
            int mimeCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE);
            if (idCol < 0 || nameCol < 0 || mimeCol < 0) return;
            while (cursor.moveToNext()) {
                String docId = cursor.getString(idCol);
                String name = cursor.getString(nameCol);
                String mime = cursor.getString(mimeCol);
                if (docId == null || !isSafeDocSegment(name)) continue;
                if (prefix.isEmpty() && ("cache".equals(name) || "code_cache".equals(name) || "lib".equals(name) || "oat".equals(name))) {
                    continue;
                }
                if (("__ext".equals(prefix) || "__media".equals(prefix) || "__de".equals(prefix))
                        && ("cache".equals(name) || "code_cache".equals(name) || "lib".equals(name) || "oat".equals(name))) {
                    continue;
                }
                String relPath = prefix.isEmpty() ? name : (prefix + "/" + name);
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) {
                    exportDocTreeDir(treeUri, docId, relPath, zos, seen, count, buf);
                } else {
                    if (!seen.add(relPath)) continue;
                    Uri docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId);
                    try (InputStream in = getContentResolver().openInputStream(docUri)) {
                        if (in == null) continue;
                        zos.putNextEntry(new ZipEntry(relPath));
                        int r;
                        while ((r = in.read(buf)) > 0) zos.write(buf, 0, r);
                        zos.closeEntry();
                        count[0]++;
                    }
                }
            }
        } finally {
            cursor.close();
        }
    }

    private void showDataDialog(CloneRow cr) {
        new AlertDialog.Builder(this)
                .setTitle("App Data: " + cr.label)
                .setMessage("Export or import internal shared_prefs, databases (including SQLite WAL), and files as an open .zip archive.\n\n"
                        + "Migrating from another cloning tool? Export the clone's data directory as a .zip (e.g. via Data Directory FTP Server), then tap Import .zip.\n\n"
                        + "Note: Importing replaces existing clone data and restarts the clone. Pre-v1.3.0 clones must be re-cloned from the original app first.")
                .setPositiveButton("Export .zip", (d, w) -> {
                    pendingDataClone = cr;
                    Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("application/zip")
                            .putExtra(Intent.EXTRA_TITLE, cr.pkg + "-data.zip");
                    startActivityForResult(i, REQ_EXPORT_DATA);
                })
                .setNeutralButton("Import .zip", (d, w) -> {
                    pendingDataClone = cr;
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("*/*");
                    startActivityForResult(i, REQ_IMPORT_DATA);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void installOrPromptReplace(List<File> files, String pkg) {
        if (files == null || files.isEmpty()) return;
        if (!hasDifferentInstalledSigner(pkg)) {
            installSet(files, pkg);
            return;
        }
        File first = files.get(0);
        if (files.size() == 1) {
            showReplaceSignerDialog(files, pkg, first, false);
            return;
        }
        worker.execute(() -> {
            File bundleOut = first;
            try {
                File dir = first.getParentFile();
                File bundleZip = new File(dir, (pkg != null ? pkg : "clone") + ".apks");
                zipFiles(files, bundleZip);
                bundleOut = bundleZip;
            } catch (Throwable ignored) {
            }
            final File exportBundle = bundleOut;
            runOnUiThread(() -> {
                if (!uiAlive()) return;
                showReplaceSignerDialog(files, pkg, exportBundle, false);
            });
        });
    }

    private AlertDialog showBusyDialog(String title, String message) {
        View pView = getLayoutInflater().inflate(R.layout.dialog_progress, null);
        TextView statusTv = pView.findViewById(R.id.progStatus);
        TextView stageTv = pView.findViewById(R.id.progStage);
        pView.findViewById(R.id.progBatchBar).setVisibility(View.GONE);
        pView.findViewById(R.id.progBatchLabel).setVisibility(View.GONE);
        View pctView = pView.findViewById(R.id.progBatchPct);
        if (pctView != null) pctView.setVisibility(View.GONE);
        statusTv.setText(title);
        stageTv.setText(message);
        AlertDialog busy = new AlertDialog.Builder(this)
                .setView(pView)
                .setCancelable(false)
                .create();
        if (uiAlive()) busy.show();
        return busy;
    }

    private void exportCreatedApk(CreatedApkRow r) {
        if (r == null || r.apkFiles.isEmpty()) return;
        if (r.apkFiles.size() == 1) {
            launchExportPicker(r.baseApk, r.pkg);
            return;
        }
        AlertDialog busy = showBusyDialog("Packaging Split Bundle", "Creating " + r.pkg + ".apks...");
        worker.execute(() -> {
            File bundleZip = new File(r.dir, r.pkg + ".apks");
            try {
                zipFiles(r.apkFiles, bundleZip);
                runOnUiThread(() -> {
                    safeDismiss(busy);
                    if (!uiAlive()) return;
                    launchExportPicker(bundleZip, r.pkg);
                });
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    safeDismiss(busy);
                    if (!uiAlive()) return;
                    Toast.makeText(this, "Export failed: " + t.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private static void zipFiles(List<File> files, File outZip) throws java.io.IOException {
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(outZip))) {
            byte[] zbuf = new byte[65536];
            for (File f : files) {
                zos.putNextEntry(new ZipEntry(f.getName()));
                try (FileInputStream fis = new FileInputStream(f)) {
                    int r;
                    while ((r = fis.read(zbuf)) > 0) zos.write(zbuf, 0, r);
                }
                zos.closeEntry();
            }
        }
    }

    private static String stripCloneSuffix(String label, int cloneNum) {
        if (label == null || cloneNum <= 0) return label != null ? label : "";
        String suffix = " " + cloneNum;
        if (label.endsWith(suffix) && label.length() > suffix.length()) {
            return label.substring(0, label.length() - suffix.length()).trim();
        }
        return label;
    }

    private void showDoctorDialog(String title, File apkFile) {
        showDoctorDialog(title, apkFile, null);
    }

    private TextView makeDoctorPill(String text, int bgRes, int fgRes) {
        TextView pill = new TextView(this);
        pill.setText(text);
        pill.setTextSize(11f);
        pill.setTypeface(null, Typeface.BOLD);
        pill.setTextColor(getColor(fgRes));
        pill.setBackgroundResource(bgRes);
        pill.setPadding(dp(10), dp(4), dp(10), dp(4));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMarginEnd(dp(6));
        pill.setLayoutParams(lp);
        return pill;
    }

    private void showDoctorDialog(String title, File apkFile, String[] splitDirs) {
        AlertDialog busy = showBusyDialog("APK Doctor", "Inspecting " + title + "\u2026");
        worker.execute(() -> {
            String report = Doctor.inspectReport(apkFile, splitDirs);
            runOnUiThread(() -> {
                safeDismiss(busy);
                if (!uiAlive()) return;
                int blockers = 0;
                int warns = 0;
                int tips = 0;
                android.text.SpannableStringBuilder ssb = new android.text.SpannableStringBuilder(report);
                int pos = 0;
                for (String ln : report.split("\n", -1)) {
                    int end = pos + ln.length();
                    Integer tintColor = null;
                    if (ln.contains("[BLOCKER]")) {
                        blockers++;
                        tintColor = getColor(R.color.danger_fg);
                    } else if (ln.contains("[WARN]")) {
                        warns++;
                        tintColor = getColor(R.color.warn_fg);
                    } else if (ln.contains("[TIP]")) {
                        tips++;
                        tintColor = getColor(R.color.success_fg);
                    } else if (ln.contains("[INFO]")) {
                        tintColor = getColor(R.color.accent_dark);
                    }
                    if (tintColor != null && end > pos) {
                        ssb.setSpan(new android.text.style.ForegroundColorSpan(tintColor),
                                pos, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                    }
                    pos = end + 1;
                }

                LinearLayout root = new LinearLayout(this);
                root.setOrientation(LinearLayout.VERTICAL);
                int outerPad = dp(16);
                root.setPadding(outerPad, outerPad, outerPad, outerPad);

                HorizontalScrollView stripScroll = new HorizontalScrollView(this);
                stripScroll.setHorizontalScrollBarEnabled(false);
                LinearLayout strip = new LinearLayout(this);
                strip.setOrientation(LinearLayout.HORIZONTAL);
                strip.addView(blockers > 0
                        ? makeDoctorPill(blockers == 1 ? "1 Blocker" : blockers + " Blockers",
                                R.drawable.bg_btn_danger, R.color.danger_fg)
                        : makeDoctorPill("0 Blockers",
                                R.drawable.bg_update_pill, R.color.update_pill_fg));
                strip.addView(makeDoctorPill(warns == 1 ? "1 Warning" : warns + " Warnings",
                        R.drawable.bg_warn_pill, R.color.warn_fg));
                strip.addView(makeDoctorPill(tips == 1 ? "1 Tip" : tips + " Tips",
                        R.drawable.bg_count_pill, R.color.count_pill_fg));
                stripScroll.addView(strip);
                root.addView(stripScroll, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

                LinearLayout card = new LinearLayout(this);
                card.setOrientation(LinearLayout.VERTICAL);
                card.setBackgroundResource(R.drawable.bg_code_box);
                TextView tv = new TextView(this);
                int cardPad = dp(12);
                tv.setPadding(cardPad, cardPad, cardPad, cardPad);
                tv.setLineSpacing(0f, 1.18f);
                tv.setText(ssb);
                tv.setTextSize(12f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setTextIsSelectable(true);
                tv.setTextColor(getColor(R.color.text_primary));
                card.addView(tv, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

                ScrollView sv = new ScrollView(this);
                sv.addView(card, new ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
                LinearLayout.LayoutParams svLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                svLp.topMargin = dp(10);
                root.addView(sv, svLp);

                new AlertDialog.Builder(this)
                        .setTitle("Doctor: " + title)
                        .setView(root)
                        .setNegativeButton("Copy", (d, w) -> {
                            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                            if (cm != null) {
                                cm.setPrimaryClip(ClipData.newPlainText("APK Doctor", report));
                                Toast.makeText(this, "Doctor report copied", Toast.LENGTH_SHORT).show();
                            }
                        })
                        .setNeutralButton("Share", (d, w) -> {
                            Intent s = new Intent(Intent.ACTION_SEND)
                                    .setType("text/plain")
                                    .putExtra(Intent.EXTRA_SUBJECT, "APK Doctor: " + title)
                                    .putExtra(Intent.EXTRA_TEXT, report);
                            startActivity(Intent.createChooser(s, "Share Doctor report"));
                        })
                        .setPositiveButton("Close", null)
                        .show();
            });
        });
    }

    private void showCloneNotificationGuide(CloneRow cr) {
        Cloner.Options saved = loadAppOptions(cr.pkg, cr.origPkg);
        List<String> blockers = new ArrayList<>();
        if (saved.muteNotifications) blockers.add("Mute Notifications");
        if (saved.stripNotifications) blockers.add("Strip Notifications (POST_NOTIFICATIONS)");
        if (saved.standalone) blockers.add("Standalone Mode (disables Firebase/GMS)");
        if (saved.noAutostart) blockers.add("Disable Boot Autostart");

        StringBuilder msg = new StringBuilder();
        if (!blockers.isEmpty()) {
            msg.append("Active clone options affecting push/notifications:\n");
            for (String b : blockers) msg.append("\u2022 ").append(b).append('\n');
            msg.append("Turn these OFF in Edit \u2192 Upgrade & Install if you want notifications.\n\n");
        } else {
            msg.append("No clone options are blocking notifications in saved settings.\n\n");
        }
        msg.append("Required Android settings:\n")
                .append("1. Enable Notifications for ").append(cr.label).append(".\n")
                .append("2. Set Battery to Unrestricted so Android/OEM Doze doesn't stop background push services.\n\n")
                .append("Note: Rebuilt clones auto-rebase notification icons/sounds and prompt for Android 13+ notification permission. ")
                .append("Apps relying strictly on Google FCM with API keys locked to the original package/SHA-1 cannot receive FCM pushes in a renamed clone without root/microG.");

        new AlertDialog.Builder(MainActivity.this)
                .setTitle("Notifications & Push: " + cr.label)
                .setMessage(msg.toString())
                .setPositiveButton("Notification Settings", (d, w) -> {
                    try {
                        Intent i = new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, cr.pkg);
                        startActivity(i);
                    } catch (Throwable ignored) {
                        startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.parse("package:" + cr.pkg)));
                    }
                })
                .setNeutralButton("Battery & App Info", (d, w) ->
                        startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.parse("package:" + cr.pkg))))
                .setNegativeButton("Close", null)
                .show();
    }

    private void showCloneCrashLog(CloneRow cr) {
        AlertDialog busy = showBusyDialog("Crash Log", "Reading logs for " + cr.label + "\u2026");
        worker.execute(() -> {
            String text;
            try {
                Uri uri = Uri.parse("content://" + cr.pkg + ".openappcc.bootstrap/crash");
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    if (in == null) throw new IllegalStateException("No crash log available");
                    java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int r;
                    while ((r = in.read(buf)) > 0) baos.write(buf, 0, r);
                    text = new String(baos.toByteArray(), StandardCharsets.UTF_8).trim();
                    if (text.isEmpty()) text = "Crash log is empty.";
                }
            } catch (Throwable t) {
                text = "No crash log available for " + cr.label + ".\n(" + t.getMessage() + ")";
            }
            final String logText = text;
            runOnUiThread(() -> {
                safeDismiss(busy);
                if (!uiAlive()) return;
                LinearLayout root = new LinearLayout(this);
                root.setOrientation(LinearLayout.VERTICAL);
                int outerPad = dp(16);
                root.setPadding(outerPad, outerPad, outerPad, outerPad);

                LinearLayout card = new LinearLayout(this);
                card.setOrientation(LinearLayout.VERTICAL);
                card.setBackgroundResource(R.drawable.bg_code_box);
                TextView tv = new TextView(this);
                int cardPad = dp(12);
                tv.setPadding(cardPad, cardPad, cardPad, cardPad);
                tv.setLineSpacing(0f, 1.18f);
                tv.setText(logText);
                tv.setTextSize(11f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setTextIsSelectable(true);
                tv.setTextColor(getColor(R.color.text_primary));
                card.addView(tv, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
                ScrollView sv = new ScrollView(this);
                sv.addView(card, new ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
                root.addView(sv, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
                new AlertDialog.Builder(this)
                        .setTitle("Crash Log: " + cr.label)
                        .setView(root)
                        .setNegativeButton("Copy", (d, w) -> {
                            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                            if (cm != null) {
                                cm.setPrimaryClip(ClipData.newPlainText("Crash Log", logText));
                                Toast.makeText(this, "Crash log copied", Toast.LENGTH_SHORT).show();
                            }
                        })
                        .setNeutralButton("Share", (d, w) -> {
                            Intent s = new Intent(Intent.ACTION_SEND)
                                    .setType("text/plain")
                                    .putExtra(Intent.EXTRA_SUBJECT, "Crash Log: " + cr.label)
                                    .putExtra(Intent.EXTRA_TEXT, logText);
                            startActivity(Intent.createChooser(s, "Share crash log"));
                        })
                        .setPositiveButton("Close", null)
                        .show();
            });
        });
    }

    private void openApkPicker() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*");
        startActivityForResult(i, REQ_PICK_APK);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_EXPORT_PREFS && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri dest = data.getData();
            final AlertDialog busy = showBusyDialog("Exporting Settings", "Writing JSON backup...");
            worker.execute(() -> {
                try {
                    org.json.JSONObject root = new org.json.JSONObject();
                    Map<String, ?> all = prefs.getAll();
                    for (Map.Entry<String, ?> e : all.entrySet()) {
                        Object v = e.getValue();
                        if (v instanceof Boolean || v instanceof Integer || v instanceof Long || v instanceof String) {
                            org.json.JSONObject item = new org.json.JSONObject();
                            item.put("t", v instanceof Boolean ? "b" : (v instanceof Integer ? "i" : (v instanceof Long ? "l" : "s")));
                            item.put("v", v);
                            root.put(e.getKey(), item);
                        }
                    }
                    try (OutputStream out = getContentResolver().openOutputStream(dest)) {
                        if (out == null) throw new IllegalStateException("Cannot open export URI");
                        out.write(root.toString(2).getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    }
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        Toast.makeText(this, "Exported " + root.length() + " setting(s)", Toast.LENGTH_SHORT).show();
                    });
                } catch (Throwable t) {
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        Toast.makeText(this, "Export settings failed: " + t.getMessage(), Toast.LENGTH_LONG).show();
                    });
                }
            });
            return;
        }
        if (requestCode == REQ_IMPORT_PREFS && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri src = data.getData();
            final AlertDialog busy = showBusyDialog("Importing Settings", "Reading JSON backup...");
            worker.execute(() -> {
                try {
                    java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
                    try (InputStream in = getContentResolver().openInputStream(src)) {
                        if (in == null) throw new IllegalStateException("Cannot open settings file");
                        byte[] buf = new byte[8192];
                        int r;
                        while ((r = in.read(buf)) > 0) baos.write(buf, 0, r);
                    }
                    org.json.JSONObject root = new org.json.JSONObject(new String(baos.toByteArray(), StandardCharsets.UTF_8));
                    SharedPreferences.Editor ed = prefs.edit();
                    int n = 0;
                    java.util.Iterator<String> it = root.keys();
                    while (it.hasNext()) {
                        String k = it.next();
                        org.json.JSONObject item = root.optJSONObject(k);
                        if (item == null) continue;
                        String t = item.optString("t", "");
                        if ("b".equals(t)) { ed.putBoolean(k, item.getBoolean("v")); n++; }
                        else if ("i".equals(t)) { ed.putInt(k, item.getInt("v")); n++; }
                        else if ("l".equals(t)) { ed.putLong(k, item.getLong("v")); n++; }
                        else if ("s".equals(t)) { ed.putString(k, item.getString("v")); n++; }
                    }
                    ed.apply();
                    final int imported = n;
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        if (!uiAlive()) return;
                        setupSettings();
                        appsAdapter.notifyDataSetChanged();
                        Toast.makeText(this, "Imported " + imported + " setting(s)", Toast.LENGTH_SHORT).show();
                    });
                } catch (Throwable t) {
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        Toast.makeText(this, "Import settings failed: " + t.getMessage(), Toast.LENGTH_LONG).show();
                    });
                }
            });
            return;
        }
        if (requestCode == REQ_IMPORT_CLONE_KEY && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri src = data.getData();
            final AlertDialog busy = showBusyDialog("Copying File", "Reading selected APK or keystore...");
            worker.execute(() -> {
                File tmp = new File(getCacheDir(), "import_key_" + System.nanoTime() + ".bin");
                try (InputStream in = getContentResolver().openInputStream(src);
                     FileOutputStream fos = new FileOutputStream(tmp)) {
                    if (in == null) throw new IllegalStateException("Cannot open selected file");
                    byte[] buf = new byte[65536];
                    int r;
                    while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        if (!uiAlive()) {
                            tmp.delete();
                            return;
                        }
                        handleCloneKeyImportResult(tmp, null, null);
                    });
                } catch (Throwable t) {
                    tmp.delete();
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        Toast.makeText(this, "Cannot read file: " + t.getMessage(), Toast.LENGTH_LONG).show();
                    });
                }
            });
            return;
        }
        if (requestCode == REQ_CONFIRM_EXPORT_KEY) {
            if (resultCode == RESULT_OK && uiAlive()) {
                showExportCloneKeyPasswordDialog();
            }
            return;
        }
        if (requestCode == REQ_EXPORT_CLONE_KEY) {
            final char[] pw = pendingExportKeyPass;
            pendingExportKeyPass = null;
            if (resultCode == RESULT_OK && data != null && data.getData() != null && pw != null) {
                final Uri dest = data.getData();
                final AlertDialog busy = showBusyDialog("Exporting Clone Key", "Saving encrypted .p12 backup...");
                worker.execute(() -> {
                    try (OutputStream out = getContentResolver().openOutputStream(dest)) {
                        if (out == null) throw new IllegalStateException("Cannot open export URI");
                        String fp = Cloner.exportPrimaryKey(this, out, pw);
                        out.flush();
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            Toast.makeText(this, "Exported clone key (" + fp.toUpperCase(Locale.US) + ")", Toast.LENGTH_LONG).show();
                        });
                    } catch (Throwable t) {
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            Toast.makeText(this, "Export key failed: " + t.getMessage(), Toast.LENGTH_LONG).show();
                        });
                    } finally {
                        Arrays.fill(pw, '\0');
                    }
                });
            } else if (pw != null) {
                Arrays.fill(pw, '\0');
            }
            return;
        }
        if (requestCode == REQ_UNINSTALL) {
            pendingRefreshOnResume = true;
            scanInstalled();
            return;
        }
        if (requestCode == REQ_PICK_EXT_TREE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final CloneRow cr = pendingExtExportClone;
            if (cr == null) {
                pendingExtExportTreeUri = null;
                return;
            }
            pendingExtExportTreeUri = data.getData();
            Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("application/zip")
                    .putExtra(Intent.EXTRA_TITLE, cr.pkg + "-external-data.zip");
            startActivityForResult(i, REQ_SAVE_EXT_EXPORT);
            return;
        }
        if (requestCode == REQ_REPLACE_UNINSTALL) {
            List<File> files = pendingReplaceFiles;
            String pkg = pendingReplacePkg;
            if (pkg != null && files != null && !isPackageInstalled(pkg)) {
                pendingReplaceFiles = null;
                pendingReplacePkg = null;
                pendingReplaceExportFile = null;
                installSet(files, pkg);
            } else if (pkg != null && isPackageInstalled(pkg)) {
                Toast.makeText(this, "Uninstall cancelled. Existing clone kept.", Toast.LENGTH_LONG).show();
            }
            pendingRefreshOnResume = true;
            scanInstalled();
            return;
        }
        if (requestCode == REQ_SAVE_EXT_EXPORT && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri dest = data.getData();
            final CloneRow cr = pendingExtExportClone;
            final Uri treeUri = pendingExtExportTreeUri;
            final String chosenMount = pendingExtTreeMountPrefix != null ? pendingExtTreeMountPrefix : "";
            pendingExtExportClone = null;
            pendingExtExportTreeUri = null;
            pendingExtTreeMountPrefix = "";
            if (cr != null && treeUri != null) {
                final AlertDialog busy = showBusyDialog("Exporting Folder Data", "Reading files from " + cr.label + "...");
                worker.execute(() -> {
                    int[] count = {0};
                    File cachedSeed = null;
                    try {
                        String rootDocId = DocumentsContract.getTreeDocumentId(treeUri);
                        if (rootDocId == null || rootDocId.isEmpty()) {
                            throw new IllegalStateException("Selected folder did not return a valid document ID");
                        }
                        String startPrefix = chosenMount;
                        if (startPrefix.isEmpty()) {
                            String normId = rootDocId.replace('\\', '/');
                            if (normId.contains("Android/data/")) startPrefix = "__ext";
                            else if (normId.contains("Android/media/")) startPrefix = "__media";
                        }
                        cachedSeed = new File(getCacheDir(), "picked_ext_seed_" + System.currentTimeMillis() + ".zip");
                        try (OutputStream out = new FileOutputStream(cachedSeed);
                             ZipOutputStream zos = new ZipOutputStream(out)) {
                            byte[] buf = new byte[65536];
                            Set<String> seen = new HashSet<>();
                            exportDocTreeDir(treeUri, rootDocId, startPrefix, zos, seen, count, buf);
                            String meta = "package=" + cr.pkg + "\noriginal=" + cr.origPkg + "\n";
                            if (seen.add(AppData.META_NAME)) {
                                zos.putNextEntry(new ZipEntry(AppData.META_NAME));
                                zos.write(meta.getBytes(StandardCharsets.UTF_8));
                                zos.closeEntry();
                            }
                            zos.finish();
                        }
                        long totalBytes = cachedSeed.length();
                        try (FileInputStream in = new FileInputStream(cachedSeed);
                             OutputStream out = getContentResolver().openOutputStream(dest)) {
                            if (out == null) throw new IllegalStateException("Cannot open destination URI");
                            byte[] buf = new byte[65536];
                            int r;
                            while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
                            out.flush();
                        }
                        final int exported = count[0];
                        final String sizeStr = formatBytes(totalBytes);
                        final File readySeed = exported > 0 ? cachedSeed : null;
                        if (readySeed == null) cachedSeed.delete();
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            if (!uiAlive()) return;
                            if (exported > 0) {
                                new AlertDialog.Builder(this)
                                        .setTitle("Export Complete (" + sizeStr + ")")
                                        .setMessage("Exported " + exported + " file(s) (" + sizeStr + ") from " + cr.label
                                                + ".\n\nUpgrade this clone to openappcc now with this backup pre-loaded?")
                                        .setPositiveButton("Upgrade Now", (d, w) -> startUpgradeForOtherTool(cr, readySeed))
                                        .setNegativeButton("Done", (d, w) -> readySeed.delete())
                                        .show();
                            } else {
                                new AlertDialog.Builder(this)
                                        .setTitle("No Files Exported")
                                        .setMessage("The selected folder did not contain any readable files (cache, code_cache, lib, and oat are skipped).")
                                        .setPositiveButton("OK", null)
                                        .show();
                            }
                        });
                    } catch (Throwable t) {
                        if (cachedSeed != null) cachedSeed.delete();
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            if (!uiAlive()) return;
                            new AlertDialog.Builder(this)
                                    .setTitle("Export Failed")
                                    .setMessage(t.getMessage())
                                    .setPositiveButton("OK", null)
                                    .show();
                        });
                    }
                });
            }
            return;
        }
        if (requestCode == REQ_EXPORT_DATA && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri dest = data.getData();
            final CloneRow cr = pendingDataClone;
            pendingDataClone = null;
            if (cr != null) {
                final AlertDialog busy = showBusyDialog("Exporting Clone Data", "Archiving " + cr.label + "...");
                worker.execute(() -> {
                    Uri srcUri = Uri.parse("content://" + cr.pkg + ".openappcc.bootstrap/export");
                    try (InputStream in = getContentResolver().openInputStream(srcUri);
                         OutputStream out = getContentResolver().openOutputStream(dest)) {
                        if (in == null) throw new IllegalStateException("Clone does not expose data export (pre-v1.3.0 clone?)");
                        if (out == null) throw new IllegalStateException("Cannot open destination URI");
                        byte[] buf = new byte[65536];
                        long written = 0;
                        int r;
                        while ((r = in.read(buf)) > 0) {
                            out.write(buf, 0, r);
                            written += r;
                        }
                        out.flush();
                        final String sizeStr = formatBytes(written);
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            if (!uiAlive()) return;
                            Toast.makeText(this, "Exported " + sizeStr + " for " + cr.label, Toast.LENGTH_LONG).show();
                        });
                    } catch (Throwable t) {
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            if (!uiAlive()) return;
                            new AlertDialog.Builder(this)
                                    .setTitle("Export Failed")
                                    .setMessage(t.getMessage() + "\n\nPre-v1.3.0 clones must be re-cloned from the original app to enable data transfer.")
                                    .setPositiveButton("OK", null)
                                    .show();
                        });
                    }
                });
            }
            return;
        }
        if (requestCode == REQ_IMPORT_DATA && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri src = data.getData();
            final CloneRow cr = pendingDataClone;
            pendingDataClone = null;
            if (cr != null) {
                final AlertDialog busy = showBusyDialog("Importing Clone Data", "Restoring archive into " + cr.label + "...");
                worker.execute(() -> {
                    File tmpSrc = new File(getCacheDir(), "import_src_" + System.currentTimeMillis() + ".zip");
                    File tmpNorm = new File(getCacheDir(), "import_norm_" + System.currentTimeMillis() + ".zip");
                    try {
                        try (InputStream in = getContentResolver().openInputStream(src);
                             FileOutputStream fos = new FileOutputStream(tmpSrc)) {
                            if (in == null) throw new IllegalStateException("Cannot open source archive");
                            byte[] buf = new byte[65536];
                            int r;
                            while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                        }
                        Set<String> queried = Cloner.queriedPackagesOf(new File(cr.sourceDir));
                        int count = AppData.normalizeZip(tmpSrc, tmpNorm, cr.origPkg, cr.pkg, queried);
                        Uri dstUri = Uri.parse("content://" + cr.pkg + ".openappcc.bootstrap/import");
                        try (FileInputStream in = new FileInputStream(tmpNorm);
                             OutputStream out = getContentResolver().openOutputStream(dstUri, "w")) {
                            if (out == null) throw new IllegalStateException("Clone does not expose data import (pre-v1.3.0 clone?)");
                            byte[] buf = new byte[65536];
                            int r;
                            while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
                            out.flush();
                        }
                        final int entryCount = count;
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            if (!uiAlive()) return;
                            Toast.makeText(this,
                                    "Imported " + entryCount + " item(s) into " + cr.label + ". Restarting clone.",
                                    Toast.LENGTH_LONG).show();
                        });
                    } catch (Throwable t) {
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            if (!uiAlive()) return;
                            new AlertDialog.Builder(this)
                                    .setTitle("Import Failed")
                                    .setMessage(t.getMessage())
                                    .setPositiveButton("OK", null)
                                    .show();
                        });
                    } finally {
                        tmpSrc.delete();
                        tmpNorm.delete();
                    }
                });
            }
            return;
        }
        if (requestCode == REQ_PICK_CUSTOM_ICON && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri src = data.getData();
            worker.execute(() -> {
                File tmp = new File(getCacheDir(), "picked_icon_" + System.currentTimeMillis() + ".png");
                try {
                    try (InputStream in = getContentResolver().openInputStream(src);
                         FileOutputStream fos = new FileOutputStream(tmp)) {
                        if (in == null) throw new IllegalStateException("Cannot open selected image");
                        byte[] buf = new byte[65536];
                        int r;
                        while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                    }
                    if (android.graphics.BitmapFactory.decodeFile(tmp.getAbsolutePath()) == null) {
                        throw new IllegalArgumentException("File is not a decodable image");
                    }
                    if (pendingCustomIconFile != null) cleanupTempPickedSeed(pendingCustomIconFile);
                    pendingCustomIconFile = tmp;
                    runOnUiThread(() -> {
                        if (!uiAlive()) return;
                        if (pendingCustomIconBtn != null) {
                            pendingCustomIconBtn.setText("Custom Icon Image: Selected (tap to clear)");
                        }
                        if (pendingCustomIconRefresh != null) pendingCustomIconRefresh.run();
                        Toast.makeText(this, "Custom icon ready", Toast.LENGTH_SHORT).show();
                    });
                } catch (Throwable t) {
                    tmp.delete();
                    runOnUiThread(() -> {
                        if (!uiAlive()) return;
                        Toast.makeText(this, "Invalid icon image: " + t.getMessage(), Toast.LENGTH_LONG).show();
                    });
                }
            });
            return;
        }
        if (requestCode == REQ_PICK_SEED_DATA && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri src = data.getData();
            worker.execute(() -> {
                File tmp = new File(getCacheDir(), "picked_seed_" + System.currentTimeMillis() + ".zip");
                try {
                    try (InputStream in = getContentResolver().openInputStream(src);
                         FileOutputStream fos = new FileOutputStream(tmp)) {
                        if (in == null) throw new IllegalStateException("Cannot open selected archive");
                        byte[] buf = new byte[65536];
                        int r;
                        while ((r = in.read(buf)) > 0) fos.write(buf, 0, r);
                    }
                    if (!AppData.hasZipMagic(tmp)) {
                        throw new IllegalArgumentException(AppData.UNSUPPORTED_MSG);
                    }
                    pendingSeedDataFile = tmp;
                    runOnUiThread(() -> {
                        if (!uiAlive()) return;
                        if (pendingSeedDataBtn != null) {
                            pendingSeedDataBtn.setText("Initial App Data (.zip): Selected (tap to clear)");
                        }
                        Toast.makeText(this, "Seed data archive ready", Toast.LENGTH_SHORT).show();
                    });
                } catch (Throwable t) {
                    tmp.delete();
                    runOnUiThread(() -> {
                        if (!uiAlive()) return;
                        new AlertDialog.Builder(this)
                                .setTitle("Invalid Data Archive")
                                .setMessage(t.getMessage())
                                .setPositiveButton("OK", null)
                                .show();
                    });
                }
            });
            return;
        }
        if (requestCode == REQ_EXPORT_APK && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri dest = data.getData();
            final File srcFile = pendingExportApk;
            pendingExportApk = null;
            if (srcFile != null && srcFile.exists()) {
                final AlertDialog busy = showBusyDialog("Exporting APK", "Saving " + srcFile.getName() + "...");
                worker.execute(() -> {
                    try (FileInputStream in = new FileInputStream(srcFile);
                         OutputStream out = getContentResolver().openOutputStream(dest)) {
                        if (out == null) throw new IllegalStateException("Cannot open export URI");
                        byte[] buf = new byte[65536];
                        int r;
                        while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
                        out.flush();
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            Toast.makeText(this, "Exported APK successfully", Toast.LENGTH_LONG).show();
                        });
                    } catch (Throwable t) {
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            Toast.makeText(this, "Export failed: " + t.getMessage(), Toast.LENGTH_LONG).show();
                        });
                    }
                });
            }
            return;
        }
        if ((requestCode == REQ_PICK_APK || requestCode == REQ_PICK_UPDATE_APK)
                && (resultCode != RESULT_OK || data == null || data.getData() == null)) {
            if (requestCode == REQ_PICK_UPDATE_APK) {
                pendingUpdateClone = null;
                if (pendingPreloadedSeedFile != null) {
                    cleanupTempPickedSeed(pendingPreloadedSeedFile);
                    pendingPreloadedSeedFile = null;
                }
            }
            return;
        }
        if ((requestCode == REQ_PICK_APK || requestCode == REQ_PICK_UPDATE_APK)
                && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final CloneRow updateTarget = requestCode == REQ_PICK_UPDATE_APK ? pendingUpdateClone : null;
            pendingUpdateClone = null;
            Uri uri = data.getData();
            final AlertDialog busy = showBusyDialog("Reading Package", "Copying and inspecting APK/XAPK...");
            worker.execute(() -> {
                try {
                    long stamp = System.currentTimeMillis();
                    File picked = new File(getCacheDir(), "picked_" + stamp + ".apk");
                    try (InputStream in = getContentResolver().openInputStream(uri);
                         FileOutputStream out = new FileOutputStream(picked)) {
                        if (in == null) throw new IllegalStateException("Cannot open picked URI");
                        byte[] buf = new byte[65536];
                        int r;
                        while ((r = in.read(buf)) > 0) out.write(buf, 0, r);
                    }
                    File bundleDir = new File(getCacheDir(), "picked_bundle_" + stamp);
                    File[] unpacked = Cloner.unpackApkOrBundle(picked, bundleDir);
                    File baseApk = unpacked[0];
                    if (unpacked.length > 1 || !baseApk.equals(picked)) {
                        if (!picked.delete()) picked.deleteOnExit();
                    }
                    String pkg = Cloner.packageOf(baseApk);
                    PackageInfo pi = getPackageManager().getPackageArchiveInfo(baseApk.getAbsolutePath(), 0);
                    AppRow extRow = new AppRow();
                    extRow.pkg = pkg;
                    extRow.sourceDir = baseApk.getAbsolutePath();
                    if (unpacked.length > 1) {
                        String[] splits = new String[unpacked.length - 1];
                        for (int i = 1; i < unpacked.length; i++) {
                            splits[i - 1] = unpacked[i].getAbsolutePath();
                        }
                        extRow.splitDirs = splits;
                    }
                    if (pi != null && pi.applicationInfo != null) {
                        pi.applicationInfo.sourceDir = baseApk.getAbsolutePath();
                        pi.applicationInfo.publicSourceDir = baseApk.getAbsolutePath();
                        if (extRow.splitDirs != null) {
                            pi.applicationInfo.splitSourceDirs = extRow.splitDirs;
                            pi.applicationInfo.splitPublicSourceDirs = extRow.splitDirs;
                        }
                        CharSequence lbl = pi.applicationInfo.loadLabel(getPackageManager());
                        extRow.label = (lbl != null && lbl.length() > 0) ? String.valueOf(lbl) : pkg;
                        extRow.icon = pi.applicationInfo.loadIcon(getPackageManager());
                    } else {
                        extRow.label = pkg;
                    }
                    final File singleExternal = unpacked.length == 1 ? baseApk : null;
                    final File seed = pendingPreloadedSeedFile;
                    pendingPreloadedSeedFile = null;
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        if (!uiAlive()) return;
                        openCloneStudio(extRow, singleExternal, updateTarget, seed);
                    });
                } catch (Throwable t) {
                    if (pendingPreloadedSeedFile != null) {
                        cleanupTempPickedSeed(pendingPreloadedSeedFile);
                        pendingPreloadedSeedFile = null;
                    }
                    runOnUiThread(() -> {
                        safeDismiss(busy);
                        if (!uiAlive()) return;
                        Toast.makeText(this, "Cannot read APK/XAPK: " + t.getMessage(), Toast.LENGTH_LONG).show();
                    });
                }
            });
        }
    }

    private void clearCloneCache() {
        AlertDialog busy = showBusyDialog("Clearing Cache", "Removing cached clone APKs\u2026");
        worker.execute(() -> {
            int deleted = deleteDir(new File(getCacheDir(), "clones"));
            File[] cacheFiles = getCacheDir().listFiles();
            if (cacheFiles != null) {
                for (File f : cacheFiles) {
                    if (f.getName().startsWith("picked_")) {
                        deleted += f.isDirectory() ? deleteDir(f) : (f.delete() ? 1 : 0);
                    }
                }
            }
            final int total = deleted;
            runOnUiThread(() -> {
                safeDismiss(busy);
                if (!uiAlive()) return;
                Toast.makeText(this, "Cleared " + total + " cached file(s)", Toast.LENGTH_SHORT).show();
                scanCreatedApks();
            });
        });
    }

    private long dirSize(File dir) {
        if (dir == null || !dir.exists()) return 0L;
        if (!dir.isDirectory()) return dir.length();
        long sum = 0L;
        File[] kids = dir.listFiles();
        if (kids != null) {
            for (File k : kids) sum += k.isDirectory() ? dirSize(k) : k.length();
        }
        return sum;
    }

    private void scanCreatedApks() {
        if (worker.isShutdown()) return;
        final int seq = ++apkScanSeq;
        scanningApks = true;
        if (apksLoadingTitle != null && createdApks.isEmpty()) {
            apksLoadingTitle.setText("Scanning staged APKs\u2026");
        }
        if (apksLoadingSub != null && createdApks.isEmpty()) {
            apksLoadingSub.setText("Inspecting cached builds\u2026");
        }
        syncTopScanBar();
        syncApksPageState();
        worker.execute(() -> {
            try {
                PackageManager pm = getPackageManager();
                File root = new File(getCacheDir(), "clones");
                List<CreatedApkRow> scanned = new ArrayList<>();
                File[] dirs = root.listFiles();
                if (dirs != null) {
                    for (File d : dirs) {
                        if (seq != apkScanSeq) return;
                        if (!d.isDirectory()) continue;
                        File base = new File(d, "base.apk");
                        if (!base.exists()) continue;
                        CreatedApkRow r = new CreatedApkRow();
                        r.dir = d;
                        r.baseApk = base;
                        r.modifiedMs = base.lastModified();
                        r.totalBytes = dirSize(d);
                        File[] kids = d.listFiles();
                        if (kids != null) {
                            for (File k : kids) {
                                if (k.isFile() && k.getName().endsWith(".apk")) {
                                    r.apkFiles.add(k);
                                }
                            }
                        }
                        Collections.sort(r.apkFiles, (a, b) -> {
                            boolean ab = "base.apk".equals(a.getName());
                            boolean bb = "base.apk".equals(b.getName());
                            if (ab != bb) return ab ? -1 : 1;
                            return a.getName().compareToIgnoreCase(b.getName());
                        });
                        r.pkg = d.getName();
                        r.origPkg = "(unknown)";
                        r.label = d.getName();
                        r.versionName = "";
                        r.cloneNum = 1;
                        try {
                            PackageInfo pi = pm.getPackageArchiveInfo(base.getAbsolutePath(), PackageManager.GET_META_DATA);
                            if (pi != null) {
                                r.pkg = pi.packageName != null ? pi.packageName : r.pkg;
                                r.versionName = pi.versionName != null ? pi.versionName : "";
                                r.versionCode = pi.getLongVersionCode();
                                ApplicationInfo ai = pi.applicationInfo;
                                if (ai != null) {
                                    ai.sourceDir = base.getAbsolutePath();
                                    ai.publicSourceDir = base.getAbsolutePath();
                                    CharSequence lbl = ai.loadLabel(pm);
                                    if (lbl != null && lbl.length() > 0) r.label = lbl.toString();
                                    if (ai.metaData != null) {
                                        String orig = ai.metaData.getString("io.openappcc.ORIGINAL");
                                        if (orig != null && !orig.isEmpty()) r.origPkg = orig;
                                        int cn = ai.metaData.getInt("io.openappcc.CLONE", 0);
                                        if (cn > 0) r.cloneNum = cn;
                                        r.hasSpoofSig = ai.metaData.containsKey("io.openappcc.ORIGINAL_SIG");
                                    }
                                    try {
                                        r.icon = ai.loadIcon(pm);
                                    } catch (Exception ignored) {
                                    }
                                }
                            }
                        } catch (Exception ignored) {
                        }
                        if (r.pkg.equals(d.getName()) || "(unknown)".equals(r.origPkg)) {
                            try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(base)) {
                                ZipEntry man = zf.getEntry("AndroidManifest.xml");
                                if (man != null) {
                                    Axml ax;
                                    try (InputStream in = zf.getInputStream(man)) {
                                        ax = Axml.parse(Cloner.readAll(in));
                                    }
                                    Axml.Node manifest = ax.element("manifest");
                                    if (manifest != null) {
                                        Axml.Attr pa = Axml.attr(manifest, "package");
                                        if (pa != null && pa.raw != null && !pa.raw.isEmpty()) r.pkg = pa.raw;
                                        Axml.Attr vn = Axml.attr(manifest, "versionName");
                                        if (r.versionName.isEmpty() && vn != null && vn.raw != null) r.versionName = vn.raw;
                                        Axml.Attr vc = Axml.attr(manifest, "versionCode");
                                        if (r.versionCode == 0 && vc != null) r.versionCode = vc.data;
                                    }
                                    Axml.Node origMeta = Cloner.findMetaNode(ax, "io.openappcc.ORIGINAL");
                                    Axml.Attr ov = origMeta != null ? Axml.attr(origMeta, "value") : null;
                                    if ("(unknown)".equals(r.origPkg) && ov != null && ov.raw != null && !ov.raw.isEmpty()) {
                                        r.origPkg = ov.raw;
                                    }
                                    Axml.Node cnMeta = Cloner.findMetaNode(ax, "io.openappcc.CLONE");
                                    Axml.Attr cv = cnMeta != null ? Axml.attr(cnMeta, "value") : null;
                                    if (cv != null && cv.data > 0) r.cloneNum = cv.data;
                                    if (!r.hasSpoofSig && Cloner.findMetaNode(ax, "io.openappcc.ORIGINAL_SIG") != null) {
                                        r.hasSpoofSig = true;
                                    }
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                        try {
                            PackageInfo instPi = pm.getPackageInfo(r.pkg, 0);
                            if (instPi != null) {
                                r.installed = true;
                                r.installedVersionCode = instPi.getLongVersionCode();
                            }
                        } catch (Throwable ignored) {
                        }
                        if (r.icon == null) r.icon = getApplicationInfo().loadIcon(pm);
                        scanned.add(r);
                    }
                }
                if (seq != apkScanSeq) return;
                Collections.sort(scanned, (a, b) -> Long.compare(b.modifiedMs, a.modifiedMs));
                long bytesSum = 0L;
                for (CreatedApkRow r : scanned) bytesSum += r.totalBytes;
                final long finalBytes = bytesSum;
                runOnUiThread(() -> {
                    if (!uiAlive() || seq != apkScanSeq) return;
                    scanningApks = false;
                    createdApks.clear();
                    createdApks.addAll(scanned);
                    tabApks.setText(createdApks.isEmpty() ? getString(R.string.tab_apks) : "APKs (" + createdApks.size() + ")");
                    apksSummaryView.setText(createdApks.size() + " created APK(s) • " + formatBytes(finalBytes));
                    applyApksFilter();
                    syncTopScanBar();
                });
            } catch (Throwable ignored) {
                runOnUiThread(() -> {
                    if (!uiAlive() || seq != apkScanSeq) return;
                    scanningApks = false;
                    syncTopScanBar();
                    syncApksPageState();
                });
            }
        });
    }

    private void confirmDeleteAllCreatedApks() {
        if (createdApks.isEmpty()) {
            Toast.makeText(this, "No created APKs to delete", Toast.LENGTH_SHORT).show();
            return;
        }
        long bytes = 0L;
        for (CreatedApkRow r : createdApks) bytes += r.totalBytes;
        final int count = createdApks.size();
        new AlertDialog.Builder(this)
                .setTitle("Delete All Created APKs?")
                .setMessage("Delete all " + count + " created APK build(s) (" + formatBytes(bytes) + ") from cache?\n\nInstalled clones will not be affected.")
                .setPositiveButton("Delete All", (d, w) -> {
                    AlertDialog busy = showBusyDialog("Deleting APKs", "Removing " + count + " staged build(s)\u2026");
                    worker.execute(() -> {
                        int deleted = deleteDir(new File(getCacheDir(), "clones"));
                        runOnUiThread(() -> {
                            safeDismiss(busy);
                            if (!uiAlive()) return;
                            Toast.makeText(this, "Deleted " + count + " build(s) (" + deleted + " item(s))", Toast.LENGTH_SHORT).show();
                            scanCreatedApks();
                        });
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private CloneRow buildTargetCloneRow(CreatedApkRow r) {
        CloneRow cr = new CloneRow();
        cr.pkg = r.pkg;
        cr.origPkg = r.origPkg;
        cr.label = r.label;
        cr.versionName = r.versionName;
        cr.versionCode = r.versionCode;
        cr.sourceDir = r.baseApk.getAbsolutePath();
        if (r.apkFiles.size() > 1) {
            List<String> splits = new ArrayList<>();
            for (File f : r.apkFiles) {
                if (!"base.apk".equals(f.getName())) splits.add(f.getAbsolutePath());
            }
            cr.splitDirs = splits.toArray(new String[0]);
        }
        cr.cloneNum = r.cloneNum;
        cr.hasSpoofSig = r.hasSpoofSig;
        cr.icon = r.icon;
        return cr;
    }

    private AppRow buildSelfAppRow(CreatedApkRow r) {
        AppRow ar = new AppRow();
        ar.pkg = r.origPkg != null && !"(unknown)".equals(r.origPkg) ? r.origPkg : r.pkg;
        ar.label = stripCloneSuffix(r.label, r.cloneNum);
        ar.sourceDir = r.baseApk.getAbsolutePath();
        if (r.apkFiles.size() > 1) {
            List<String> splits = new ArrayList<>();
            for (File f : r.apkFiles) {
                if (!"base.apk".equals(f.getName())) splits.add(f.getAbsolutePath());
            }
            ar.splitDirs = splits.toArray(new String[0]);
        }
        ar.versionName = r.versionName;
        ar.versionCode = r.versionCode;
        ar.icon = r.icon;
        ar.highestCloneNum = r.cloneNum;
        return ar;
    }

    private int deleteDir(File dir) {
        if (dir == null) return 0;
        boolean symlink = false;
        try {
            symlink = java.nio.file.Files.isSymbolicLink(dir.toPath());
        } catch (Throwable ignored) {
        }
        if (!symlink && !dir.exists()) return 0;
        int count = 0;
        if (!symlink && dir.isDirectory()) {
            File[] kids = dir.listFiles();
            if (kids != null) {
                for (File k : kids) count += deleteDir(k);
            }
        }
        if (dir.delete()) count++;
        return count;
    }

    private static int filterSectionRows(LinearLayout container, String query) {
        int hits = 0;
        for (int i = 0; i < container.getChildCount(); i++) {
            View child = container.getChildAt(i);
            if (query.isEmpty()) {
                child.setVisibility(View.VISIBLE);
                hits++;
            } else {
                String txt = collectViewText(child).toLowerCase(Locale.US);
                boolean match = txt.contains(query);
                child.setVisibility(match ? View.VISIBLE : View.GONE);
                if (match) hits++;
            }
        }
        return hits;
    }

    private static String collectViewText(View v) {
        if (v instanceof TextView) {
            TextView tv = (TextView) v;
            CharSequence t = tv.getText();
            CharSequence h = tv.getHint();
            return (t != null ? t.toString() : "") + " " + (h != null ? h.toString() : "");
        }
        if (v instanceof ViewGroup) {
            StringBuilder sb = new StringBuilder();
            ViewGroup vg = (ViewGroup) v;
            for (int i = 0; i < vg.getChildCount(); i++) {
                sb.append(collectViewText(vg.getChildAt(i))).append(' ');
            }
            return sb.toString();
        }
        return "";
    }

    static final class StudioBlock {
        final View header;
        final LinearLayout body;
        final TextView countPill, chevron;
        final boolean defaultExpanded;
        boolean expanded;

        StudioBlock(View header, LinearLayout body, TextView countPill, TextView chevron, boolean defaultExpanded) {
            this.header = header;
            this.body = body;
            this.countPill = countPill;
            this.chevron = chevron;
            this.defaultExpanded = defaultExpanded;
            this.expanded = defaultExpanded;
        }

        void setExpanded(boolean open) {
            body.setVisibility(open ? View.VISIBLE : View.GONE);
            chevron.setText(open ? "\u25be" : "\u25b8");
        }
    }

    private static int parseNonNegInt(String raw) {
        if (raw == null || raw.isEmpty()) return 0;
        try {
            return Math.max(0, Integer.parseInt(raw));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static void updateColorSwatch(GradientDrawable swatch, String hex) {
        if (hex != null && !hex.isEmpty()) {
            try {
                swatch.setColor(Color.parseColor(hex));
                return;
            } catch (IllegalArgumentException ignored) {
            }
        }
        swatch.setColor(Color.TRANSPARENT);
    }

    private boolean isControlRowActive(View v, Cloner.Options baseDef, int defaultScaleIdx,
                                       String lockPinHash, boolean hasCustomIcon, boolean hasSeed) {
        int id = v.getId();
        if (id == R.id.btnPickCustomIcon) return hasCustomIcon;
        if (id == R.id.btnPickSeedData) return hasSeed;
        if (id == R.id.btnResetAppDefaults) return false;
        if (id == R.id.dlgLockPin) return lockPinHash != null && !lockPinHash.isEmpty();
        if (v instanceof Switch) {
            Switch sw = (Switch) v;
            return sw.isChecked();
        }
        if (v instanceof EditText) {
            EditText et = (EditText) v;
            return et.getText() != null && !et.getText().toString().trim().isEmpty();
        }
        if (v instanceof ViewGroup) {
            ViewGroup vg = (ViewGroup) v;
            for (int i = 0; i < vg.getChildCount(); i++) {
                View c = vg.getChildAt(i);
                int cid = c.getId();
                if (cid == R.id.spBadgeSize) return ((Spinner) c).getSelectedItemPosition() != defaultScaleIdx;
                if (cid == R.id.sbIconSaturation) return ((SeekBar) c).getProgress() != 100;
                if (cid == R.id.sbBrightness) return ((SeekBar) c).getProgress() != 0;
                if (cid == R.id.sbFontScale) return ((SeekBar) c).getProgress() != 25;
                if (c instanceof Spinner) return ((Spinner) c).getSelectedItemPosition() != 0;
                if (isControlRowActive(c, baseDef, defaultScaleIdx, lockPinHash, hasCustomIcon, hasSeed)) return true;
            }
        }
        return false;
    }

    private int countActiveInBlock(LinearLayout container, Cloner.Options baseDef, int defaultScaleIdx,
                                   String lockPinHash, boolean hasCustomIcon, boolean hasSeed) {
        int active = 0;
        for (int i = 0; i < container.getChildCount(); i++) {
            View child = container.getChildAt(i);
            Object tag = child.getTag();
            if ("sub".equals(tag) || "div".equals(tag)) continue;
            if (child.getId() == R.id.btnResetAppDefaults) continue;
            if (isControlRowActive(child, baseDef, defaultScaleIdx, lockPinHash, hasCustomIcon, hasSeed)) {
                active++;
            }
        }
        return active;
    }

    private int filterBlockRows(LinearLayout container, String query, boolean activeOnly,
                                Cloner.Options baseDef, int defaultScaleIdx,
                                String lockPinHash, boolean hasCustomIcon, boolean hasSeed) {
        boolean filtering = !query.isEmpty() || activeOnly;
        int n = container.getChildCount();
        if (!filtering) {
            for (int i = 0; i < n; i++) container.getChildAt(i).setVisibility(View.VISIBLE);
            return n;
        }
        int hits = 0;
        int subIdx = -1;
        int subHits = 0;
        for (int i = 0; i < n; i++) {
            View child = container.getChildAt(i);
            Object tag = child.getTag();
            if ("div".equals(tag)) {
                child.setVisibility(View.GONE);
                continue;
            }
            if ("sub".equals(tag)) {
                if (subIdx >= 0) container.getChildAt(subIdx).setVisibility(subHits > 0 ? View.VISIBLE : View.GONE);
                subIdx = i;
                subHits = 0;
                child.setVisibility(View.GONE);
                continue;
            }
            boolean matchQ = query.isEmpty() || collectViewText(child).toLowerCase(Locale.US).contains(query);
            boolean matchA = !activeOnly || isControlRowActive(child, baseDef, defaultScaleIdx, lockPinHash, hasCustomIcon, hasSeed);
            boolean show = matchQ && matchA;
            child.setVisibility(show ? View.VISIBLE : View.GONE);
            if (show) {
                hits++;
                subHits++;
            }
        }
        if (subIdx >= 0) container.getChildAt(subIdx).setVisibility(subHits > 0 ? View.VISIBLE : View.GONE);
        return hits;
    }

    private void showCopyFromDialog(String excludePkg, String excludeClonePkg,
                                    java.util.function.Consumer<Cloner.Options> onCopied) {
        List<String> pkgs = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String k : prefs.getAll().keySet()) {
            if (!k.startsWith("app:") || !k.endsWith(":saved")) continue;
            if (!prefs.getBoolean(k, false)) continue;
            String p = k.substring(4, k.length() - 6);
            if (p.isEmpty() || p.equals(excludePkg) || p.equals(excludeClonePkg) || !seen.add(p)) continue;
            String disp = p;
            AppRow ar = allAppsByPkg.get(p);
            if (ar != null) {
                disp = ar.label + " (" + p + ")";
            } else {
                for (CloneRow cr : cloneRows) {
                    if (p.equals(cr.pkg)) {
                        disp = cr.label + " (#" + cr.cloneNum + " • " + p + ")";
                        break;
                    }
                }
            }
            pkgs.add(p);
            labels.add(disp);
        }
        if (pkgs.isEmpty()) {
            Toast.makeText(this, "No other saved app profiles yet", Toast.LENGTH_SHORT).show();
            return;
        }
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < pkgs.size(); i++) order.add(i);
        Collections.sort(order, (a, b) -> labels.get(a).compareToIgnoreCase(labels.get(b)));
        String[] sortedLabels = new String[order.size()];
        String[] sortedPkgs = new String[order.size()];
        for (int i = 0; i < order.size(); i++) {
            sortedLabels[i] = labels.get(order.get(i));
            sortedPkgs[i] = pkgs.get(order.get(i));
        }
        new AlertDialog.Builder(this)
                .setTitle("Copy Settings From…")
                .setItems(sortedLabels, (d, which) -> {
                    Cloner.Options copied = loadAppOptions(sortedPkgs[which], null);
                    onCopied.accept(copied);
                    Toast.makeText(this, "Copied profile from " + sortedLabels[which], Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    static final class AppVH {
        View cardRoot;
        ImageView icon;
        TextView badge, label, profilePill, pkg, status, minus, copies, plus;
        CheckBox check;
    }

    final class AppsAdapter extends BaseAdapter {
        @Override public int getCount() { return shownApps.size(); }
        @Override public AppRow getItem(int pos) { return shownApps.get(pos); }
        @Override public long getItemId(int pos) { return pos; }

        @Override
        public View getView(int pos, View convertView, ViewGroup parent) {
            View row;
            AppVH vh;
            if (convertView == null) {
                row = getLayoutInflater().inflate(R.layout.row_app, parent, false);
                vh = new AppVH();
                View card = row.findViewById(R.id.appCardRoot);
                vh.cardRoot = card != null ? card : row;
                vh.icon = row.findViewById(R.id.icon);
                vh.badge = row.findViewById(R.id.badge);
                vh.label = row.findViewById(R.id.label);
                vh.profilePill = row.findViewById(R.id.appProfilePill);
                vh.pkg = row.findViewById(R.id.pkg);
                vh.status = row.findViewById(R.id.status);
                vh.minus = row.findViewById(R.id.minus);
                vh.copies = row.findViewById(R.id.copies);
                vh.plus = row.findViewById(R.id.plus);
                vh.check = row.findViewById(R.id.check);
                row.setTag(vh);
            } else {
                row = convertView;
                vh = (AppVH) row.getTag();
            }
            AppRow app = getItem(pos);

            vh.cardRoot.setBackgroundResource(app.selected ? R.drawable.bg_card_selected : R.drawable.bg_card_interactive);
            vh.icon.setImageDrawable(app.icon);
            if (app.existingClones > 0) {
                vh.badge.setVisibility(View.VISIBLE);
                vh.badge.setText(String.valueOf(app.existingClones));
            } else {
                vh.badge.setVisibility(View.GONE);
            }

            vh.label.setText(app.label);
            vh.profilePill.setVisibility(hasAppOptions(app.pkg) ? View.VISIBLE : View.GONE);
            vh.pkg.setText(app.pkg);

            StringBuilder st = new StringBuilder();
            if (app.versionName != null && !app.versionName.isEmpty()) st.append("v").append(app.versionName);
            if (app.splitDirs != null && app.splitDirs.length > 0) {
                if (st.length() > 0) st.append(" • ");
                st.append("Split (").append(app.splitDirs.length + 1).append(")");
            }
            if (app.existingClones > 0) {
                if (st.length() > 0) st.append(" • ");
                st.append("Cloned x").append(app.existingClones);
            }
            if (st.length() == 0) st.append(app.isSystem ? "System app" : "User app");
            vh.status.setText(st.toString());

            vh.copies.setText(String.valueOf(app.copies));
            vh.minus.setOnClickListener(v -> {
                if (app.copies > 1) {
                    app.copies--;
                    vh.copies.setText(String.valueOf(app.copies));
                }
            });
            vh.plus.setOnClickListener(v -> {
                if (app.copies < 9) {
                    app.copies++;
                    vh.copies.setText(String.valueOf(app.copies));
                }
            });

            vh.check.setOnCheckedChangeListener(null);
            vh.check.setChecked(app.selected);
            vh.check.setOnCheckedChangeListener((btn, isChecked) -> {
                app.selected = isChecked;
                vh.cardRoot.setBackgroundResource(isChecked ? R.drawable.bg_card_selected : R.drawable.bg_card_interactive);
                updateSelectionHint();
            });

            row.setOnClickListener(v -> openCloneStudio(app, null));
            row.setOnLongClickListener(v -> {
                showDoctorDialog(app.label, new File(app.sourceDir), app.splitDirs);
                return true;
            });
            return row;
        }
    }

    static final class CloneVH {
        ImageView icon;
        TextView label, updatePill, keyPill, numPill, pkg, orig, note, btnOpen, btnUpdate, btnEdit, btnMore;
        GradientDrawable pillBg;
    }

    private void confirmUpgradeAllClones() {
        List<CloneRow> targets = new ArrayList<>();
        for (CloneRow c : cloneRows) {
            if (!c.isOtherTool && isCloneUpgradable(c)) {
                targets.add(c);
            }
        }
        if (targets.isEmpty()) {
            Toast.makeText(this, "All openappcc clones are up to date", Toast.LENGTH_SHORT).show();
            return;
        }
        StringBuilder preview = new StringBuilder();
        int shown = Math.min(6, targets.size());
        for (int i = 0; i < shown; i++) {
            CloneRow c = targets.get(i);
            AppRow orig = allAppsByPkg.get(c.origPkg);
            if (isCloneVersionOutdated(c) && orig != null) {
                preview.append("• ").append(c.label)
                        .append(" (v").append(c.versionName)
                        .append(" → v").append(orig.versionName)
                        .append(c.needsKeyChange ? ", key change" : "")
                        .append(")\n");
            } else {
                preview.append("• ").append(c.label)
                        .append(" (v").append(c.versionName)
                        .append(", key change)\n");
            }
        }
        if (targets.size() > shown) {
            preview.append("• …and ").append(targets.size() - shown).append(" more");
        }
        new AlertDialog.Builder(this)
                .setTitle("Upgrade All (" + targets.size() + ")?")
                .setMessage("Rebuild and install updates sequentially using each clone's saved settings:\n\n" + preview.toString().trim())
                .setPositiveButton("Upgrade All", (d, w) -> upgradeClonesBatch(targets))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void upgradeClonesBatch(List<CloneRow> targets) {
        final int finalTotal = Math.max(1, targets.size());
        final AtomicBoolean cancelFlag = new AtomicBoolean(false);
        View pView = getLayoutInflater().inflate(R.layout.dialog_progress, null);
        TextView progStatus = pView.findViewById(R.id.progStatus);
        TextView progStage = pView.findViewById(R.id.progStage);
        ProgressBar progBar = pView.findViewById(R.id.progBatchBar);
        TextView progLabel = pView.findViewById(R.id.progBatchLabel);
        TextView progPct = pView.findViewById(R.id.progBatchPct);
        progBar.setMax(finalTotal);
        progBar.setProgress(0);
        progLabel.setText("0 / " + finalTotal);
        if (progPct != null) {
            progPct.setVisibility(View.VISIBLE);
            progPct.setText("0%");
        }

        AlertDialog progress = new AlertDialog.Builder(this)
                .setTitle("Upgrading Clones")
                .setView(pView)
                .setCancelable(false)
                .setNegativeButton("Cancel after current", null)
                .create();
        progress.setOnShowListener(d -> {
            Button cancelBtn = progress.getButton(AlertDialog.BUTTON_NEGATIVE);
            cancelBtn.setOnClickListener(v -> {
                cancelFlag.set(true);
                cancelBtn.setEnabled(false);
                cancelBtn.setText("Canceling...");
            });
        });
        progress.show();

        final Handler stageHandler = new Handler(Looper.getMainLooper());
        final AtomicBoolean active = new AtomicBoolean(true);
        final Runnable stagePoller = new Runnable() {
            @Override
            public void run() {
                if (!active.get() || !uiAlive() || !progress.isShowing()) return;
                progStage.setText("Stage: " + Cloner.Result.stage);
                stageHandler.postDelayed(this, 350);
            }
        };
        stageHandler.postDelayed(stagePoller, 350);

        worker.execute(() -> {
            File stageRoot = new File(getCacheDir(), "clones");
            stageRoot.mkdirs();
            int ok = 0;
            int done = 0;
            StringBuilder errors = new StringBuilder();
            List<List<File>> mismatchedSets = new ArrayList<>();
            List<String> mismatchedPkgs = new ArrayList<>();
            for (CloneRow cr : targets) {
                if (cancelFlag.get()) break;
                final int curDone = done;
                runOnUiThread(() -> {
                    if (uiAlive() && progress.isShowing()) {
                        progStatus.setText("Upgrading " + cr.label);
                        progStage.setText("Stage: " + Cloner.Result.stage);
                        progBar.setProgress(curDone);
                        progLabel.setText(curDone + " / " + finalTotal);
                        if (progPct != null) {
                            progPct.setText(Math.round(curDone * 100f / finalTotal) + "%");
                        }
                    }
                });
                try {
                    AppRow origApp = cr.origPkg != null ? allAppsByPkg.get(cr.origPkg) : null;
                    if (origApp == null && cr.sourceDir != null && new File(cr.sourceDir).isFile()) {
                        origApp = new AppRow();
                        origApp.pkg = cr.origPkg != null && !"(unknown)".equals(cr.origPkg) ? cr.origPkg : cr.pkg;
                        origApp.label = stripCloneSuffix(cr.label, cr.cloneNum);
                        origApp.sourceDir = cr.sourceDir;
                        origApp.splitDirs = cr.splitDirs;
                        origApp.versionName = cr.versionName;
                        origApp.versionCode = cr.versionCode;
                        origApp.icon = cr.icon;
                        origApp.highestCloneNum = cr.cloneNum;
                    }
                    if (origApp == null) throw new IllegalStateException("Original app not installed: " + cr.origPkg);
                    Cloner.Options opts = loadAppOptions(cr.pkg, origApp.pkg);
                    opts.cloneNumber = cr.cloneNum;
                    opts.overridePackage = cr.pkg;
                    opts.customLabel = cr.label;
                    boolean hasExplicitSigPref = prefs.contains("app:" + cr.pkg + ":spoofSignature")
                            || prefs.contains("app:" + origApp.pkg + ":spoofSignature");
                    if (!hasExplicitSigPref && cr.hasSpoofSig) opts.spoofSignature = true;

                    File batchDir = new File(stageRoot, origApp.pkg + "_" + cr.cloneNum + "_" + System.currentTimeMillis());
                    batchDir.mkdirs();
                    File outBase = new File(batchDir, "base.apk");
                    Cloner.Result res = Cloner.clone(this, new File(origApp.sourceDir), outBase, opts);
                    saveAppOptions(res.newPackage, opts);
                    List<File> installFiles = new ArrayList<>();
                    installFiles.add(res.file);

                    if (origApp.splitDirs != null) {
                        String targetAbi = (opts.keepAbi != null && !opts.keepAbi.isEmpty()) ? opts.keepAbi : null;
                        if (targetAbi == null && opts.keepDeviceAbiOnly) {
                            String[] abis = android.os.Build.SUPPORTED_ABIS;
                            if (abis != null && abis.length > 0) targetAbi = abis[0];
                        }
                        int spIdx = 0;
                        for (String spPath : origApp.splitDirs) {
                            spIdx++;
                            File spSrc = new File(spPath);
                            if (targetAbi != null && Cloner.shouldSkipAbiSplit(spSrc, targetAbi)) continue;
                            Cloner.Options spOpts = copyOptions(opts);
                            spOpts.isSplit = true;
                            spOpts.iconRoles = res.iconRoles;
                            spOpts.customLabel = null;
                            spOpts.customVersionName = null;
                            spOpts.overridePackage = res.newPackage;
                            String spName = spSrc.getName().endsWith(".apk") && !"base.apk".equals(spSrc.getName())
                                    ? spSrc.getName() : ("split" + spIdx + ".apk");
                            File outSp = new File(batchDir, spName);
                            Cloner.Result spRes = Cloner.clone(this, spSrc, outSp, spOpts);
                            installFiles.add(spRes.file);
                        }
                    }
                    ok++;
                    final String installedPkg = res.newPackage;
                    if (hasDifferentInstalledSigner(installedPkg)) {
                        mismatchedSets.add(installFiles);
                        mismatchedPkgs.add(installedPkg);
                    } else {
                        runOnUiThread(() -> installSet(installFiles, installedPkg));
                    }
                } catch (Throwable t) {
                    errors.append(cr.label).append(" (").append(Cloner.Result.stage).append("): ")
                            .append(t.getMessage()).append('\n');
                } finally {
                    done++;
                    final int dNow = done;
                    runOnUiThread(() -> {
                        if (uiAlive() && progress.isShowing()) {
                            progBar.setProgress(dNow);
                            progLabel.setText(dNow + " / " + finalTotal);
                            if (progPct != null) {
                                progPct.setText(Math.round(dNow * 100f / finalTotal) + "%");
                            }
                        }
                    });
                }
            }
            active.set(false);
            stageHandler.removeCallbacks(stagePoller);
            final int okCount = ok;
            final boolean wasCanceled = cancelFlag.get();
            final String errText = errors.toString().trim();
            runOnUiThread(() -> {
                safeDismiss(progress);
                if (!uiAlive()) return;
                if (!errText.isEmpty()) {
                    new AlertDialog.Builder(this)
                            .setTitle("Upgrade Finished (" + okCount + " ok" + (wasCanceled ? ", canceled" : "") + ")")
                            .setMessage(errText)
                            .setPositiveButton("OK", (d, w) -> {
                                if (!mismatchedPkgs.isEmpty()) showBatchKeyImportDialog(mismatchedSets, mismatchedPkgs);
                            })
                            .show();
                } else if (!mismatchedPkgs.isEmpty()) {
                    showBatchKeyImportDialog(mismatchedSets, mismatchedPkgs);
                } else {
                    Toast.makeText(this, "Staged " + okCount + " upgrade(s) for install", Toast.LENGTH_LONG).show();
                }
                scanInstalled();
                scanCreatedApks();
            });
        });
    }

    private void fastUpgradeClone(CloneRow cr, AppRow origApp) {
        Cloner.Options opts = loadAppOptions(cr.pkg, origApp.pkg);
        opts.cloneNumber = cr.cloneNum;
        opts.overridePackage = cr.pkg;
        opts.customLabel = cr.label;
        boolean hasExplicitSigPref = prefs.contains("app:" + cr.pkg + ":spoofSignature")
                || prefs.contains("app:" + origApp.pkg + ":spoofSignature");
        if (!hasExplicitSigPref && cr.hasSpoofSig) {
            opts.spoofSignature = true;
        }
        saveAppOptions(cr.pkg, opts);
        runCloneTasks(Collections.singletonList(origApp), Collections.singletonList(cr.cloneNum), opts, null, "", false);
    }

    private void showMissingOrigCloneDialog(CloneRow cr, boolean fastUpgrade) {
        new AlertDialog.Builder(MainActivity.this)
                .setTitle((fastUpgrade ? "Upgrade " : "Edit ") + cr.label)
                .setMessage("Original app (" + cr.origPkg + ") is not installed. Choose source APK:")
                .setPositiveButton("Re-clone Installed Clone", (d, w) -> {
                    AppRow selfRow = new AppRow();
                    selfRow.pkg = cr.origPkg != null && !"(unknown)".equals(cr.origPkg) ? cr.origPkg : cr.pkg;
                    selfRow.label = stripCloneSuffix(cr.label, cr.cloneNum);
                    selfRow.sourceDir = cr.sourceDir;
                    selfRow.splitDirs = cr.splitDirs;
                    selfRow.versionName = cr.versionName;
                    selfRow.versionCode = cr.versionCode;
                    selfRow.icon = cr.icon;
                    selfRow.highestCloneNum = cr.cloneNum;
                    if (fastUpgrade) fastUpgradeClone(cr, selfRow);
                    else openCloneStudio(selfRow, null, cr);
                })
                .setNeutralButton("Pick APK File", (d, w) -> {
                    pendingUpdateClone = cr;
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("*/*");
                    startActivityForResult(i, REQ_PICK_UPDATE_APK);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    final class ClonesAdapter extends BaseAdapter {
        @Override public int getCount() { return shownClones.size(); }
        @Override public CloneRow getItem(int pos) { return shownClones.get(pos); }
        @Override public long getItemId(int pos) { return pos; }

        @Override
        public View getView(int pos, View convertView, ViewGroup parent) {
            View row;
            CloneVH vh;
            if (convertView == null) {
                row = getLayoutInflater().inflate(R.layout.row_clone, parent, false);
                vh = new CloneVH();
                vh.icon = row.findViewById(R.id.cloneIcon);
                vh.label = row.findViewById(R.id.cloneLabel);
                vh.updatePill = row.findViewById(R.id.cloneUpdatePill);
                vh.keyPill = row.findViewById(R.id.cloneKeyPill);
                vh.numPill = row.findViewById(R.id.cloneNumPill);
                vh.pkg = row.findViewById(R.id.clonePkg);
                vh.orig = row.findViewById(R.id.cloneOrigin);
                vh.note = row.findViewById(R.id.cloneNote);
                vh.btnOpen = row.findViewById(R.id.btnOpenClone);
                vh.btnUpdate = row.findViewById(R.id.btnUpdateClone);
                vh.btnEdit = row.findViewById(R.id.btnEditClone);
                vh.btnMore = row.findViewById(R.id.btnMoreClone);
                vh.pillBg = new GradientDrawable();
                vh.pillBg.setCornerRadius(dp(10));
                vh.numPill.setBackground(vh.pillBg);
                row.setTag(vh);
            } else {
                row = convertView;
                vh = (CloneVH) row.getTag();
            }
            CloneRow cr = getItem(pos);

            vh.icon.setImageDrawable(cr.icon);
            vh.label.setText(cr.label);
            vh.numPill.setText(cr.isOtherTool ? "EXT #" + cr.cloneNum : "#" + cr.cloneNum);
            vh.pillBg.setColor(cr.isOtherTool ? getColor(R.color.other_tool_pill) : Icon.color(cr.cloneNum));

            vh.pkg.setText(cr.pkg);
            AppRow origApp = cr.origPkg != null ? allAppsByPkg.get(cr.origPkg) : null;
            boolean hasVersionUpdate = isCloneVersionOutdated(cr);
            boolean showKeyChange = !cr.isOtherTool && cr.needsKeyChange;
            boolean canUpgrade = hasVersionUpdate || showKeyChange;
            vh.updatePill.setVisibility(hasVersionUpdate ? View.VISIBLE : View.GONE);
            vh.keyPill.setVisibility(showKeyChange ? View.VISIBLE : View.GONE);
            if (showKeyChange) {
                vh.keyPill.setText("KEY CHANGE \u2022 Import old key");
                vh.keyPill.setOnClickListener(v -> new AlertDialog.Builder(MainActivity.this)
                        .setTitle("Signing Key Change Needed")
                        .setMessage(cr.label + " was built with an older openappcc signing key that is not in your key ring.\n\n"
                                + "\u2022 To upgrade in-place without uninstalling: import that older openappcc-release.apk (or .p12 key).\n"
                                + "\u2022 Without the old key, upgrading requires a one-time Backup & Replace.")
                        .setPositiveButton("Import Old APK / Key", (d, w) -> launchImportCloneKeyPicker())
                        .setNegativeButton("Close", null)
                        .show());
            } else {
                vh.keyPill.setOnClickListener(null);
            }
            if (cr.isOtherTool) {
                if (hasVersionUpdate && origApp != null) {
                    vh.orig.setText("Other Tool • From: " + cr.origPkg + " • Upgrade v" + cr.versionName + " -> v" + origApp.versionName);
                } else {
                    vh.orig.setText("Other Tool • From: " + cr.origPkg
                            + (cr.versionName != null && !cr.versionName.isEmpty() ? " (v" + cr.versionName + ")" : ""));
                }
            } else if (hasVersionUpdate && origApp != null) {
                vh.orig.setText("From: " + cr.origPkg + " • Update v" + cr.versionName + " -> v" + origApp.versionName);
            } else if (showKeyChange) {
                vh.orig.setText("From: " + cr.origPkg
                        + (cr.versionName != null && !cr.versionName.isEmpty() ? " (v" + cr.versionName + ")" : "")
                        + " • Key change");
            } else {
                vh.orig.setText("From: " + cr.origPkg + (cr.versionName != null && !cr.versionName.isEmpty() ? " (v" + cr.versionName + ")" : ""));
            }
            if (cr.note != null && !cr.note.isEmpty()) {
                vh.note.setVisibility(View.VISIBLE);
                vh.note.setText("Note: " + cr.note);
            } else {
                vh.note.setVisibility(View.GONE);
            }

            vh.btnOpen.setOnClickListener(v -> {
                Intent launch = getPackageManager().getLaunchIntentForPackage(cr.pkg);
                if (launch != null) {
                    startActivity(launch);
                } else {
                    Toast.makeText(MainActivity.this, "No launcher activity in " + cr.pkg, Toast.LENGTH_SHORT).show();
                }
            });
            final AppRow matchedOrig = origApp;
            if (cr.isOtherTool) {
                if (hasVersionUpdate) {
                    vh.btnUpdate.setVisibility(View.VISIBLE);
                    vh.btnUpdate.setText("Upgrade");
                    vh.btnUpdate.setOnClickListener(v -> startUpgradeForOtherTool(cr, null));
                    vh.btnEdit.setVisibility(View.GONE);
                } else {
                    vh.btnUpdate.setVisibility(View.GONE);
                    vh.btnEdit.setVisibility(View.VISIBLE);
                    vh.btnEdit.setText("Convert");
                    vh.btnEdit.setContentDescription("Convert clone to openappcc");
                    vh.btnEdit.setOnClickListener(v -> startUpgradeForOtherTool(cr, null));
                }
            } else {
                vh.btnUpdate.setVisibility(canUpgrade ? View.VISIBLE : View.GONE);
                vh.btnUpdate.setText("Upgrade");
                vh.btnUpdate.setOnClickListener(v -> {
                    if (matchedOrig != null) {
                        fastUpgradeClone(cr, matchedOrig);
                    } else {
                        showMissingOrigCloneDialog(cr, true);
                    }
                });
                vh.btnEdit.setVisibility(View.VISIBLE);
                vh.btnEdit.setText("Edit");
                vh.btnEdit.setContentDescription("Edit clone in Clone Studio");
                vh.btnEdit.setOnClickListener(v -> {
                    if (matchedOrig != null) {
                        openCloneStudio(matchedOrig, null, cr);
                    } else {
                        showMissingOrigCloneDialog(cr, false);
                    }
                });
            }
            vh.btnMore.setOnClickListener(v -> {
                PopupMenu menu = new PopupMenu(MainActivity.this, v);
                menu.getMenu().add(0, 1, 0, cr.isOtherTool ? "Migrate Data" : "Data (Export / Import)");
                if (!cr.isOtherTool) menu.getMenu().add(0, 2, 1, "Crash Log");
                if (!cr.isOtherTool) menu.getMenu().add(0, 6, 2, "Notifications & Push");
                menu.getMenu().add(0, 3, 3, "APK Doctor");
                if (!hasVersionUpdate) menu.getMenu().add(0, 5, 4, "Update from APK\u2026");
                menu.getMenu().add(0, 4, 5, "Uninstall");
                menu.setOnMenuItemClickListener(item -> {
                    int id = item.getItemId();
                    if (id == 1) {
                        if (cr.isOtherTool) showOtherToolMigrateDialog(cr);
                        else showDataDialog(cr);
                    } else if (id == 2) {
                        showCloneCrashLog(cr);
                    } else if (id == 6) {
                        showCloneNotificationGuide(cr);
                    } else if (id == 3) {
                        showDoctorDialog(cr.label, new File(cr.sourceDir), cr.splitDirs);
                    } else if (id == 5) {
                        pendingUpdateClone = cr;
                        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                                .addCategory(Intent.CATEGORY_OPENABLE)
                                .setType("*/*");
                        startActivityForResult(i, REQ_PICK_UPDATE_APK);
                    } else if (id == 4) {
                        new AlertDialog.Builder(MainActivity.this)
                                .setTitle("Uninstall " + cr.label + "?")
                                .setMessage("Uninstall " + cr.pkg + " from this device?")
                                .setPositiveButton("Uninstall", (d, w) ->
                                        startActivityForResult(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + cr.pkg)), REQ_UNINSTALL))
                                .setNegativeButton("Cancel", null)
                                .show();
                    }
                    return true;
                });
                menu.show();
            });
            return row;
        }
    }

    static final class ApkVH {
        ImageView icon;
        TextView label, pill, statusPill, pkg, meta, btnInstall, btnUpgrade, btnMore;
    }

    final class CreatedApksAdapter extends BaseAdapter {
        @Override public int getCount() { return shownApks.size(); }
        @Override public CreatedApkRow getItem(int pos) { return shownApks.get(pos); }
        @Override public long getItemId(int pos) { return pos; }

        @Override
        public View getView(int pos, View convertView, ViewGroup parent) {
            View row;
            ApkVH vh;
            if (convertView == null) {
                row = getLayoutInflater().inflate(R.layout.row_apk, parent, false);
                vh = new ApkVH();
                vh.icon = row.findViewById(R.id.apkIcon);
                vh.label = row.findViewById(R.id.apkLabel);
                vh.pill = row.findViewById(R.id.apkSplitPill);
                vh.statusPill = row.findViewById(R.id.apkStatusPill);
                vh.pkg = row.findViewById(R.id.apkPkg);
                vh.meta = row.findViewById(R.id.apkMeta);
                vh.btnInstall = row.findViewById(R.id.btnInstallApk);
                vh.btnUpgrade = row.findViewById(R.id.btnUpgradeApk);
                vh.btnMore = row.findViewById(R.id.btnMoreApk);
                row.setTag(vh);
            } else {
                row = convertView;
                vh = (ApkVH) row.getTag();
            }
            CreatedApkRow r = getItem(pos);

            vh.icon.setImageDrawable(r.icon);
            vh.label.setText(r.label);
            int nApks = r.apkFiles.size();
            vh.pill.setText(nApks == 1 ? "1 APK" : nApks + " APKs");
            if (vh.statusPill != null) {
                if (r.installed) {
                    vh.statusPill.setVisibility(View.VISIBLE);
                    if (r.versionCode > 0 && r.installedVersionCode > 0 && r.versionCode > r.installedVersionCode) {
                        vh.statusPill.setText("UPDATE STAGED");
                        vh.statusPill.setBackgroundResource(R.drawable.bg_warn_pill);
                        vh.statusPill.setTextColor(getColor(R.color.warn_fg));
                    } else if (r.versionCode > 0 && r.installedVersionCode > 0 && r.versionCode < r.installedVersionCode) {
                        vh.statusPill.setText("OLDER");
                        vh.statusPill.setBackgroundResource(R.drawable.bg_warn_pill);
                        vh.statusPill.setTextColor(getColor(R.color.warn_fg));
                    } else {
                        vh.statusPill.setText("INSTALLED");
                        vh.statusPill.setBackgroundResource(R.drawable.bg_update_pill);
                        vh.statusPill.setTextColor(getColor(R.color.update_pill_fg));
                    }
                } else {
                    vh.statusPill.setVisibility(View.GONE);
                }
            }
            vh.pkg.setText(r.pkg);

            String dateStr = fmtApkDate.format(new java.util.Date(r.modifiedMs));
            String verPart = (r.versionName != null && !r.versionName.isEmpty()) ? ("v" + r.versionName + " • ") : "";
            String instPart = "";
            if (r.installed) {
                if (r.versionCode > r.installedVersionCode && r.installedVersionCode > 0) instPart = "Update ready • ";
                else if (r.versionCode < r.installedVersionCode) instPart = "Older than installed • ";
                else instPart = "Installed • ";
            }
            vh.meta.setText(instPart + verPart + formatBytes(r.totalBytes) + " • " + dateStr);

            final AppRow apkMatchedOrig = r.origPkg != null ? allAppsByPkg.get(r.origPkg) : null;
            final boolean hasUpgrade = r.versionCode > 0 && apkMatchedOrig != null && apkMatchedOrig.versionCode > r.versionCode;
            Runnable doUpgrade = () -> {
                CloneRow target = buildTargetCloneRow(r);
                if (apkMatchedOrig != null) {
                    openCloneStudio(apkMatchedOrig, null, target);
                } else {
                    new AlertDialog.Builder(MainActivity.this)
                            .setTitle("Upgrade " + r.label)
                            .setMessage("Original app (" + r.origPkg + ") is not installed. Choose source:")
                            .setPositiveButton("Pick Newer APK / XAPK", (d, w) -> {
                                pendingUpdateClone = target;
                                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                                        .addCategory(Intent.CATEGORY_OPENABLE)
                                        .setType("*/*");
                                startActivityForResult(i, REQ_PICK_UPDATE_APK);
                            })
                            .setNeutralButton("Modify This Created APK", (d, w) ->
                                    openCloneStudio(buildSelfAppRow(r), null, target))
                            .setNegativeButton("Cancel", null)
                            .show();
                }
            };
            Runnable doPickUpdateApk = () -> {
                pendingUpdateClone = buildTargetCloneRow(r);
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*");
                startActivityForResult(i, REQ_PICK_UPDATE_APK);
            };
            Runnable doDelete = () -> new AlertDialog.Builder(MainActivity.this)
                    .setTitle("Delete Created APK?")
                    .setMessage("Delete " + r.label + " (" + formatBytes(r.totalBytes) + ") from cache?\n\nInstalled clones will not be affected.")
                    .setPositiveButton("Delete", (d, w) -> {
                        AlertDialog busy = showBusyDialog("Deleting APK", "Removing " + r.label + "\u2026");
                        worker.execute(() -> {
                            deleteDir(r.dir);
                            runOnUiThread(() -> {
                                safeDismiss(busy);
                                if (!uiAlive()) return;
                                Toast.makeText(MainActivity.this, "Deleted " + r.label, Toast.LENGTH_SHORT).show();
                                scanCreatedApks();
                            });
                        });
                    })
                    .setNegativeButton("Cancel", null)
                    .show();
            String[] splitPaths = null;
            if (r.apkFiles.size() > 1) {
                List<String> splits = new ArrayList<>();
                for (File f : r.apkFiles) {
                    if (!"base.apk".equals(f.getName())) splits.add(f.getAbsolutePath());
                }
                splitPaths = splits.toArray(new String[0]);
            }
            final String[] finalSplits = splitPaths;

            vh.btnInstall.setOnClickListener(v -> installOrPromptReplace(r.apkFiles, r.pkg));
            vh.btnUpgrade.setVisibility(hasUpgrade ? View.VISIBLE : View.GONE);
            vh.btnUpgrade.setOnClickListener(v -> doUpgrade.run());
            vh.btnMore.setOnClickListener(v -> {
                PopupMenu menu = new PopupMenu(MainActivity.this, v);
                menu.getMenu().add(0, 1, 0, nApks == 1 ? "Save / Export (.apk)" : "Save / Export (.apks)");
                menu.getMenu().add(0, 2, 1, "Modify");
                if (!hasUpgrade) menu.getMenu().add(0, 5, 2, "Update from APK\u2026");
                menu.getMenu().add(0, 3, 3, "APK Doctor");
                menu.getMenu().add(0, 4, 4, "Delete");
                menu.setOnMenuItemClickListener(item -> {
                    int id = item.getItemId();
                    if (id == 1) exportCreatedApk(r);
                    else if (id == 2) openCloneStudio(buildSelfAppRow(r), null, buildTargetCloneRow(r));
                    else if (id == 5) doPickUpdateApk.run();
                    else if (id == 3) showDoctorDialog(r.label, r.baseApk, finalSplits);
                    else if (id == 4) doDelete.run();
                    return true;
                });
                menu.show();
            });
            row.setOnClickListener(v -> {
                List<String> actionLabels = new ArrayList<>();
                List<Runnable> actionRunners = new ArrayList<>();
                actionLabels.add("Install");
                actionRunners.add(() -> installOrPromptReplace(r.apkFiles, r.pkg));
                actionLabels.add(nApks == 1 ? "Save / Export (.apk)" : "Save / Export (.apks)");
                actionRunners.add(() -> exportCreatedApk(r));
                if (hasUpgrade) {
                    actionLabels.add("Upgrade");
                    actionRunners.add(doUpgrade);
                } else {
                    actionLabels.add("Update from APK\u2026");
                    actionRunners.add(doPickUpdateApk);
                }
                actionLabels.add("Modify");
                actionRunners.add(() -> openCloneStudio(buildSelfAppRow(r), null, buildTargetCloneRow(r)));
                actionLabels.add("APK Doctor");
                actionRunners.add(() -> showDoctorDialog(r.label, r.baseApk, finalSplits));
                actionLabels.add("Delete");
                actionRunners.add(doDelete);
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle(r.label + " (" + r.pkg + ")")
                        .setItems(actionLabels.toArray(new String[0]), (d, which) -> actionRunners.get(which).run())
                        .setNegativeButton("Close", null)
                        .show();
            });
            row.setOnLongClickListener(v -> {
                showDoctorDialog(r.label, r.baseApk, finalSplits);
                return true;
            });
            return row;
        }
    }
}
