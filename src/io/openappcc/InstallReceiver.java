package io.openappcc;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.util.Log;
import android.widget.Toast;

import java.io.File;

/**
 * Handles PackageInstaller session completion and forwards confirmation dialogs to the user.
 */
public class InstallReceiver extends BroadcastReceiver {
    public static final String ACTION = "io.openappcc.INSTALL_RESULT";
    public static final String EXTRA_AUTO_DELETE_PATHS = "io.openappcc.AUTO_DELETE_PATHS";
    static final String TAG = "openappcc";

    private static void deleteDirSafe(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) {
                for (File k : kids) deleteDirSafe(k);
            }
        }
        f.delete();
    }

    private static String statusReason(int status) {
        switch (status) {
            case PackageInstaller.STATUS_FAILURE_ABORTED:
                return "Cancelled by user";
            case PackageInstaller.STATUS_FAILURE_BLOCKED:
                return "Blocked by system or policy";
            case PackageInstaller.STATUS_FAILURE_CONFLICT:
                return "Package conflict (signature mismatch or existing install)";
            case PackageInstaller.STATUS_FAILURE_INCOMPATIBLE:
                return "Incompatible APK (ABI, SDK, or split mismatch)";
            case PackageInstaller.STATUS_FAILURE_INVALID:
                return "Invalid or corrupt APK/split package";
            case PackageInstaller.STATUS_FAILURE_STORAGE:
                return "Insufficient storage space";
            case 8: // STATUS_FAILURE_TIMEOUT (API 34+)
                return "Install timed out";
            default:
                return "Install error (" + status + ")";
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onReceive(Context ctx, Intent intent) {
        if (ctx == null || intent == null) return;
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        String pkg = intent.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = null;
            try {
                confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            } catch (Throwable t) {
                Log.w(TAG, "cannot read installer confirmation intent", t);
            }
            if (confirm != null) {
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    ctx.startActivity(confirm);
                } catch (Throwable t) {
                    Log.w(TAG, "cannot open installer", t);
                }
            }
            return;
        }
        boolean ok = status == PackageInstaller.STATUS_SUCCESS;
        if (ok) {
            String[] paths = null;
            try {
                paths = intent.getStringArrayExtra(EXTRA_AUTO_DELETE_PATHS);
            } catch (Throwable t) {
                Log.w(TAG, "cannot read auto-delete paths", t);
            }
            File cacheDir = ctx.getCacheDir();
            if (paths != null && paths.length > 0 && cacheDir != null) {
                try {
                    String cacheRoot = new File(cacheDir, "clones").getCanonicalPath() + File.separator;
                    for (String p : paths) {
                        if (p == null || p.isEmpty()) continue;
                        File f = new File(p);
                        String cp = f.getCanonicalPath();
                        if (!cp.startsWith(cacheRoot)) continue;
                        File parent = f.getParentFile();
                        if (parent != null) {
                            String parentCp = parent.getCanonicalPath() + File.separator;
                            if (parentCp.startsWith(cacheRoot) && !parentCp.equals(cacheRoot)) {
                                deleteDirSafe(parent);
                                continue;
                            }
                        }
                        if (f.exists()) f.delete();
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "auto-delete staged APK failed", t);
                }
            }
        }
        String pkgLabel = pkg != null ? pkg : "";
        String detail = (message != null && !message.trim().isEmpty()) ? message.trim() : "";
        if (detail.length() > 240) {
            detail = detail.substring(0, 240) + "...";
        }
        if (ok) {
            Log.i(TAG, "install ok: " + pkgLabel + " status=" + status);
            Toast.makeText(ctx, "Installed " + pkgLabel, Toast.LENGTH_LONG).show();
        } else {
            String reason = statusReason(status);
            String full = detail.isEmpty() ? reason : (reason + "\n" + detail);
            Log.i(TAG, "install failed: " + pkgLabel + " status=" + status + " " + reason
                    + (detail.isEmpty() ? "" : " (" + detail + ")"));
            Toast.makeText(ctx, "Install failed: " + pkgLabel + "\n" + full, Toast.LENGTH_LONG).show();
        }
    }
}
