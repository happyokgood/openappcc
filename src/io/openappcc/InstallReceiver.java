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

    @Override
    public void onReceive(Context ctx, Intent intent) {
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        String pkg = intent.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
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
            String[] paths = intent.getStringArrayExtra(EXTRA_AUTO_DELETE_PATHS);
            if (paths != null && paths.length > 0) {
                try {
                    String cacheRoot = new File(ctx.getCacheDir(), "clones").getCanonicalPath() + File.separator;
                    for (String p : paths) {
                        if (p == null || p.isEmpty()) continue;
                        File f = new File(p);
                        String cp = f.getCanonicalPath();
                        if (!cp.startsWith(cacheRoot)) continue;
                        File parent = f.getParentFile();
                        if (parent != null && (parent.getCanonicalPath() + File.separator).startsWith(cacheRoot)) {
                            deleteDirSafe(parent);
                        } else {
                            f.delete();
                        }
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "auto-delete staged APK failed", t);
                }
            }
        }
        Log.i(TAG, "install " + (ok ? "ok" : "failed") + ": " + pkg + " status=" + status + " " + message);
        Toast.makeText(ctx, (ok ? "Installed " : "Install failed: ") + (pkg != null ? pkg : "")
                + (ok ? "" : "\n" + status + " " + message), Toast.LENGTH_LONG).show();
    }
}
