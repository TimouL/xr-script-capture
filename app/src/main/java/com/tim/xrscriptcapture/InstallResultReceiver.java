package com.tim.xrscriptcapture;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.widget.Toast;

/**
 * v2.0.26：应用内更新的安装结果接收器。
 *
 * PackageInstaller 会话提交后，系统把安装结果（成功/失败/需用户确认）发到这里。
 * 失败不再静默：Toast 写明原因。STATUS_PENDING_USER_ACTION 时按系统给的
 * intent 拉起确认界面（分身/副用户上安装确认就走这一步）。
 */
public class InstallResultReceiver extends BroadcastReceiver {

    public static final String ACTION_INSTALL_RESULT =
            "com.tim.xrscriptcapture.INSTALL_RESULT";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !ACTION_INSTALL_RESULT.equals(intent.getAction())) {
            return;
        }
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS,
                PackageInstaller.STATUS_FAILURE);
        String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        switch (status) {
            case PackageInstaller.STATUS_PENDING_USER_ACTION:
                Intent confirm;
                if (android.os.Build.VERSION.SDK_INT >= 33) {
                    confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
                } else {
                    confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                }
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        context.startActivity(confirm);
                    } catch (Exception e) {
                        Toast.makeText(context, "无法打开安装确认：" + e.getMessage(),
                                Toast.LENGTH_LONG).show();
                    }
                }
                break;
            case PackageInstaller.STATUS_SUCCESS:
                Toast.makeText(context, "安装成功", Toast.LENGTH_LONG).show();
                break;
            default:
                String text = "安装失败";
                if (msg != null && !msg.isEmpty()) {
                    text += "：" + msg;
                }
                Toast.makeText(context, text, Toast.LENGTH_LONG).show();
                break;
        }
    }
}
