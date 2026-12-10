package com.tim.xrscriptcapture;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.widget.Toast;

/**
 * v2.0.26：应用内更新的安装结果接收器。
 *
 * PackageInstaller 会话提交后，系统把安装结果（成功/失败/需用户确认）发到这里。
 * 失败不再静默：Toast 写明原因。STATUS_PENDING_USER_ACTION 时按系统给的
 * intent 拉起确认界面（分身/副用户上安装确认就走这一步）。
 *
 * v2.0.28：① 收到任何结果都记一笔（AppUpdateInstaller.markInstallResult），
 * 看门狗靠它判断提交后有没有回音；② 确认界面打不开时（最常见是应用已切
 * 后台、后台启动被限制）改发一条通知，点通知就能打开安装确认，不再静默卡住。
 * 通知渠道 xr_update_install，点通知后自动消失。
 */
public class InstallResultReceiver extends BroadcastReceiver {

    public static final String ACTION_INSTALL_RESULT =
            "com.tim.xrscriptcapture.INSTALL_RESULT";

    private static final String NOTIFY_CHANNEL_ID = "xr_update_install";
    private static final int NOTIFY_ID_CONFIRM = 1001;

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !ACTION_INSTALL_RESULT.equals(intent.getAction())) {
            return;
        }
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS,
                PackageInstaller.STATUS_FAILURE);
        String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        int sessionId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1);
        switch (status) {
            case PackageInstaller.STATUS_PENDING_USER_ACTION:
                AppUpdateInstaller.markInstallResult(context, sessionId,
                        "PENDING_USER_ACTION");
                Intent confirm;
                if (android.os.Build.VERSION.SDK_INT >= 33) {
                    confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
                } else {
                    confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                }
                // v2.0.31 诊断日志：坐实 PENDING→ABORTED 根因（本次改动的核心目的）。
                // 打印 confirm 是否为空、具体内容、startActivity 是否成功——这些此前没有日志。
                AppUpdateInstaller.logInstallStep(context,
                        "PENDING diag: confirm=" + (confirm == null ? "NULL" : confirm.toString()));
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        context.startActivity(confirm);
                        AppUpdateInstaller.logInstallStep(context,
                                "PENDING diag: startActivity(confirm) returned normally");
                    } catch (Exception e) {
                        // 后台启动被限制时改发通知，点通知打开安装确认。
                        AppUpdateInstaller.logInstallStep(context,
                                "confirm launch failed: " + e + ", posting notification");
                        postConfirmNotification(context, confirm);
                        Toast.makeText(context, "安装确认被系统拦住了，已发通知，点通知继续安装",
                                Toast.LENGTH_LONG).show();
                    }
                }
                break;
            case PackageInstaller.STATUS_SUCCESS:
                AppUpdateInstaller.markInstallResult(context, sessionId, "SUCCESS");
                AppUpdateInstaller.postInstallUiResult(context, true, "安装成功");
                Toast.makeText(context, "安装成功", Toast.LENGTH_LONG).show();
                break;
            default:
                AppUpdateInstaller.markInstallResult(context, sessionId,
                        "FAILURE" + (msg == null || msg.isEmpty() ? "" : ": " + msg));
                String text = "安装失败";
                if (msg != null && !msg.isEmpty()) {
                    text += "：" + msg;
                }
                // v2.0.31：终态回写 UI（广播 + 持久化），不再只有 Toast。
                AppUpdateInstaller.postInstallUiResult(context, false, text);
                Toast.makeText(context, text, Toast.LENGTH_LONG).show();
                break;
        }
    }

    /** 确认界面打不开时发通知：点通知打开安装确认（后台也能点）。 */
    private void postConfirmNotification(Context context, Intent confirm) {
        try {
            NotificationManager nm = (NotificationManager)
                    context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) {
                return;
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                NotificationChannel channel = new NotificationChannel(
                        NOTIFY_CHANNEL_ID, "应用更新安装",
                        NotificationManager.IMPORTANCE_HIGH);
                channel.setDescription("新版本下载后需要确认安装时提醒");
                nm.createNotificationChannel(channel);
            }
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                flags |= PendingIntent.FLAG_IMMUTABLE;
            }
            PendingIntent content = PendingIntent.getActivity(
                    context, NOTIFY_ID_CONFIRM, confirm, flags);
            Notification.Builder builder;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                builder = new Notification.Builder(context, NOTIFY_CHANNEL_ID);
            } else {
                builder = new Notification.Builder(context);
            }
            int icon = context.getApplicationInfo().icon;
            if (icon == 0) {
                icon = android.R.drawable.ic_dialog_info;
            }
            builder.setSmallIcon(icon)
                    .setContentTitle("XR 抓取有新版待安装")
                    .setContentText("点此打开安装确认")
                    .setContentIntent(content)
                    .setAutoCancel(true);
            nm.notify(NOTIFY_ID_CONFIRM, builder.build());
        } catch (Exception ignored) {
        }
    }
}
