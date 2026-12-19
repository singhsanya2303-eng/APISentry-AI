package dev.apisentry;

import android.app.*;
import android.content.pm.PackageManager;
import android.os.Build;
import android.widget.Toast;

final class Alerts {
    private static final String CHANNEL="incidents";
    private final Activity owner;
    private final NotificationManager manager;
    private boolean enabled;
    Alerts(Activity activity) {
        owner=activity;
        manager=activity.getSystemService(NotificationManager.class);
        NotificationChannel channel=new NotificationChannel(CHANNEL,"High priority incidents",NotificationManager.IMPORTANCE_DEFAULT);
        channel.setLockscreenVisibility(Notification.VISIBILITY_SECRET);
        manager.createNotificationChannel(channel);
    }
    void reset() { enabled=false; manager.cancel(10); }
    void enable() {
        enabled=true;
        if(Build.VERSION.SDK_INT>=33 && owner.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)
            owner.requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},10);
        else explain();
    }
    private boolean available() {
        NotificationChannel channel = manager.getNotificationChannel(CHANNEL);
        return channel != null && channel.getImportance() != NotificationManager.IMPORTANCE_NONE
            && manager.areNotificationsEnabled()
            && (Build.VERSION.SDK_INT < 33 || owner.checkSelfPermission(
                android.Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED);
    }
    void explain() {
        if(enabled && !available())
            Toast.makeText(owner,"Android alerts disabled. In-app alerts still work.",Toast.LENGTH_LONG).show();
    }
    void notifyIncident(){
        if(!enabled || !available()) return;
        Notification alert=new Notification.Builder(owner,CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setContentTitle("APISentry")
            .setContentText("Open your workspace to review an incident.")
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setTimeoutAfter(60000).build();
        try { manager.notify(10,alert); } catch(SecurityException e) { reset(); }
    }
}
