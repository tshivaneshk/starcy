class A extends Activity { PendingIntent f(Intent intent) { return PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE); } }
