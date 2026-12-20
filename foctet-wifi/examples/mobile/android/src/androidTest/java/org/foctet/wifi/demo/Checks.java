package org.foctet.wifi.demo;
import android.app.*;
import android.os.Bundle;
import org.foctet.wifi.FoctetWifi;

public final class Checks extends Instrumentation {
    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    @Override public void onStart() {
        String pin = MainActivity.pin();
        new FoctetWifi(getTargetContext()).install();
        MainActivity.start(pin, true, 9);
        boolean ok = pin.length() == 64 && MainActivity.status().startsWith("Enter the other device");
        MainActivity.cancel();
        Bundle result = new Bundle();
        result.putBoolean("rejectedSelfPin", ok);
        finish(ok ? Activity.RESULT_OK : Activity.RESULT_CANCELED, result);
    }
}
