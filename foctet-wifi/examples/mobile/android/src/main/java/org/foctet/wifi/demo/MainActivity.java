package org.foctet.wifi.demo;
import org.foctet.wifi.FoctetWifi;

import android.Manifest.permission;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.WindowManager;
import android.widget.*;
import org.foctet.ble.FoctetBle;

public final class MainActivity extends Activity {
    static { System.loadLibrary("wifi_mobile"); }
    static native String pin();
    static native String status();
    static native void start(String peer, boolean central, int options);
    static native void cancel();

    private TextView local, result;
    private EditText peer;
    private Switch central;
    private Spinner role, method, band, size;
    private CheckBox extended;
    private LinearLayout form;

    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            String text = status();
            if (!text.contentEquals(result.getText())) result.setText(text);
            result.postDelayed(this, 250);
        }
    };

    private TextView label(String value) {
        TextView text = new TextView(this);
        text.setText(value);
        text.setTextSize(16);
        text.setTextIsSelectable(true);
        form.addView(text);
        return text;
    }

    private void button(String title, Runnable action) {
        Button button = new Button(this);
        button.setText(title);
        button.setOnClickListener(view -> action.run());
        form.addView(button);
    }

    private Spinner choices(String... labels) {
        Spinner s = new Spinner(this);
        s.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, labels));
        form.addView(s);
        return s;
    }

    private void reset() {
        String next = pin();
        if (!next.isEmpty()) {
            local.setText(next);
            peer.setText("");
        }
    }

    private void runTrial() {
        boolean client = central.isChecked();
        java.util.ArrayList<String> requested = new java.util.ArrayList<>();
        if (Build.VERSION.SDK_INT >= 31) {
            requested.add(permission.BLUETOOTH_CONNECT);
            requested.add(client ? permission.BLUETOOTH_SCAN : permission.BLUETOOTH_ADVERTISE);
        }
        if (Build.VERSION.SDK_INT >= 33) requested.add(permission.NEARBY_WIFI_DEVICES);
        else { requested.add(permission.ACCESS_FINE_LOCATION); requested.add(permission.ACCESS_COARSE_LOCATION); }
        if (Build.VERSION.SDK_INT >= 37) requested.add(permission.ACCESS_LOCAL_NETWORK);
        String[] needed = requested.toArray(new String[0]);
        for (String name : needed) {
            if (checkSelfPermission(name) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(needed, 1);
                return;
            }
        }
        new FoctetBle(this).install();
        int selected = new int[]{1,17,2,3,4}[method.getSelectedItemPosition()];
        int opts = selected | (role.getSelectedItemPosition() == 0 ? 8 : 0)
            | (band.getSelectedItemPosition() << 5) | (size.getSelectedItemPosition() << 8)
            | (extended.isChecked() ? 128 : 0);
        start(peer.getText().toString(), client, opts);
    }

    @Override public void onRequestPermissionsResult(int code, String[] names, int[] results) {
        super.onRequestPermissionsResult(code, names, results);
        boolean allowed = results.length > 0;
        for (int value : results) allowed &= value == PackageManager.PERMISSION_GRANTED;
        Toast.makeText(this, allowed ? "Granted. Tap Start again." : "Permission denied.",
            Toast.LENGTH_LONG).show();
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        ScrollView scroll = new ScrollView(this);
        form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(16 * getResources().getDisplayMetrics().density);
        form.setPadding(pad, pad, pad, pad);
        scroll.addView(form);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(scroll);
        new FoctetWifi(this).install();
        label("Foctet Wi-Fi").setTextSize(24);
        label("This device's public pin");
        local = label("");
        local.setTypeface(Typeface.MONOSPACE);
        button("New pin", this::reset);
        peer = new EditText(this);
        peer.setSaveEnabled(false);
        peer.setHint("Verified peer pin (64 hex digits)");
        peer.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        form.addView(peer);
        central = new Switch(this);
        central.setText(R.string.central);
        central.setChecked(true);
        form.addView(central);
        extended = new CheckBox(this);
        extended.setText(R.string.extended);
        form.addView(extended);
        central.setOnCheckedChangeListener((view, checked) -> {
            central.setText(checked ? R.string.central : R.string.peripheral);
        });
        role = choices("Host", "Join");
        method = choices("Android LOHS", "Configured LOHS", "Android GO", "Windows GO", "Ubuntu AP");
        band = choices("System band", "Prefer 5 GHz", "Require verified 5 GHz");
        size = choices("64 MiB", "Benchmark", "1 GiB", "4097 MiB");
        label("Wi-Fi may disconnect. Verify both pins before approval.");
        button("Approve and start", this::runTrial);
        button("Cancel", MainActivity::cancel);
        result = label("");
        result.setTypeface(Typeface.MONOSPACE);
        reset();
    }

    @Override protected void onStart() {
        super.onStart();
        refresh.run();
    }

    @Override protected void onStop() {
        result.removeCallbacks(refresh);
        cancel();
        super.onStop();
    }
}
