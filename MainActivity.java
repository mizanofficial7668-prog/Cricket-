package com.cricketlivepro.app;
import android.app.Activity; import android.os.Bundle; import android.webkit.WebView; import android.webkit.WebViewClient; import android.webkit.WebChromeClient;
public class MainActivity extends Activity {
 @Override public void onCreate(Bundle b){ super.onCreate(b); WebView w=new WebView(this); w.getSettings().setJavaScriptEnabled(true); w.getSettings().setDomStorageEnabled(true); w.setWebViewClient(new WebViewClient()); w.setWebChromeClient(new WebChromeClient());
 // Replace with your deployed HTTPS server address before building the release APK.
 w.loadUrl("https://YOUR-CRICKETLIVEPRO-DOMAIN.example"); setContentView(w); }
 @Override public void onBackPressed(){ super.onBackPressed(); }
}
