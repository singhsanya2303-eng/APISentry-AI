package dev.apisentry;

import android.app.*;
import android.os.*;
import android.content.*;
import android.graphics.Color;
import android.view.*;
import android.view.accessibility.AccessibilityEvent;
import android.webkit.*;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

public final class Main extends Activity {
    private LinearLayout root;
    private WebView web;
    private String page, export;
    private final Session session = new Session();
    private CancellationSignal challenge;
    private Alerts alerts;
    private View cover;
    private boolean active;
    private boolean pageRendered;
    private final Handler timer = new Handler(Looper.getMainLooper());
    private final Runnable expiry = () -> {
        if(session.locked()) show("home",null);
    };
    private final int ink = Color.rgb(9,22,34);

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(ink);
        root.setFitsSystemWindows(true);
        setContentView(root);
        CookieManager.getInstance().setAcceptCookie(false);
        alerts = new Alerts(this);
        show("home", null);
    }

    private void dispose() {
        if (web != null) {
            root.removeAllViews();
            web.stopLoading();
            web.clearHistory();
            web.destroy();
            web = null;
        }
    }
    private void show(String name, String origin) {
        timer.removeCallbacks(expiry);
        session.clear();
        cancelPrompt();
        alerts.reset();
        cover=null;
        pageRendered=false;
        dispose();
        page = name;
        if (!name.equals("home")) {
            Button back = new Button(this);
            back.setAllCaps(false);
            back.setTextColor(Color.rgb(95,227,193));
            back.setBackgroundColor(ink);
            back.setSingleLine(true);
            back.setText("‹  Exit  •  " + (origin == null ? "Offline demo" : origin));
            back.setOnClickListener(v -> exitPage());
            root.addView(back);
        }
        final WebView view = new WebView(this);
        web = view;
        root.addView(view,new LinearLayout.LayoutParams(-1,0,1));
        view.setBackgroundColor(ink);
        view.setFocusable(true);
        view.setFocusableInTouchMode(true);
        view.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
        view.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        WebSettings settings = view.getSettings();
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccess(false);
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setBlockNetworkLoads(origin == null);
        view.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) { return true; }
            @Override public void onPageFinished(WebView v, String url) {
                if (v == web) {
                    v.postVisualStateCallback(SystemClock.uptimeMillis(), new WebView.VisualStateCallback() {
                        @Override public void onComplete(long requestId) {
                            if (v == web && v.isAttachedToWindow()) {
                                pageRendered=true;
                                refreshAccessibility(v);
                            }
                        }
                    });
                }
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
                String url=r.getUrl().toString();
                if (Origin.permits(origin,url) || (r.isForMainFrame() && origin==null
                        && url.equals("https://offline.invalid/"))) return null;
                return new WebResourceResponse("text/plain","UTF-8",new ByteArrayInputStream(new byte[0]));
            }
        });
        view.setWebChromeClient(new WebChromeClient(){
            @Override public boolean onJsPrompt(WebView v,String url,String command,String value,JsPromptResult result) {
                result.cancel();
                if (v != web || session.locked() || !active || value == null) return true;
                if (name.equals("home")) {
                    if (command.equals("studio.demo")) v.post(() -> show("demo", null));
                    if (command.equals("studio.connect")) {
                        String target = Origin.parse(value);
                        if (target != null) v.post(() -> new AlertDialog.Builder(Main.this)
                            .setTitle("Trust this server?")
                            .setMessage("Only continue if this is your Studio server. It will receive your key.\n\n"+target)
                            .setPositiveButton("Connect",(d,i)->show("hosted",target))
                            .setNegativeButton("Cancel",null).show());
                    }
                } else if (name.equals("hosted") && command.equals("studio.alerts")) {
                    if ("on".equals(value)) alerts.enable();
                    else if ("off".equals(value)) alerts.reset();
                    else if ("incident".equals(value)) alerts.notifyIncident();
                } else if (command.equals("studio.exit")) {
                    v.post(() -> show("home",null));
                } else if ((command.equals("studio.export") || command.equals("studio.csv")) && value.length()<=500000 && export==null) {
                    export=value;
                    boolean csv=command.equals("studio.csv");
                    try {
                        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE).setType(csv ? "text/csv" : "application/json")
                            .putExtra(Intent.EXTRA_TITLE,"APISentry-"+System.currentTimeMillis()+(csv ? ".csv" : ".json")),9);
                    } catch(ActivityNotFoundException e){export=null; toast("No document picker available");}
                } else if (command.equals("studio.print")) {
                    android.print.PrintManager pm=(android.print.PrintManager)getSystemService(PRINT_SERVICE);
                    if (pm!=null) pm.print("APISentry",v.createPrintDocumentAdapter("APISentry"),null);
                } else toast("Action unavailable. Try a smaller report.");
                return true;
            }
        });
        try(InputStream in=getAssets().open(name+".html"); ByteArrayOutputStream out=new ByteArrayOutputStream()){
            byte[] buf=new byte[8192]; int size;
            while((size=in.read(buf))!=-1) out.write(buf,0,size);
            view.loadDataWithBaseURL(origin==null ? "https://offline.invalid/" : origin+"/",
                out.toString("UTF-8"),"text/html","UTF-8",null);
        }catch(IOException e){toast("Reinstall the complete application");}
    }
    private void refreshAccessibility(WebView view) {
        if (view != web || !active || view.getVisibility() != View.VISIBLE) return;
        view.requestFocus();
        view.sendAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED);
        root.sendAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED);
    }
    private void toast(String text){Toast.makeText(this,text,Toast.LENGTH_LONG).show();}
    @Override protected void onActivityResult(int id,int code,Intent data){
        super.onActivityResult(id,code,data);
        if(id!=9) return;
        String body=export; export=null;
        if(code!=RESULT_OK || data==null || data.getData()==null) return;
        if(body==null){toast("Please export again");return;}
        try(OutputStream os=getContentResolver().openOutputStream(data.getData(),"wt")){
            if(os==null)throw new IOException();
            os.write(body.getBytes(StandardCharsets.UTF_8));
            os.flush();
        }catch(IOException|RuntimeException e){toast("Could not save report");return;}
        toast("Report saved");
    }
    private void exitPage(){
        if(page.equals("home")){finish();return;}
        new AlertDialog.Builder(this).setTitle("Leave this workspace?")
            .setMessage("The current session will close.")
            .setPositiveButton("Leave",(d,i)->show("home",null)).setNegativeButton("Cancel",null).show();
    }
    @Override public void onBackPressed(){exitPage();}
    @Override public void onRequestPermissionsResult(int id,String[] names,int[] results){
        super.onRequestPermissionsResult(id,names,results);
        if(id==10) alerts.explain();
    }
    private void cancelPrompt(){
        if(challenge!=null){ challenge.cancel(); challenge=null; }
    }
    private void unlock(){
        if (!active || challenge!=null || !session.locked()) return;
        if (session.expired(SystemClock.elapsedRealtime()) || Build.VERSION.SDK_INT<30) {
            show("home",null); return;
        }
        long token=session.token();
        challenge=new CancellationSignal();
        android.hardware.biometrics.BiometricPrompt prompt=new android.hardware.biometrics.BiometricPrompt.Builder(this)
            .setTitle("Unlock APISentry")
            .setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
                | android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build();
        prompt.authenticate(challenge,getMainExecutor(),new android.hardware.biometrics.BiometricPrompt.AuthenticationCallback(){
            @Override public void onAuthenticationSucceeded(android.hardware.biometrics.BiometricPrompt.AuthenticationResult result){
                if(!active || !session.resume(token,SystemClock.elapsedRealtime())) return;
                challenge=null;
                timer.removeCallbacks(expiry);
                root.removeView(cover); cover=null;
                web.onResume(); web.setVisibility(View.VISIBLE);
                web.evaluateJavascript("window.dispatchEvent(new Event('studio-resume'))",null);
            }
            @Override public void onAuthenticationError(int code,CharSequence message){
                if(token==session.token()) {challenge=null;toast("Still locked. Retry or exit.");}
            }
        });
    }
    @Override protected void onStop(){
        active=false;
        if("hosted".equals(page)){
            if(Build.VERSION.SDK_INT<30 || !getSystemService(KeyguardManager.class).isDeviceSecure()){
                show("home",null);
            } else if(!session.locked()){
                session.hide(SystemClock.elapsedRealtime());
                web.setVisibility(View.GONE); web.onPause();
                Button unlock=new Button(this);
                unlock.setText("Unlock workspace");
                unlock.setOnClickListener(v -> unlock());
                cover=unlock; root.addView(cover);
                timer.postDelayed(expiry,300000);
            } else cancelPrompt();
        }
        super.onStop();
    }
    @Override protected void onStart(){
        super.onStart();
        active=true;
        if(session.expired(SystemClock.elapsedRealtime())) show("home",null);
    }
    @Override protected void onResume(){
        super.onResume();
        if(pageRendered && web!=null) refreshAccessibility(web);
    }
    @Override protected void onDestroy(){
        session.clear(); cancelPrompt(); timer.removeCallbacks(expiry);
        alerts.reset(); export=null; dispose(); super.onDestroy();
    }
}
