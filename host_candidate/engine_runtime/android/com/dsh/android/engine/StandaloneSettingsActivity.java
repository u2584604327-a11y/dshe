package com.dsh.android.engine;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.dsh.android.p50.P50OriginalEngineConfig;
import java.io.IOException;

/** Next's native settings entry uses a copy in this Android user's private workspace. */
public final class StandaloneSettingsActivity extends Activity {
    private static final int PICK_BACKUP = 892;
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView engineStatus, accountStatus;
    private Button start, stop, importBackup, enterAccount, enterGuest, signIn, signOut, retryAccount;
    private boolean importing;
    private boolean erasingAccount;
    private AlertDialog confirmation;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            engineStatus.setText(NextLocalEngine.status());
            boolean login = NextPlatformAccount.signingIn();
            boolean account = NextPlatformAccount.selected(getApplicationContext()) != null;
            NextPlatformAccount.Restore recovery = NextPlatformAccount.restoreState();
            String feedback;
            switch (recovery) {
                case CHECKING: feedback = "正在向 DeepSeek 核实上次登录"; break;
                case RETRY: feedback = "暂时无法核实上次登录，联网后可重试"; break;
                case REAUTHENTICATE: feedback = "已保存的 DeepSeek 授权已失效，请重新登录"; break;
                case ERASURE_FAILED: feedback = "无法清除已保存的登录状态，请重试退出"; break;
                default: feedback = "";
            }
            if (!feedback.contentEquals(accountStatus.getText())) accountStatus.setText(feedback);
            accountStatus.setVisibility(feedback.isEmpty() ? TextView.GONE : TextView.VISIBLE);
            String signInLabel = login ? "取消 DeepSeek 登录" : account ? "切换 DeepSeek 账户" : "登录 DeepSeek";
            if (!signInLabel.contentEquals(signIn.getText())) signIn.setText(signInLabel);
            signIn.setEnabled(!erasingAccount && !importing);
            enterAccount.setEnabled(account && !importing && !erasingAccount);
            signOut.setEnabled(!importing && !erasingAccount && (account ||
                    recovery == NextPlatformAccount.Restore.CHECKING || recovery == NextPlatformAccount.Restore.RETRY ||
                    recovery == NextPlatformAccount.Restore.ERASURE_FAILED));
            retryAccount.setVisibility(recovery == NextPlatformAccount.Restore.RETRY ? Button.VISIBLE : Button.GONE);
            retryAccount.setEnabled(!erasingAccount && !importing && !login);
            main.postDelayed(this, 500);
        }
    };

    /** The original listener's argument registers are preserved by the Next DEX build. */
    public static void open(Object originalDialog, Context context, Object originalCallback) {
        if (!(context instanceof Activity) || !"com.dsh.android.MainActivity".equals(context.getClass().getName()))
            return;
        try {
            NextLocalEngine.requireHost(context);
            context.startActivity(new Intent(context, StandaloneSettingsActivity.class));
        } catch (IOException | RuntimeException denied) {
            Toast.makeText(context, "当前安装无法验证 " + WorkspaceBuild.DISPLAY + " 身份", Toast.LENGTH_LONG).show();
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        try { NextLocalEngine.requireHost(this); }
        catch (IOException | RuntimeException denied) { finish(); return; }
        setTitle("工作区、账户与备份");
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(20 * getResources().getDisplayMetrics().density);
        content.setPadding(padding, padding, padding, padding);
        if (WorkspaceBuild.ORIGINAL) {
            TextView migration = new TextView(this);
            migration.setText("这里使用独立的受保护工作区，不会自动导入 v138 数据。"
                    + "原有账号和设置保留在原位置。请重新授权登录，或选择备份，预览后再导入会话和文件。");
            content.addView(migration);
        }
        engineStatus = new TextView(this);
        content.addView(engineStatus);
        accountStatus = new TextView(this);
        accountStatus.setVisibility(TextView.GONE);
        content.addView(accountStatus);
        start = button(content, "启动本地工作区", () -> {
            try {
                if (NextLocalEngine.start(getApplicationContext())) finish();
                else message("请先等待当前工作区启动或停止");
            } catch (IOException denied) {
                message("无法验证本地工作区身份");
            }
        });
        enterGuest = button(content, "启动临时访客工作区", () -> startSpace(true));
        signIn = button(content, "登录 DeepSeek", this::signIn);
        enterAccount = button(content, "启动账户工作区", () -> startSpace(false));
        signOut = button(content, "退出 DeepSeek 账户", this::signOut);
        retryAccount = button(content, "重试恢复上次账户", () -> restoreAccount(true));
        retryAccount.setVisibility(Button.GONE);
        stop = button(content, "停止当前工作区", NextLocalEngine::stop);
        button(content, "探测当前 web 引擎", () -> inspectWorkspace(true));
        button(content, "检查当前 web 配置", () -> inspectWorkspace(false));
        button(content, "授权本次工作区的模型服务", this::configureProvider);
        button(content, "检查默认引擎配置", this::inspectDefaultConfig);
        importBackup = button(content, "选择 v138 备份", () -> {
            try { startActivityForResult(StandaloneBackupDocument.picker(), PICK_BACKUP); }
            catch (RuntimeException unavailable) { message("无法打开系统文件选择器"); }
        });
        ScrollView scroll = new ScrollView(this);
        scroll.addView(content);
        setContentView(scroll);
    }

    private void signIn() {
        if (erasingAccount) return;
        if (NextPlatformAccount.signingIn()) {
            NextPlatformAccount.cancel();
            return;
        }
        try {
            NextPlatformAccount.begin(getApplicationContext(), browser -> main.post(() -> {
                if (!browser.isCurrent()) return;
                if (isDestroyed() || isFinishing()) {
                    browser.cancel();
                    return;
                }
                try { startActivity(new Intent(Intent.ACTION_VIEW, browser.uri).addCategory(Intent.CATEGORY_BROWSABLE)); }
                catch (RuntimeException unavailable) {
                    browser.cancel();
                    message("无法打开浏览器");
                }
            }), accepted -> main.post(() -> {
                if (!isDestroyed() && !isFinishing())
                    message(accepted ? "DeepSeek 账户已授权，可以启动账户工作区" : "DeepSeek 登录未完成");
            }));
        } catch (IOException denied) {
            message("无法启动 DeepSeek 登录");
        }
    }

    private void restoreAccount(boolean retry) {
        try { NextPlatformAccount.restore(getApplicationContext(), retry); }
        catch (IOException denied) { if (retry) message("无法验证账户恢复权限"); }
    }

    private void configureProvider() {
        final NextLocalEngine.ProviderApproval approval;
        try { approval=NextLocalEngine.providerApproval(this); }
        catch(Exception denied) { message("请先启动工作区并等待引擎就绪"); return; }
        LinearLayout form=new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        android.widget.Spinner protocol=new android.widget.Spinner(this);
        protocol.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
                NextModelEndpoint.Protocol.values()));
        form.addView(protocol);
        android.widget.EditText base=new android.widget.EditText(this);
        base.setSingleLine(true);
        base.setHint("HTTPS API 地址");
        base.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        form.addView(base);
        android.widget.EditText key=new android.widget.EditText(this);
        key.setSingleLine(true);
        key.setSaveEnabled(false);
        key.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        key.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        key.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        key.setHint("该服务专用的 API Key");
        form.addView(key);
        android.widget.CheckBox proxy=new android.widget.CheckBox(this);
        proxy.setText("仅通过 Android 为此服务选择的 HTTP 代理连接");
        form.addView(proxy);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("授权" + approval.workspace() + "访问模型服务")
                .setMessage("允许本工作区向以下服务读取目录和发送模型请求。授权随引擎停止失效。"
                        + "请在原版模型设置中使用相同的协议与 API 地址，API Key 填写公开引用 dsh-next-provider。")
                .setView(form).setNegativeButton("取消",null).setPositiveButton("授权",null).create();
        dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            try {
                NextModelEndpoint endpoint=new NextModelEndpoint(base.getText().toString().trim(),
                        (NextModelEndpoint.Protocol)protocol.getSelectedItem());
                approval.grant(endpoint,key.getText().toString(),proxy.isChecked());
                dialog.dismiss();
                message("本次工作区已授权，可在模型设置中读取目录或开始对话");
            } catch(Exception denied) {
                message("授权失败，请核对地址、专用密钥及当前工作区。更换服务须先重启引擎");
            }
        }));
        dialog.setOnDismissListener(ignored -> key.getText().clear());
        dialog.show();
    }

    private void inspectWorkspace(boolean probe) {
        Context app=getApplicationContext();
        new Thread(() -> {
            String result;
            try {
                if (probe) result=NextWorkspaceDiagnostic.probe(app) ? "独立探测进程已输出启动地址" : "探测进程未就绪";
                else result=NextConfigDiagnostic.inspectActive(app);
            } catch(Exception | LinkageError denied) {
                result="诊断未完成，请确认当前工作区已就绪且仍在运行";
            }
            String feedback=result;
            main.post(() -> { if (!isDestroyed() && !isFinishing()) message(feedback); });
        }, "dsh-next-workspace-diagnostic").start();
    }

    private void inspectDefaultConfig() {
        Context app = getApplicationContext();
        new Thread(() -> {
            String result;
            try {
                Object config = NextConfigDiagnostic.inspect(app);
                int exit = (Integer) P50OriginalEngineConfig.value(config, "getExitCode");
                result = exit == 0 ? "默认引擎配置检查通过" : "默认引擎配置检查失败，退出码 " + exit;
            } catch (Exception | LinkageError denied) {
                result = "无法检查默认引擎配置，请先停止当前工作区";
            }
            String feedback = result;
            main.post(() -> { if (!isDestroyed() && !isFinishing()) message(feedback); });
        }, "dsh-next-config-diagnostic").start();
    }
    private void signOut() {
        if (erasingAccount) return;
        erasingAccount = true;
        signIn.setEnabled(false);
        enterAccount.setEnabled(false);
        signOut.setEnabled(false);
        Context app = getApplicationContext();
        new Thread(() -> {
            boolean erased = NextPlatformAccount.signOut(app);
            main.post(() -> {
                erasingAccount = false;
                if (!isDestroyed() && !isFinishing()) message(erased ? "已撤销本机账户授权" :
                        "本会话已退出，无法清除已保存的登录状态");
            });
        }, "dsh-next-account-signout").start();
    }

    private void startSpace(boolean guest) {
        try {
            Context app = getApplicationContext();
            if (guest ? NextLocalEngine.startGuest(app) : NextLocalEngine.startAccount(app)) finish();
            else message("请先停止当前工作区");
        } catch (IOException denied) {
            message("无法验证工作区授权");
        }
    }

    @Override protected void onStart() {
        super.onStart();
        if (engineStatus != null) {
            restoreAccount(false);
            main.post(refresh);
        }
    }

    @Override protected void onStop() {
        main.removeCallbacks(refresh);
        super.onStop();
    }

    @Override protected void onDestroy() {
        if (confirmation != null) confirmation.dismiss();
        super.onDestroy();
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != PICK_BACKUP || result != RESULT_OK || data == null || importing || isFinishing()) return;
        Uri selected = data.getData();
        if (selected == null) return;
        setImporting(true);
        Context app = getApplicationContext();
        new Thread(() -> {
            try {
                NextLocalEngine.Workspace owner = NextLocalEngine.openWorkspace(app);
                try {
                    StandaloneBackupImport.Prepared preview = StandaloneBackupDocument.prepare(app, selected, owner.snapshot);
                    main.post(() -> confirm(owner, preview));
                } catch (IOException | RuntimeException denied) {
                    release(owner);
                    throw denied;
                }
            } catch (IOException | RuntimeException denied) {
                String error = "NEXT_IMPORT_DESTINATION_NOT_EMPTY".equals(denied.getMessage())
                        ? "导入目标必须是空工作区"
                        : "NEXT_IMPORT_SESSION_REJECTED".equals(denied.getMessage())
                        ? "会话文件损坏或格式不兼容。当前支持 v138 的 v4 JSONL 和 Zstandard 会话，未写入工作区"
                        : "无法预览备份，请确认文件可读且本地工作区已停止";
                main.post(() -> reportImport(error));
            }
        }, "dsh-next-backup-preview").start();
    }

    private void confirm(NextLocalEngine.Workspace owner, StandaloneBackupImport.Prepared preview) {
        if (isFinishing() || isDestroyed()) { discard(owner, preview); return; }
        String summary = "会话文件：" + preview.sessions + "\n工作区文件：" + preview.workspace
                + "\n排除的条目：" + preview.excluded + "\n导入大小：" + preview.bytes + " 字节";
        confirmation = new AlertDialog.Builder(this).setTitle("导入到本地工作区").setMessage(summary)
                .setNegativeButton("取消", null)
                .setPositiveButton("确认导入", (dialog, selected) -> {
                    confirmation.setOnDismissListener(null);
                    confirmation = null;
                    new Thread(() -> {
                        String outcome;
                        try {
                            preview.commit(owner.snapshot);
                            outcome = "导入已完成。启动本地工作区即可查看文件及会话。";
                        } catch (IOException | RuntimeException denied) {
                            outcome = "导入未完成，未覆盖已有工作区";
                        } finally {
                            preview.close();
                            release(owner);
                        }
                        String feedback = outcome;
                        main.post(() -> reportImport(feedback));
                    }, "dsh-next-backup-import").start();
                }).create();
        confirmation.setOnDismissListener(dialog -> {
            confirmation = null;
            discard(owner, preview);
        });
        confirmation.show();
    }

    private void discard(NextLocalEngine.Workspace owner, StandaloneBackupImport.Prepared preview) {
        new Thread(() -> {
            preview.close();
            release(owner);
            main.post(() -> { if (!isDestroyed()) setImporting(false); });
        }, "dsh-next-backup-discard").start();
    }

    private void reportImport(String status) {
        if (isDestroyed() || isFinishing()) return;
        setImporting(false);
        message(status);
    }

    private void setImporting(boolean busy) {
        importing = busy;
        start.setEnabled(!busy);
        enterGuest.setEnabled(!busy);
        signIn.setEnabled(!busy);
        stop.setEnabled(!busy);
        importBackup.setEnabled(!busy);
    }

    private Button button(LinearLayout parent, String label, Runnable action) {
        Button button = new Button(this);
        button.setText(label);
        button.setFilterTouchesWhenObscured(true);
        button.setOnClickListener(view -> action.run());
        parent.addView(button);
        return button;
    }

    private void message(String text) { Toast.makeText(this, text, Toast.LENGTH_LONG).show(); }

    private static void release(NextLocalEngine.Workspace owner) {
        try { owner.close(); } catch (IOException ignored) { /* Preserve the import result. */ }
    }
}
