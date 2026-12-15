package com.dsh.android.engine;

import android.content.Context;
import android.os.Looper;
import com.dsh.p37.P37RemoteProcess;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** One secondary isolated binding, subordinate to the currently verified main
 * lease. Only the original synchronous probe on the requesting thread can
 * claim the process. Its data and model capabilities are independent of main. */
public final class NextWorkspaceDiagnostic implements AutoCloseable {
    private static final ThreadLocal<NextWorkspaceDiagnostic> CALL=new ThreadLocal<>();
    final OriginalAndroidWebLaunch owner;
    final OriginalMainSession child;
    private final OriginalMainSession parent;
    private OriginalAndroidWebLaunch probe;
    private HttpProcessTransport transport;
    private long issued;
    private boolean claimed;

    NextWorkspaceDiagnostic(Context app,OriginalAndroidWebLaunch owner,OriginalMainSession parent)throws IOException{
        this.owner=owner;this.parent=parent;
        child=new OriginalMainSession(app,owner.engine,null);
        parent.attachDiagnostic(owner,child);
    }

    void current()throws IOException{parent.checkDiagnostic(owner,child);}

    static boolean probe(Context context)throws Exception{
        if(Looper.myLooper()==Looper.getMainLooper()||CALL.get()!=null)throw new IOException("NEXT_PROBE_THREAD");
        Context app=NextLocalEngine.requireHost(context);
        try(NextWorkspaceDiagnostic op=NextLocalEngine.diagnostic(app);ActiveWebProfile profile=op.owner.plan.activeProfile()){
            op.probe=op.owner.probe(profile);
            op.current();
            op.child.bind();
            P37RemoteProcess process=op.child.awaitChild(op.probe);
            op.child.reserveProbe(op.probe,process);
            op.transport=op.child.openLaunchTransport(process,op.probe);
            op.current();
            Method method=op.owner.engine.getClass().getMethod("probeBootForBridge$app_systemRelease",String.class,List.class);
            op.issued=System.nanoTime();
            CALL.set(op);
            try{
                Object result=method.invoke(op.owner.engine,"web",null);
                op.current();
                if(!op.claimed||result==null||!method.getReturnType().isInstance(result))throw new IOException("NEXT_PROBE_NO_RESULT");
                return Boolean.TRUE.equals(result.getClass().getMethod("getReady").invoke(result));
            }finally{CALL.remove();}
        }
    }

    // These typed DEX call sites preserve the original resolution for an
    // unleased call. The process claim below still requires the one-use lease.
    public static File node(Object bootstrap,Object receiver)throws Exception {
        NextWorkspaceDiagnostic op=scoped(receiver);
        if(op!=null)return new File(op.probe.original.command().get(0));
        return (File)bootstrap.getClass().getMethod("getNodeBinary").invoke(bootstrap);
    }
    public static File engineDirectory(Object receiver)throws Exception {
        NextWorkspaceDiagnostic op=scoped(receiver);
        return op==null?originalDirectory(receiver,"getEngineDir"):op.probe.engineDirectory();
    }
    public static File workspaceDirectory(Object receiver)throws Exception {
        NextWorkspaceDiagnostic op=scoped(receiver);
        return op==null?originalDirectory(receiver,"getWorkspaceDir"):op.probe.original.directory();
    }
    private static File originalDirectory(Object receiver,String name)throws Exception{
        Method method=receiver.getClass().getDeclaredMethod(name);
        method.setAccessible(true);return (File)method.invoke(receiver);
    }
    private static NextWorkspaceDiagnostic scoped(Object receiver)throws IOException{
        NextWorkspaceDiagnostic op=CALL.get();
        if(op==null)return null;
        if(receiver!=op.owner.engine||op.claimed||System.nanoTime()-op.issued>=TimeUnit.SECONDS.toNanos(12))
            throw new IOException("NEXT_PROBE_LEASE");
        op.current();
        return op;
    }
    public static Process claimOrDeny(ProcessBuilder builder)throws IOException{
        NextWorkspaceDiagnostic op=CALL.get();
        if(op==null)throw new IOException("P47_ISOLATED_SUPERVISOR_UNAVAILABLE_NO_HOST_FALLBACK");
        scoped(op.owner.engine);
        op.probe.plan.requireSame(builder);
        if(!op.child.ownsLaunch(op.probe,op.transport))throw new IOException("NEXT_PROBE_WRONG_PROCESS");
        op.claimed=true;
        return op.transport;
    }

    @Override public void close()throws IOException{
        try{child.close();}
        finally{try{if(probe!=null)probe.close();}finally{parent.detachDiagnostic(child);}}
    }
}
