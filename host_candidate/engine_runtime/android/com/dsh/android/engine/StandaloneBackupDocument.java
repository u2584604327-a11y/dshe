package com.dsh.android.engine;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;

import java.io.IOException;
import java.util.zip.ZipFile;

/** Scoped document picker entry point for the Next migration UI. */
final class StandaloneBackupDocument {
    private static final long ARCHIVE_LIMIT=32L*1024*1024;

    static Intent picker() {
        return new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/zip").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
    }

    static StandaloneBackupImport.Prepared prepare(Context context, Uri selected, DurableSessionSnapshot owner)
            throws IOException {
        Context app=context.getApplicationContext();
        if(app==null||!"com.dsh.android.next".equals(app.getPackageName())||Process.isIsolated()||
                Looper.myLooper()==Looper.getMainLooper()||selected==null||!"content".equals(selected.getScheme())||
                app.checkUriPermission(selected,Process.myPid(),Process.myUid(),Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        !=PackageManager.PERMISSION_GRANTED)throw new IOException("NEXT_IMPORT_PICKED_DOCUMENT_REQUIRED");
        OriginalRuntimeSource.installedBase(app);
        // Require a seekable user-granted file so the ZIP central directory and
        // entry CRCs can be checked without persisting the unfiltered export.
        try(ParcelFileDescriptor document=app.getContentResolver().openFileDescriptor(selected,"r")){
            if(document==null)throw new IOException("NEXT_IMPORT_DOCUMENT_UNAVAILABLE");
            StructStat attributes=Os.fstat(document.getFileDescriptor());
            if(!OsConstants.S_ISREG(attributes.st_mode)||attributes.st_size<=0||attributes.st_size>ARCHIVE_LIMIT)
                throw new IOException("NEXT_IMPORT_SEEKABLE_DOCUMENT_REQUIRED");
            try(ZipFile zip=new ZipFile("/proc/self/fd/"+document.getFd())){
                Context host=NextLocalEngine.requireHost(app);
                NextLocalEngine.reserveConfiguration();
                try(OriginalMainSession session=new OriginalMainSession(host,NextLocalEngine.engine(host),null)){
                    return StandaloneBackupImport.preview(zip,owner,()->{
                        session.bind();
                        return session.awaitBackupPreview();
                    });
                }catch(IOException denied){throw denied;}
                catch(Exception unavailable){throw new IOException("NEXT_IMPORT_ENGINE_UNAVAILABLE");}
                finally{NextLocalEngine.releaseConfiguration();}
            }
        }catch(ErrnoException unreadable){
            throw new IOException("NEXT_IMPORT_SEEKABLE_DOCUMENT_REQUIRED");
        }
    }
}
