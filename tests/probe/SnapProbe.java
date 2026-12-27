import android.os.*;
import android.graphics.*;
import android.database.*;
import android.database.sqlite.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

public class SnapProbe {
  static final File folder=new File("/data/media/0/DCIM/Screenshots");
  static final Set<Long> decoded=ConcurrentHashMap.newKeySet();
  static final ExecutorService executor=Executors.newSingleThreadExecutor();
  static void log(String s){ System.out.println(System.currentTimeMillis()+" "+SystemClock.elapsedRealtimeNanos()/1000000+" "+s); }
  static void decode(File f,long inode){
    if(decoded.contains(inode))return;
    try{
      long n=f.length();
      if(n<32)return;
      try(RandomAccessFile in=new RandomAccessFile(f,"r")){
        int sig=in.read();
        if(sig==255){in.seek(n-2);if(in.readUnsignedShort()!=0xffd9)return;}
        else if(sig==137){in.seek(n-8);if(in.readInt()!=0x49454e44)return;}
        else return;
      }
      long t=System.currentTimeMillis();
      Bitmap b=ImageDecoder.decodeBitmap(ImageDecoder.createSource(f),(d,i,s)->d.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE));
      decoded.add(inode);
      log("DECODE_OK start="+t+" "+n+" "+b.getWidth()+"x"+b.getHeight()+" inode="+inode);
      b.recycle();
    }catch(Exception ignored){}
  }
  static FileObserver observer = new FileObserver(folder, FileObserver.CREATE|FileObserver.MODIFY|FileObserver.ATTRIB|FileObserver.CLOSE_WRITE|FileObserver.MOVED_FROM|FileObserver.MOVED_TO|FileObserver.DELETE) {
    public void onEvent(int e,String name){
      if(name==null)return;
      File f=new File(folder,name);
      long length=f.length();long inode=0;
      try{inode=android.system.Os.stat(f.getPath()).st_ino;}catch(Exception ignored){}
      String event=e==CREATE?"CREATE":e==MODIFY?"MODIFY":e==ATTRIB?"ATTRIB":e==CLOSE_WRITE?"CLOSE_WRITE":e==MOVED_FROM?"MOVED_FROM":e==MOVED_TO?"MOVED_TO":"DELETE";
      log(event+" "+length+" "+name+" inode="+inode);
      if(inode>0&&length>0){long key=inode;executor.execute(()->decode(f,key));}
    }
  };
  public static void main(String[] args)throws Exception{
    Looper.prepareMainLooper();
    SQLiteDatabase db=SQLiteDatabase.openDatabase("/data/user/0/com.android.providers.media.module/databases/external.db",null,SQLiteDatabase.OPEN_READONLY|SQLiteDatabase.NO_LOCALIZED_COLLATORS,d->{throw new IllegalStateException("read failed");});
    long floor=DatabaseUtils.longForQuery(db,"SELECT ifnull(max(_id),0) FROM files WHERE relative_path='DCIM/Screenshots/'",null);
    observer.startWatching();
    log("READY floor="+floor);
    String old="";
    long end=SystemClock.elapsedRealtime()+Long.parseLong(args[0]);
    while(SystemClock.elapsedRealtime()<end){
      try(Cursor c=db.rawQuery("SELECT _id,is_pending,_size,_display_name,_data FROM files WHERE _id>? AND relative_path='DCIM/Screenshots/' ORDER BY _id DESC LIMIT 1",new String[]{""+floor})){
        if(c.moveToFirst()){
          String row=c.getLong(0)+" pending="+c.getInt(1)+" size="+c.getLong(2)+" "+c.getString(3)+" "+c.getString(4);
          if(!old.equals(row)){log("ROW "+row);old=row;}
        }
      }
      Thread.sleep(10);
    }
    observer.stopWatching();db.close();executor.shutdown();System.exit(0);
  }
}
