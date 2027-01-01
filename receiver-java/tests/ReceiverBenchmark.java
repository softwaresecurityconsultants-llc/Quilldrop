// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.lang.reflect.*;
import java.lang.management.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.*;

/** Small reproducible directional benchmark, not JMH. No agents or JVM tuning flags. */
public class ReceiverBenchmark {
 interface Operation {Object run()throws Throwable;}
 static volatile Object sink;
 static Class<?> type;
 static final Properties mapping=new Properties();
 static String mapped(String key,String fallback){return mapping.getProperty(key,fallback);}
 static Object app;
 static Method method(String name,Class<?>...params)throws Exception{Method m=type.getDeclaredMethod(mapped("method."+type.getName()+"."+name,name),params);m.setAccessible(true);return m;}
 static void set(String name,Object value)throws Exception{Field f=type.getDeclaredField(mapped("field."+type.getName()+"."+name,name));f.setAccessible(true);f.set(app,value);}
 static long loop(Operation op,int count)throws Throwable{long start=System.nanoTime();for(int i=0;i<count;i++)sink=op.run();return System.nanoTime()-start;}
 static double median(double[] x){double[] copy=x.clone();Arrays.sort(copy);return copy[copy.length/2];}
 static String measure(String name,Operation op,int limit)throws Throwable{
  int reps=16;long elapsed;
  do{elapsed=loop(op,reps);if(elapsed>=120_000_000L||reps>=limit)break;reps=Math.min(limit,reps*2);}while(true);
  loop(op,reps); // Warm up once at the selected batch size.
  double[] nanos=new double[5],alloc=new double[5];
  var raw=ManagementFactory.getThreadMXBean();com.sun.management.ThreadMXBean tb=raw instanceof com.sun.management.ThreadMXBean?(com.sun.management.ThreadMXBean)raw:null;
  boolean supported=tb!=null&&tb.isThreadAllocatedMemorySupported();if(supported&&!tb.isThreadAllocatedMemoryEnabled())tb.setThreadAllocatedMemoryEnabled(true);
  long id=Thread.currentThread().getId();
  long gcBefore=0;for(var b:ManagementFactory.getGarbageCollectorMXBeans())gcBefore+=Math.max(0,b.getCollectionCount());
  for(int i=0;i<5;i++){long bytes=supported?tb.getThreadAllocatedBytes(id):0;nanos[i]=(double)loop(op,reps)/reps;alloc[i]=supported?(double)(tb.getThreadAllocatedBytes(id)-bytes)/reps:0;}
  long gcAfter=0;for(var b:ManagementFactory.getGarbageCollectorMXBeans())gcAfter+=Math.max(0,b.getCollectionCount());
  return String.format(Locale.ROOT,"{\"name\":\"%s\",\"repetitions_per_sample\":%d,\"samples\":5,\"median_ns_per_op\":%.2f,\"min_ns_per_op\":%.2f,\"max_ns_per_op\":%.2f,\"median_bytes_per_op\":%.2f,\"gc_collections_during_samples\":%d}",name,reps,median(nanos),Arrays.stream(nanos).min().getAsDouble(),Arrays.stream(nanos).max().getAsDouble(),median(alloc),gcAfter-gcBefore);
 }
 public static void main(String[] args)throws Throwable{
  String mapFile=System.getenv("RECEIVER_MAPPING");if(mapFile!=null)try(var in=java.nio.file.Files.newInputStream(java.nio.file.Path.of(mapFile))){mapping.load(in);}
  type=Class.forName("Receiver");try{type=(Class<?>)type.getMethod("implementation").invoke(null);}catch(NoSuchMethodException ignored){}
  var ctor=type.getDeclaredConstructor();ctor.setAccessible(true);app=ctor.newInstance();
  Method safe=method("safe",String.class),parse=method("parse",String.class),json=method("json",Object.class),hash=method("hash",byte[].class),gcm=method("gcm",int.class,byte[].class,byte[].class,byte[].class,byte[].class),seal=method("seal",Map.class),unpack=method("unpack",String.class,String.class);
  String text="x".repeat(1024);String document="{\"body\":\""+text+"\",\"n\":3,\"flags\":[true,false,null]}";Object map=parse.invoke(null,document);
  byte[] bytes=text.getBytes(StandardCharsets.UTF_8),key=new byte[32],iv=new byte[12],large=new byte[65536];
  var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));KeyPair signing=ec.generateKeyPair();var rsa=KeyPairGenerator.getInstance("RSA");rsa.initialize(3072);KeyPair encryption=rsa.generateKeyPair();
  set("signing",signing);set("verifyKey",signing.getPublic());set("encryption",encryption);set("wrapKey",encryption.getPublic());set("id",UUID.randomUUID().toString());set("sender","same");set("recipient","same");
  Map<String,Object> message=Map.of("kind","request","body",text);
  List<String> results=new ArrayList<>();
  results.add(measure("safe_filename",()->safe.invoke(null,"report-2026.txt"),200000));
  results.add(measure("parse_json_1KiB",()->parse.invoke(null,document),20000));
  results.add(measure("serialize_json_1KiB",()->json.invoke(null,map),20000));
  results.add(measure("sha256_1KiB",()->hash.invoke(null,(Object)bytes),20000));
  results.add(measure("gcm_encrypt_64KiB",()->gcm.invoke(null,1,key,iv,large,null),2000));
  results.add(measure("seal_unpack_1KiB",()->unpack.invoke(app,seal.invoke(app,message),"request"),64));
  System.out.println("{\"java\":\""+System.getProperty("java.version")+"\",\"operations\":["+String.join(",",results)+"]}");
 }
}
