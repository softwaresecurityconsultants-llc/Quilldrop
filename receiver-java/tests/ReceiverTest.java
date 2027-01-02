// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;
import static org.junit.jupiter.api.Assertions.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.io.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.*;

class ReceiverTest {
 static void erase(Path dir)throws Exception{
  try(var tree=Files.walk(dir)){for(Path f:tree.sorted(Comparator.reverseOrder()).collect(java.util.stream.Collectors.toList()))Files.delete(f);}
  assertTrue(Files.notExists(dir,LinkOption.NOFOLLOW_LINKS));
 }

 static Class<?> type;
 static final Properties mapping=new Properties();
 static String mapped(String key,String fallback){return mapping.getProperty(key,fallback);}
 static String className(String name){return mapped("class."+name,name);}
 static Object app;
 @BeforeAll static void load() throws Throwable {
  String map=System.getenv("RECEIVER_MAPPING");if(map!=null)try(var in=Files.newInputStream(Path.of(map))){mapping.load(in);}
  type=Class.forName("Receiver");
  try { type=(Class<?>)type.getMethod("implementation").invoke(null); } catch(NoSuchMethodException ignored) {}
 }
 @BeforeEach void fresh() throws Throwable {app=construct(type);}
 static Object construct(Class<?> c,Object... a)throws Throwable {
  for(var ctor:c.getDeclaredConstructors())if(ctor.getParameterCount()==a.length){ctor.setAccessible(true);try{return ctor.newInstance(a);}catch(InvocationTargetException e){throw e.getCause();}}
  throw new AssertionError("constructor not found");
 }
 static Object call(Object target,String name,Object... a)throws Throwable {
  Class<?> c=target instanceof Class<?>?(Class<?>)target:target.getClass();
  for(var m:c.getDeclaredMethods())if(m.getName().equals(mapped("method."+c.getName()+"."+name,name))&&m.getParameterCount()==a.length){m.setAccessible(true);try{return m.invoke(target instanceof Class<?>?null:target,a);}catch(InvocationTargetException e){throw e.getCause();}}
  throw new AssertionError(name);
 }
 static Object s(String n,Object... a)throws Throwable{return call(type,n,a);}
 static void set(Object o,String n,Object v)throws Exception {var f=o.getClass().getDeclaredField(mapped("field."+o.getClass().getName()+"."+n,n));f.setAccessible(true);f.set(o,v);}
 static Object get(Object o,String n)throws Exception {var f=o.getClass().getDeclaredField(mapped("field."+o.getClass().getName()+"."+n,n));f.setAccessible(true);return f.get(o);}
 static String b64(byte[] x){return Base64.getUrlEncoder().withoutPadding().encodeToString(x);}
 static byte[] utf(String x){return x.getBytes(java.nio.charset.StandardCharsets.UTF_8);}
 @Test void requireChecks()throws Throwable {s("require",true);assertThrows(IllegalArgumentException.class,()->s("require",false));}
 @ParameterizedTest @ValueSource(strings={"hello.txt","Résumé.pdf","emoji-😀.txt","a b","file.KEY.txt"}) void safeAccepts(String x)throws Throwable{assertEquals(x,s("safe",x));}
 @ParameterizedTest @ValueSource(strings={"",".hidden","trailing."," leading","trailing ","a/b","a\\b","a:b","a*b","a?b","a\"b","a<b","a>b","a|b","x.KEY","x.key","a\n","a\u007f","a\u202e","a\u2066"}) void safeRejects(String x){assertThrows(IllegalArgumentException.class,()->s("safe",x));}
 @Test void longNameRejected(){assertThrows(IllegalArgumentException.class,()->s("safe","x".repeat(161)));}
 @ParameterizedTest @ValueSource(strings={"{}","{\"s\":\"a\\n\\t\\r\\b\\f\\\\\\\"\\/\\u0041😀\"}","{\"a\":[true,false,null,0,42,{\"x\":1}]}"," \n{\"x\":1}\t"}) void jsonRoundTrip(String x)throws Throwable {Object value=s("parse",x);assertEquals(value,s("parse",s("json",value)));}
 @ParameterizedTest @ValueSource(strings={"[]","{\"a\":1,\"a\":2}","{\"x\":01}","{\"x\":-1}","{\"x\":1.0}","{\"x\":9223372036854775808}","{}x","{\"x\":\"\\uZZZZ\"}","{\"x\":\"\\q\"}","{\"x\":\"\n\"}","{","{\"x\":}","{\"x\":true false}"}) void badJson(String x){assertThrows(Throwable.class,()->s("parse",x));}
 @Test void deepJsonRejected(){String x="{\"x\":"+"[".repeat(13)+"0"+"]".repeat(13)+"}";assertThrows(IllegalArgumentException.class,()->s("parse",x));}
 @Test void unpairedSurrogateRejected(){assertThrows(IllegalArgumentException.class,()->s("parse","{\"x\":\"\\ud800\"}"));}
 @Test void jsonScalarAndEscapes()throws Throwable {assertEquals("null",s("json",(Object)null));assertEquals("123",s("json",123));assertEquals("true",s("json",true));assertEquals("\"a\\u0000\\\"\\\\\"",s("json","a\0\"\\"));assertThrows(IllegalArgumentException.class,()->s("json",new Object()));}
 @Test void mapHelpers()throws Throwable {assertEquals("v",s("str",Map.of("k","v"),"k"));assertEquals(3,s("num",Map.of("n",3L),"n"));assertThrows(NullPointerException.class,()->s("str",Map.of(),"x"));assertThrows(ArithmeticException.class,()->s("num",Map.of("n",Long.MAX_VALUE),"n"));}
 @Test void encodings()throws Throwable {String x="abc😀é";assertEquals(x,s("text",s("bytes",x)));assertThrows(Exception.class,()->s("text",new byte[]{(byte)0xff}));for(int n:new int[]{0,1,2,3,32}){byte[] b=new byte[n];new Random(n).nextBytes(b);assertArrayEquals(b,(byte[])s("un",s("b64",b)));}assertThrows(IllegalArgumentException.class,()->s("un","YQ=="));assertThrows(IllegalArgumentException.class,()->s("un","YR"));assertThrows(IllegalArgumentException.class,()->s("un","!!"));}
 @Test void knownHashAndFingerprint()throws Throwable {assertEquals("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",s("hash",utf("abc")));assertEquals(s("hash",utf("Quilldrop keys v2\nkey")),s("fingerprint","key"));assertEquals(((String)s("hash",utf("abc"))).toLowerCase(Locale.ROOT),s("digest","abc"));assertEquals(32,((byte[])s("random",32)).length);assertEquals(UUID.fromString((String)s("uuid")).toString().length(),36);}
 @Test void gcmAuthenticatedRoundTrip()throws Throwable {byte[] k=new byte[32],iv=new byte[12],aad=utf("aad"),data=utf("test 😀");byte[] enc=(byte[])s("gcm",1,k,iv,data,aad);assertArrayEquals(data,(byte[])s("gcm",2,k,iv,enc,aad));enc[0]^=1;assertThrows(AEADBadTagException.class,()->s("gcm",2,k,iv,enc,aad));assertThrows(IllegalArgumentException.class,()->s("gcm",1,new byte[31],iv,data,null));assertThrows(IllegalArgumentException.class,()->s("gcm",1,k,new byte[11],data,null));}
 static KeyPair ec()throws Exception {var g=KeyPairGenerator.getInstance("EC");g.initialize(new ECGenParameterSpec("secp256r1"));return g.generateKeyPair();}
 static KeyPair rsa()throws Exception {var g=KeyPairGenerator.getInstance("RSA");g.initialize(3072);return g.generateKeyPair();}
 void cryptoSetup()throws Exception {KeyPair signing=ec(),encryption=rsa();set(app,"signing",signing);set(app,"verifyKey",signing.getPublic());set(app,"encryption",encryption);set(app,"wrapKey",encryption.getPublic());set(app,"id",UUID.randomUUID().toString());set(app,"sender","same");set(app,"recipient","same");set(app,"expires",System.currentTimeMillis()/1000+3600);set(app,"tag","test-");}
 @Test void oaepRoundTrip()throws Throwable {var keys=rsa();byte[] data=utf("secret");byte[] encrypted=(byte[])s("oaep",1,keys.getPublic(),data);assertArrayEquals(data,(byte[])s("oaep",2,keys.getPrivate(),encrypted));encrypted[2]^=1;assertThrows(BadPaddingException.class,()->s("oaep",2,keys.getPrivate(),encrypted));}
 @Test void sealUnpackAndTamper()throws Throwable {cryptoSetup();String sealed=(String)call(app,"seal",Map.of("kind","request","body","hello"));Map<?,?> result=(Map<?,?>)call(app,"unpack",sealed,"request");assertEquals("hello",result.get("body"));assertThrows(IllegalArgumentException.class,()->call(app,"unpack",sealed,"end"));String[] pieces=sealed.split("\\.");pieces[4]=b64(new byte[16]);assertThrows(Exception.class,()->call(app,"unpack",String.join(".",pieces),"request"));assertThrows(IllegalArgumentException.class,()->call(app,"verify","x.y.z"));assertThrows(IllegalArgumentException.class,()->call(app,"unpack","x","request"));}
 @Test void fileReadWriteEraseAndOwnership()throws Throwable {Path root=Files.createTempDirectory(Path.of("build"),"io-");try{Path f=root.resolve("file");s("write",f,utf("hello"));assertEquals("hello",s("text",s("read",f,5L)));assertThrows(IllegalArgumentException.class,()->s("read",f,4L));assertThrows(FileAlreadyExistsException.class,()->s("write",f,new byte[0]));Path link=root.resolve("link");Files.createSymbolicLink(link,f.toAbsolutePath());assertThrows(IllegalArgumentException.class,()->s("read",link,100L));Files.delete(link);Files.delete(f);Files.setPosixFilePermissions(root,java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));set(app,"base",root);set(app,"inode",Files.readAttributes(root,java.nio.file.attribute.BasicFileAttributes.class).fileKey());call(app,"owned");set(app,"inode",new Object());assertThrows(IllegalArgumentException.class,()->call(app,"owned"));set(app,"inode",Files.readAttributes(root,java.nio.file.attribute.BasicFileAttributes.class).fileKey());call(app,"remove");call(app,"remove");assertFalse(Files.exists(root));}finally{if(Files.exists(root))erase(root);}}
 @Test void blocksAndCorruption()throws Throwable {byte[] data=utf("hello world"),key=new byte[32],iv=new byte[12];byte[] enc=(byte[])s("gcm",1,key,iv,data,null);Map<String,Object>d=Map.of("key",b64(key),"digests",List.of(s("hash",enc)));Class<?> block=Class.forName(className("Receiver$Blocks"),true,type.getClassLoader());try(InputStream in=(InputStream)construct(block,new ByteArrayInputStream(enc),d,data.length)){assertEquals(0,in.read(new byte[0],0,0));assertEquals('h',in.read());assertArrayEquals(Arrays.copyOfRange(data,1,data.length),in.readAllBytes());assertEquals(-1,in.read());}enc[0]^=1;try(InputStream in=(InputStream)construct(block,new ByteArrayInputStream(enc),d,data.length)){assertThrows(IOException.class,in::read);}assertThrows(IllegalArgumentException.class,()->construct(block,InputStream.nullInputStream(),Map.of("key",b64(new byte[1]),"digests",List.of()),1));}
 @Test void emptyBlock()throws Throwable {byte[] key=new byte[32];byte[] enc=(byte[])s("gcm",1,key,new byte[12],new byte[0],null);Class<?> block=Class.forName(className("Receiver$Blocks"),true,type.getClassLoader());try(InputStream in=(InputStream)construct(block,new ByteArrayInputStream(enc),Map.of("key",b64(key),"digests",List.of(s("hash",enc))),0)){assertEquals(-1,in.read());}}
 @Test void openReplyResumeEnd()throws Throwable {
  cryptoSetup();Path root=Files.createTempDirectory(Path.of("build"),"session-");Files.setPosixFilePermissions(root,java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));set(app,"base",root);set(app,"inode",Files.readAttributes(root,java.nio.file.attribute.BasicFileAttributes.class).fileKey());Path outputs=Files.createDirectory(root.resolveSibling(root.getFileName()+"-out"));set(app,"deliverables",outputs);
  try{String uid=UUID.randomUUID().toString();String request=(String)call(app,"seal",Map.of("kind","request","n",1,"uid",uid,"body","hello"));Path input=outputs.resolve("request.asc");Files.writeString(input,request);Map<?,?> opened=(Map<?,?>)call(app,"open",List.of(input.toString()));assertEquals("hello",opened.get("text"));assertEquals(opened,call(app,"open",List.of(input.toString())));String ref=(String)opened.get("id");assertTrue((boolean)call(app,"process","{\"op\":\"resume\"}"));Path attachment=outputs.resolve("attach.txt");Files.writeString(attachment,"attachment");Map<?,?> report=(Map<?,?>)call(app,"reply",Map.of("id",ref,"text","answer","files",List.of(attachment.toString())));assertEquals(report,call(app,"reply",Map.of("id",ref)));assertEquals(report,call(app,"open",List.of(input.toString())));Path reply=outputs.resolve("test-reply-0001.1.asc");assertEquals("answer",((Map<?,?>)call(app,"unpack",Files.readString(reply),"reply")).get("body"));assertTrue((boolean)call(app,"process","{\"op\":\"unknown\"}"));assertTrue((boolean)call(app,"process","bad"));set(app,"expires",0L);assertThrows(IllegalArgumentException.class,()->call(app,"open",List.of(input.toString())));set(app,"expires",System.currentTimeMillis()/1000+100);set(app,"closed",true);assertFalse((boolean)call(app,"process","{}"));
  }finally{call(app,"stop");assertFalse(Files.exists(root));erase(outputs);}
 }
 @Test void authenticatedBatch()throws Throwable {
  cryptoSetup();Path root=Files.createTempDirectory(Path.of("build"),"batch-");set(app,"base",root);try{
   byte[] body=utf("body"),attachment=utf("contents"),plain=utf("bodycontents"),key=new byte[32];byte[] block=(byte[])s("gcm",1,key,new byte[12],plain,null);
   String request=(String)call(app,"seal",Map.of("kind","request","n",2,"uid",UUID.randomUUID().toString(),"bodySize",body.length,"files",List.of(Map.of("name","a.txt","size",attachment.length)),"key",b64(key),"digests",List.of(s("hash",block))));
   Path input=root.resolve("batch.asc");try(var out=new DataOutputStream(Files.newOutputStream(input))){out.writeInt(utf(request).length);out.write(utf(request));out.write(block);}
   Map<?,?> opened=(Map<?,?>)call(app,"open",List.of(input.toString()));assertEquals("body",opened.get("text"));assertEquals("contents",Files.readString(Path.of((String)opened.get("folder")).resolve("1-a.txt")));assertEquals(opened,call(app,"open",List.of(input.toString())));
   byte[] corrupt=Files.readAllBytes(input);corrupt[corrupt.length-1]^=1;Files.write(input,corrupt);assertThrows(IOException.class,()->call(app,"open",List.of(input.toString())));
  }finally{erase(root);}
 }
 @Test void outputPaths()throws Throwable {set(app,"tag","prefix-");assertEquals(Path.of("prefix-x"),call(app,"output","x"));set(app,"deliverables",Path.of("out"));assertEquals(Path.of("out/prefix-x"),call(app,"output","x"));}
 @Test void stopIsIdempotent()throws Throwable {call(app,"stop");call(app,"stop");assertEquals(true,get(app,"closed"));assertNull(get(app,"signing"));}

 @Test void verifyCryptographicFailures()throws Throwable {
  cryptoSetup();KeyPair signing=(KeyPair)get(app,"signing");String header=b64(utf("{\"alg\":\"ES256\"}"));String body=b64(utf("{}"));String input=header+"."+body;Signature signature=Signature.getInstance("SHA256withECDSAinP1363Format");signature.initSign(signing.getPrivate());signature.update(utf(input));byte[] good=signature.sign();
  assertEquals(Map.of(),call(app,"verify",input+"."+b64(good)));good[0]^=1;assertThrows(IllegalArgumentException.class,()->call(app,"verify",input+"."+b64(good)));assertThrows(IllegalArgumentException.class,()->call(app,"verify",input+"."+b64(new byte[1])));
 }
 @Test void processFailureAndEnd()throws Throwable {
  cryptoSetup();Path root=Files.createTempDirectory(Path.of("build"),"end-");Files.setPosixFilePermissions(root,java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));set(app,"base",root);set(app,"inode",Files.readAttributes(root,java.nio.file.attribute.BasicFileAttributes.class).fileKey());Path outputs=Files.createDirectory(root.resolveSibling(root.getFileName()+"-out"));set(app,"deliverables",outputs);
  try{
   assertTrue((boolean)call(app,"process","x".repeat(2000001)));
   assertTrue((boolean)call(app,"process","{\"op\":\"open\",\"paths\":[]}"));
   assertTrue((boolean)call(app,"process","{\"op\":\"reply\",\"id\":\"bad\",\"text\":\"x\"}"));
   Path end=outputs.resolve("end.asc");String nonce=UUID.randomUUID().toString();Files.writeString(end,(String)call(app,"seal",Map.of("kind","end","nonce",nonce)));
   String command=(String)s("json",Map.of("op","end","path",end.toString()));assertFalse((boolean)call(app,"process",command));assertFalse(Files.exists(root));assertTrue(Files.exists(outputs.resolve("test-cleanup.asc")));assertEquals(nonce,((Map<?,?>)call(app,"unpack",Files.readString(outputs.resolve("test-cleanup.asc")),"cleanup")).get("nonce"));
  }finally{if(Files.exists(root))erase(root);erase(outputs);}
 }
 @Test void failedFreshBatchRollsBack()throws Throwable {
  cryptoSetup();Path root=Files.createTempDirectory(Path.of("build"),"rollback-");set(app,"base",root);set(app,"inode",Files.readAttributes(root,java.nio.file.attribute.BasicFileAttributes.class).fileKey());
  try{byte[] key=new byte[32],encrypted=(byte[])s("gcm",1,key,new byte[12],utf("x"),null);String request=(String)call(app,"seal",Map.of("kind","request","n",1,"uid",UUID.randomUUID().toString(),"bodySize",1,"files",List.of(Map.of("name","bad.key","size",0)),"key",b64(key),"digests",List.of(s("hash",encrypted))));Path input=root.resolve("input.asc");try(var out=new DataOutputStream(Files.newOutputStream(input))){out.writeInt(utf(request).length);out.write(utf(request));out.write(encrypted);}assertThrows(IllegalArgumentException.class,()->call(app,"open",List.of(input.toString())));try(var stream=Files.list(root)){assertEquals(1,stream.count());}assertTrue(((Map<?,?>)get(app,"entries")).isEmpty());
  }finally{erase(root);}
 }
 @Test void emptyAndTruncatedInputRejected()throws Throwable {cryptoSetup();Path root=Files.createTempDirectory(Path.of("build"),"bad-input-");set(app,"base",root);try{Path f=root.resolve("x");Files.write(f,new byte[0]);assertThrows(IllegalArgumentException.class,()->call(app,"open",List.of(f.toString())));Files.write(f,new byte[]{0,0,0,8,1});assertThrows(IllegalArgumentException.class,()->call(app,"open",List.of(f.toString())));assertThrows(IllegalArgumentException.class,()->call(app,"open",List.of()));assertThrows(IllegalArgumentException.class,()->call(app,"open",Collections.nCopies(21,f.toString())));}finally{erase(root);}}
 @Test void invalidPreviewHost()throws Throwable {Class<?> preview=Class.forName(className("Receiver$Preview"),true,type.getClassLoader());assertThrows(IllegalArgumentException.class,()->construct(preview,app,"bad-host","bad-fingerprint"));}
 @Test void echoWithoutConsole()throws Throwable {s("echo",true);if(System.console()==null)s("echo",false);}
 @Test void multipleInputPathsAreSorted()throws Throwable {cryptoSetup();Path root=Files.createTempDirectory(Path.of("build"),"sort-");set(app,"base",root);try{Path a=root.resolve("a"),b=root.resolve("b");Files.write(a,new byte[0]);Files.write(b,new byte[0]);assertThrows(IllegalArgumentException.class,()->call(app,"open",List.of(b.toString(),a.toString())));}finally{erase(root);}}

 public static class OriginalFailure extends RuntimeException {
  OriginalFailure(){super("original exception",new IllegalArgumentException("original nested cause"));}
 }
 public static final class ExceptionTarget {
  static final OriginalFailure FAILURE=new OriginalFailure();
  public ExceptionTarget(){throw FAILURE;}
  public static void fail(){throw FAILURE;}
 }
 static Throwable dispatchFailure(int kind)throws Throwable {
  try {
   Class<?> bridge;
   try{bridge=Class.forName(mapped("bootstrap.class.Dynamic","Receiver$Dynamic"));}catch(ClassNotFoundException absent){bridge=null;}
   if(bridge!=null){var m=bridge.getMethod(mapped("bootstrap.method.call","call"),Class.class,String.class,String.class,String.class,Object.class,Object[].class,int.class);m.invoke(null,type,ExceptionTarget.class.getName(),kind==1?"<init>":"fail","()V",null,new Object[0],kind);}
   else if(kind==1)ExceptionTarget.class.getConstructor().newInstance();
   else ExceptionTarget.class.getMethod("fail").invoke(null);
   throw new AssertionError("Expected failure");
  } catch(InvocationTargetException wrapper){return wrapper.getCause();}
 }
 @Test void preservesOriginalMethodExceptionObject()throws Throwable {
  Throwable original=ExceptionTarget.FAILURE;StackTraceElement[] stack=original.getStackTrace();Throwable actual=dispatchFailure(0);assertSame(original,actual);assertSame(original.getCause(),actual.getCause());assertArrayEquals(stack,actual.getStackTrace());
 }
 @Test void preservesOriginalConstructorExceptionObject()throws Throwable {
  Throwable original=ExceptionTarget.FAILURE;Throwable actual=dispatchFailure(1);assertSame(original,actual);assertSame(original.getCause(),actual.getCause());
 }
}
