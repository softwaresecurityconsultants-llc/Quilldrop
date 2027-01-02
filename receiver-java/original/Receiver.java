// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.io.*;
import java.nio.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.math.BigInteger;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.interfaces.*;
class Receiver {
 static final Base64.Decoder B64=Base64.getDecoder();
 static void require(boolean ok){if(!ok)throw new IllegalArgumentException();}
 static String uuid(){return UUID.randomUUID().toString();}
 static byte[] bytes(String s){return s.getBytes(StandardCharsets.UTF_8);}
 static String text(byte[] b)throws Exception{return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b)).toString();}
 static byte[] read(Path f,long limit)throws Exception{
  require(Files.isRegularFile(f,LinkOption.NOFOLLOW_LINKS)&&Files.size(f)<=limit);
  return Files.readAllBytes(f);
 }
 static void write(Path f,byte[] data)throws Exception{
  Files.createFile(f,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
  Files.write(f,data,LinkOption.NOFOLLOW_LINKS);
 }
 static Path storage()throws Exception{
  String s=str(parse(text(read(Path.of("profile.json"),4096))),"storageRoot");
  Path root=Path.of(s);
  require(s.matches("(/[A-Za-z0-9_.-]+)+")&&root.toRealPath().toString().equals(s));
  require(Files.isDirectory(root)&&Files.getFileStore(root).type().equals("tmpfs")&&Files.isWritable(root));
  int mode=(int)Files.getAttribute(root,"unix:mode"),uid=(int)Files.getAttribute(root,"unix:uid");
  require((uid==0||uid==(int)Files.getAttribute(Path.of("/proc/self"),"unix:uid"))&&((mode&0022)==0||(mode&01000)!=0));
  return root;
 }
 // Only remove scratch paths created by this receiver, children before parents.
 final Map<Path,Object> scratch=new LinkedHashMap<>();
 static Object identity(Path p)throws IOException{
  var a=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
  require(!a.isSymbolicLink());
  return List.of(a.fileKey(),a.creationTime());
 }
 void discard(Path folder)throws IOException{
  boolean failed=false;
  var paths=new ArrayList<>(scratch.keySet());
  Collections.reverse(paths);
  for(Path p:paths)if(p.startsWith(folder)){
   try{
    owned();
    if(!p.getParent().equals(base))require(identity(p.getParent()).equals(scratch.get(p.getParent())));
    require(identity(p).equals(scratch.get(p)));
    Files.delete(p);
   }catch(NoSuchFileException missing){
    // Already absent. Final removal still requires the original session root.
   }catch(Exception unsafe){failed=true;continue;}
   scratch.remove(p);
  }
  if(failed)throw new IOException();
 }
 Path base;
 Object inode;
 String id,tag;
 boolean closed;
 void owned()throws Exception{
  require(Files.isDirectory(base,LinkOption.NOFOLLOW_LINKS)&&inode.equals(Files.readAttributes(base,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).fileKey()));
  require((int)Files.getAttribute(base,"unix:mode")%512==0700);
 }
 void remove()throws Exception{
  if(inode==null)return;
  owned();discard(base);owned();
  Files.delete(base);
  require(Files.notExists(base,LinkOption.NOFOLLOW_LINKS));
  inode=null;
 }
 synchronized boolean stop(){
  closed=true;
  try{
   if("CLEANUP_FAILED".equals(endError))return false;
   remove();return true;
  }
  catch(Exception failed){endError="CLEANUP_FAILED";System.err.println(endError);return false;}
  finally{signing=null;encryption=null;}
 }
 static String safe(String name){
  require(!name.isEmpty()&&name.length()<=160&&!name.startsWith(".")&&!name.endsWith(".")&&name.equals(name.trim()));
  require(name.chars().noneMatch(c->c<32||c==127||"/\\:*?\"<>|".indexOf(c)>=0||(c>=8234&&c<=8238)||(c>=8294&&c<=8297)));
  require(!name.toLowerCase(Locale.ROOT).endsWith(".key"));return name;
 }
 // Restricted JSON subset for local commands and QD2. Integers only, no duplicate keys.
 static class Parser {
  final String s;int i;
  Parser(String in){s=in;}
  void ws(){while(i<s.length()&&" \r\t\n".indexOf(s.charAt(i))>=0)i++;}
  char next(){return s.charAt(i++);}
  boolean take(char c){ws();if(i<s.length()&&s.charAt(i)==c){i++;return true;}return false;}
  String string(){
   require(take('"'));var out=new StringBuilder();
   for(;;){
    char c=next();require(c>=32);
    if(c=='"'){String value=out.toString();require(StandardCharsets.UTF_8.newEncoder().canEncode(value));return value;}
    if(c=='\\'){
     c=next();
     if(c=='u'){
      String hex=s.substring(i,i+4);i+=4;require(hex.matches("[0-9A-Fa-f]{4}"));c=(char)Integer.parseInt(hex,16);
     }else c="\"\\/\b\f\n\r\t".charAt("\"\\/bfnrt".indexOf(c));
    }
    out.append(c);
   }
  }
  Object value(int depth){
   require(depth<12);ws();
   if(take('{')){
    var m=new HashMap<String,Object>();if(take('}'))return m;
    do{String name=string();require(!m.containsKey(name)&&take(':'));m.put(name,value(depth+1));}while(take(','));
    require(take('}'));return m;
   }
   if(take('[')){
    var a=new ArrayList<>();if(take(']'))return a;
    do{a.add(value(depth+1));}while(take(','));
    require(take(']'));return a;
   }
   if(s.charAt(i)=='"')return string();
   for(String k:List.of("true","false","null"))if(s.startsWith(k,i)){i+=k.length();return k.equals("null")?null:Boolean.valueOf(k);}
   int start=i;
   while(i<s.length()&&s.charAt(i)>='0'&&s.charAt(i)<='9')i++;
   require(i>start&&(i-start==1||s.charAt(start)!='0'));
   return Long.parseLong(s.substring(start,i));
  }
 }
 static Map<?,?> parse(String s){var p=new Parser(s);var m=(Map<?,?>)p.value(0);p.ws();require(p.i==s.length());return m;}
 static String str(Map<?,?> m,String k){return (String)Objects.requireNonNull(m.get(k));}
 static int num(Map<?,?> m,String k){return Math.toIntExact((Long)m.get(k));}
 static String json(Object o){
  if(o instanceof String){var s=(String)o;
   var b=new StringBuilder("\"");
   for(char c:s.toCharArray()){
    if(c=='"'||c=='\\')b.append('\\');
    if(c<32)b.append(String.format("\\u%04x",(int)c));else b.append(c);
   }
   return b.append('"').toString();
  }
  if(o instanceof Map<?,?>){var m=(Map<?,?>)o;
   var j=new StringJoiner(",","{","}");m.forEach((k,v)->j.add(json(k)+":"+json(v)));return j.toString();
  }
  if(o instanceof List<?>){var a=(List<?>)o;var j=new StringJoiner(",","[","]");a.forEach(x->j.add(json(x)));return j.toString();}
  require(o==null||o instanceof Number||o instanceof Boolean);return String.valueOf(o);
 }
 static void emit(Object o){System.out.println(json(o));}
 static String b64(byte[] b){return Base64.getUrlEncoder().withoutPadding().encodeToString(b);}
 static byte[] un(String s){byte[] b=Base64.getUrlDecoder().decode(s);require(b64(b).equals(s));return b;}
 static String hash(byte[] b)throws Exception{return String.format(Locale.ROOT,"%064X",new java.math.BigInteger(1,MessageDigest.getInstance("SHA-256").digest(b)));}
 static String fingerprint(String key)throws Exception{return hash(bytes("Quilldrop keys v2\n"+key));}
 static final String JWS=b64(bytes("{\"alg\":\"ES256\"}"));
 static final String JWE=b64(bytes("{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\",\"cty\":\"JWS\"}"));
 static final SecureRandom random=new SecureRandom();
 static byte[] random(int n){byte[] b=new byte[n];random.nextBytes(b);return b;}
 KeyPair signing,encryption;PublicKey verifyKey,wrapKey;String sender,recipient;
 long expires;
 static byte[] gcm(int mode,byte[] key,byte[] iv,byte[] data,byte[] aad)throws Exception{
  require(key.length==32&&iv.length==12);
  Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
  c.init(mode,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));
  if(aad!=null)c.updateAAD(aad);
  return c.doFinal(data);
 }
 static byte[] oaep(int mode,Key key,byte[] data)throws Exception{
  Cipher c=Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
  c.init(mode,key,new OAEPParameterSpec("SHA-256","MGF1",MGF1ParameterSpec.SHA256,PSource.PSpecified.DEFAULT));
  return c.doFinal(data);
 }
 Map<?,?> verify(String raw)throws Exception{
  var a=raw.split("\\.",-1);require(a.length==3&&a[0].equals(JWS));
  var s=Signature.getInstance("SHA256withECDSAinP1363Format");
  s.initVerify(verifyKey);s.update(bytes(a[0]+"."+a[1]));
  var signature=un(a[2]);require(signature.length==64&&s.verify(signature));
  return parse(text(un(a[1])));
 }
 Map<?,?> unpack(String raw,String kind)throws Exception{
  var a=raw.strip().split("\\.",-1);require(a.length==5&&a[0].equals(JWE));
  byte[] k=oaep(Cipher.DECRYPT_MODE,encryption.getPrivate(),un(a[1])),cipher=un(a[3]),auth=un(a[4]);
  require(auth.length==16);var input=ByteBuffer.allocate(cipher.length+16).put(cipher).put(auth).array();
  var m=verify(text(gcm(Cipher.DECRYPT_MODE,k,un(a[2]),input,bytes(JWE))));
  require(id.equals(m.get("id"))&&sender.equals(m.get("recipient"))&&recipient.equals(m.get("sender"))&&kind.equals(m.get("kind")));
  return m;
 }
 String seal(Map<String,?> data)throws Exception{
  var m=new HashMap<String,Object>(data);m.put("id",id);m.put("sender",sender);m.put("recipient",recipient);
  var sig=Signature.getInstance("SHA256withECDSAinP1363Format");sig.initSign(signing.getPrivate());
  String input=JWS+"."+b64(bytes(json(m)));sig.update(bytes(input));
  var k=random(32);var iv=random(12);
  byte[] out=gcm(Cipher.ENCRYPT_MODE,k,iv,bytes(input+"."+b64(sig.sign())),bytes(JWE));
  return String.join(".",JWE,b64(oaep(Cipher.ENCRYPT_MODE,wrapKey,k)),b64(iv),b64(Arrays.copyOf(out,out.length-16)),b64(Arrays.copyOfRange(out,out.length-16,out.length)));
 }
 String failure="RUNTIME";
 String endError;
 void pair(String expected)throws Exception{
  failure="STORAGE";Path root=storage();failure="VERIFY";var invite=parse(text(read(Path.of("invitation.json"),65536)));
  id=str(invite,"id");require(UUID.fromString(id).toString().equals(id));
  String key=str(invite,"key");recipient=fingerprint(key);require(expected.equals(recipient));
  String[] fields=key.split("\\.",-1);require(fields.length==2);
  verifyKey=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(un(fields[0])));
  wrapKey=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(un(fields[1])));
  var params=AlgorithmParameters.getInstance("EC");params.init(new ECGenParameterSpec("secp256r1"));
  var spec=params.getParameterSpec(ECParameterSpec.class);
  require(((ECPublicKey)verifyKey).getParams().getOrder().equals(spec.getOrder()));
  var rsa=(RSAPublicKey)wrapKey;require(rsa.getModulus().bitLength()==3072&&rsa.getPublicExponent().equals(BigInteger.valueOf(65537)));
  require(verify((String)invite.remove("signature")).equals(invite));
  require("qd2".equals(invite.get("format"))&&"01-java21".equals(invite.get("method")));
  expires=(Long)invite.get("expires");long now=System.currentTimeMillis()/1000;
  require(expires>now&&expires<=now+605100);
  var mac=(Map<?,?>)invite.get("identity");String pin=System.getenv("QUILLDROP_MAC_PUBLIC");
  if(mac==null)require(pin==null);
  else{
   String pub=str(mac,"public");require(pin==null||pin.equals(pub));
   byte[] point=B64.decode(pub);require(point.length==65&&point[0]==4);
   var p=new ECPoint(new BigInteger(1,point,1,32),new BigInteger(1,point,33,32));
   var v=Signature.getInstance("SHA256withECDSA");v.initVerify(KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(p,spec)));
   v.update(bytes("Quilldrop Mac invitation v1\n"+id+"\n"+expected));
   require(v.verify(B64.decode(str(mac,"signature"))));
  }
  tag="Quilldrop-"+expected.substring(0,16).toLowerCase(Locale.ROOT)+"-";
  base=root.resolve("quilldrop-"+id);
  failure="STORAGE";Files.createDirectory(base,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
  inode=Files.readAttributes(base,BasicFileAttributes.class).fileKey();
  failure="RUNTIME";var ec=KeyPairGenerator.getInstance("EC");ec.initialize(new ECGenParameterSpec("secp256r1"));signing=ec.generateKeyPair();
  var gen=KeyPairGenerator.getInstance("RSA");gen.initialize(3072);encryption=gen.generateKeyPair();
  String pub=b64(signing.getPublic().getEncoded())+"."+b64(encryption.getPublic().getEncoded());sender=fingerprint(pub);
  String proof=seal(Map.of("kind","proof","ready","QD_READY_1","method","01-java21","expires",expires));
  failure="FILES";write(Path.of(tag+"pairing-reply.json"),bytes(json(Map.of("format","qd2","key",pub,"proof",proof))));
  write(Path.of(tag+"fingerprint.txt"),bytes(sender+"\n"));
 }
 static final class Entry{
  final String ref,uid,digest;
  final int n;
  Entry(String ref,int n,String uid,String digest){this.ref=ref;this.n=n;this.uid=uid;this.digest=digest;}
 }
 Map<Integer,Entry> numbers=new HashMap<>();
 Map<String,Entry> entries=new HashMap<>();
 Set<String> sent=new HashSet<>();
 Path output(String name){return (deliverables==null?Path.of(""):deliverables).resolve(tag+name);}
 Path replyFile(Entry e){return output("reply-"+String.format(Locale.ROOT,"%04d",e.n)+".1.asc");}
 // A saved reply must never be generated again, even if staging cleanup failed.
 final Set<String> pendingCleanup=new LinkedHashSet<>();
 Map<?,?> report(Entry e){
  if(pendingCleanup.contains(e.ref)){
   try{discard(base.resolve(e.ref));}
   catch(IOException blocked){return Map.of("error","REPLY_CLEANUP_PENDING");}
   pendingCleanup.remove(e.ref);
  }
  return Map.of("report","Reply file "+replyFile(e));
 }
 static final int CHUNK=31995000;
 // Consume authenticated blocks in order. No staged content is returned on failure.
 static class Blocks extends InputStream {
  final InputStream in;final byte[] key;final List<?> hashes;
  int index,remaining; ByteArrayInputStream clear=new ByteArrayInputStream(new byte[0]);
  Blocks(InputStream in,Map<?,?> d,int total){
   this.in=in;remaining=total;key=un(str(d,"key"));hashes=(List<?>)d.get("digests");
   require(key.length==32&&hashes.size()==Math.max(1,(total+CHUNK-1)/CHUNK));
  }
  boolean ready()throws IOException{
   if(clear.available()>0)return true;
   if(index==hashes.size())return false;
   try{
    int size=Math.min(remaining,CHUNK);
    byte[] block=in.readNBytes(size+16);
    require(block.length==size+16&&hash(block).equals(hashes.get(index)));
    byte[] iv=ByteBuffer.allocate(12).putInt(8,index++).array();
    clear=new ByteArrayInputStream(gcm(Cipher.DECRYPT_MODE,key,iv,block,null));
    remaining-=size;
    return size>0;
   }catch(Exception e){throw new IOException();}
  }
  public int read()throws IOException{return ready()?clear.read():-1;}
  public int read(byte[] b,int off,int n)throws IOException{return n==0?0:ready()?clear.read(b,off,n):-1;}
 }
 Map<?,?> open(List<?> paths)throws Exception{
  require(System.currentTimeMillis()/1000<expires&&!paths.isEmpty()&&paths.size()<=20);
  var names=new ArrayList<Path>();
  for(Object o:paths)names.add(Path.of((String)o));
  names.sort(Comparator.comparing(f->f.getFileName().toString()));
  var streams=new Vector<InputStream>();
  try{
   for(Path p:names){
    require(Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)&&Files.size(p)<=32000000&&Files.size(p)>0);
    streams.add(Files.newInputStream(p,LinkOption.NOFOLLOW_LINKS));
   }
   var input=new DataInputStream(new BufferedInputStream(new SequenceInputStream(streams.elements())));
   input.mark(4);boolean batch=input.read()==0;input.reset();
   int len=batch?input.readInt():Math.toIntExact(Files.size(names.get(0)));
   require(len>0&&len<=1048576);
   byte[] raw=input.readNBytes(len);require(raw.length==len);
   var d=unpack(text(raw),"request");int n=num(d,"n");String uid=str(d,"uid");
   require(n>0&&n<100000000&&UUID.fromString(uid).toString().equals(uid));
   Entry e=numbers.get(n);boolean fresh=e==null;
   if(fresh)e=new Entry(uuid(),n,uid,hash(raw));else require(e.digest.equals(hash(raw)));
   Path folder=base.resolve(e.ref);
   if(fresh){Files.createDirectory(folder);scratch.put(folder,identity(folder));}
   try{
    List<String> files=new ArrayList<>();
    String body;
    if(batch){
     var meta=(List<?>)d.get("files");require(!meta.isEmpty()&&meta.size()<=20);
     int bodySize=num(d,"bodySize");require(bodySize<=262144);
     int total=0;
     for(var f:meta)total=Math.addExact(total,num((Map<?,?>)f,"size"));
     require(total<=639600000);
     var data=new Blocks(input,d,total+bodySize);
     body=text(data.readNBytes(bodySize));
     for(Object item:meta){
      var f=(Map<?,?>)item;String name=(files.size()+1)+"-"+safe(str(f,"name"));files.add(name);
      int left=num(f,"size");byte[] buf=new byte[65536];
      try(var out=fresh?Files.newOutputStream(folder.resolve(name),StandardOpenOption.CREATE_NEW):OutputStream.nullOutputStream()){
       if(fresh)scratch.put(folder.resolve(name),identity(folder.resolve(name)));
       while(left>0){int m=data.read(buf,0,Math.min(left,buf.length));require(m>0);out.write(buf,0,m);left-=m;}
      }
     }
     require(data.read()==-1&&input.read()==-1);
    }else{
     require(names.size()==1&&input.read()==-1&&!d.containsKey("files"));
     body=str(d,"body");require(bytes(body).length<=262144);
    }
    if(sent.contains(e.ref))return report(e);
    entries.put(e.ref,e);numbers.put(n,e);
    return Map.of("id",e.ref,"sequence",n,"folder",folder.toString(),"files",files,"text",body);
   }catch(Exception ex){if(fresh)discard(folder);throw ex;}
  }finally{for(var f:streams)f.close();}
 }
 Map<?,?> reply(Map<?,?> q)throws Exception{
  require(System.currentTimeMillis()/1000<expires);
  Entry e=Objects.requireNonNull(entries.get(str(q,"id")));
  if(sent.contains(e.ref))return report(e);
  String answer=str(q,"text");require(bytes(answer).length<=262144);
  List<?> names=q.containsKey("files")?(List<?>)q.get("files"):List.of();
  require(names.size()<=8);var files=new ArrayList<>();int left=5242880;
  for(Object name:names){
   Path f=Path.of((String)name);
   var b=read(f,left);left-=b.length;
   files.add(Map.of("name",safe(f.getFileName().toString()),"data",b64(b)));
  }
  String result=seal(Map.of("kind","reply","n",e.n,"uid",e.uid,"body",answer,"files",files));
  write(replyFile(e),bytes(result));sent.add(e.ref);pendingCleanup.add(e.ref);
  return report(e);
 }
 synchronized boolean process(String line)throws Exception{
  if(closed)return false;
  try{owned();}catch(Exception unsafe){endError="CLEANUP_FAILED";closed=true;throw unsafe;}
  String error="Operation failed";
  try{
   require(line.length()<=2000000);
   var q=parse(line);
   switch(str(q,"op")){
    case "open": emit(open((List<?>)q.get("paths")));break;
    case "reply": emit(reply(q));break;
    case "resume": {
     var pending=entries.values().stream().filter(e->!sent.contains(e.ref)).map(e->Map.of("id",e.ref,"sequence",e.n)).collect(java.util.stream.Collectors.toList());
     emit(pendingCleanup.isEmpty()?Map.of("pending",pending):Map.of("pending",pending,"cleanupPending",new ArrayList<>(pendingCleanup)));
     break;
    }
    case "end": {
     error="END_REJECTED";
     var d=unpack(text(read(Path.of(str(q,"path")),65536)),"end");
     String nonce=str(d,"nonce");require(UUID.fromString(nonce).toString().equals(nonce));
     closed=true;endError="CLEANUP_FAILED";remove();entries.clear();numbers.clear();pendingCleanup.clear();
     endError="RECEIPT_WRITE_FAILED";
     write(output("cleanup.asc"),bytes(seal(Map.of("kind","cleanup","nonce",nonce,"removed",true))));
     endError=null;emit(Map.of("ended",true));return false;
    }
    default: throw new IllegalArgumentException();
   }
  }catch(Exception ex){if(closed)throw ex;emit(Map.of("error",error));}
  return true;
 }
 Path deliverables;
 static String digest(String s)throws Exception{return hash(bytes(s)).toLowerCase(Locale.ROOT);}
 final class Preview {
  final Map<Path,String> originals=new LinkedHashMap<>();
  final Map<String,Long> issued=new LinkedHashMap<>();
  final String host,binding,pin;
  final Path cwd=Path.of("").toRealPath();
  final Object dirId=Files.readAttributes(cwd,BasicFileAttributes.class).fileKey();
  final Timer timer=new Timer(true);
  KeyPair signer;
  com.sun.net.httpserver.HttpServer server;
  String proof;
  String stamp(Path f)throws Exception{
   var a=Files.readAttributes(f,"unix:ino,dev,ctime,nlink,isRegularFile",LinkOption.NOFOLLOW_LINKS);
   require(Boolean.TRUE.equals(a.get("isRegularFile"))&&Integer.valueOf(1).equals(a.get("nlink")));
   return a.get("dev")+":"+a.get("ino")+":"+a.get("ctime")+":"+hash(read(f,2097152));
  }
  void track(String name)throws Exception{Path p=cwd.resolve(name);originals.put(p,stamp(p));}
  Preview(String h,String expected)throws Exception{
   host=h;
   failure="PREVIEW";require(host.matches("[a-f0-9]{32}--3000--preview[.]chatgpt[.]site"));
   failure="THREAD";String thread=System.getenv("CODEX_THREAD_ID");
   require(UUID.fromString(thread).toString().equals(thread));
   binding=digest("quilldrop-thread-v2/"+thread);
   failure="VERIFY";for(String f:List.of("Receiver.java","Protocol.txt","README.txt","invitation.json","profile.json"))track(f);
   // Reserve the fixed preview route before creating any pairing material.
   failure="PREVIEW";
   try{server=com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("0.0.0.0",3000),8);}
   catch(java.net.BindException occupied){failure="PORT";throw occupied;}
   pair(expected);
   track(tag+"pairing-reply.json");track(tag+"fingerprint.txt");
   proof=text(read(Path.of(tag+"pairing-reply.json"),65536));
   deliverables=Files.createDirectory(cwd.resolveSibling(tag+"files"),PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
   failure="RUNTIME";var gen=KeyPairGenerator.getInstance("EC");gen.initialize(new ECGenParameterSpec("secp256r1"));
   signer=gen.generateKeyPair();pin=hash(signer.getPublic().getEncoded()).toLowerCase(Locale.ROOT);
   failure="PREVIEW";server.createContext("/",this::respond);
  }
  void start(){
   server.start();
   timer.schedule(new TimerTask(){public void run(){close();}},600000);
   System.out.println("QD_CONNECT "+host+" "+pin);
  }
  synchronized void close(){
   timer.cancel();issued.clear();signer=null;proof=null;
   if(server!=null){server.stop(0);server=null;}
  }
  void cleanup(){
   close();
   try{
    require(Files.isRegularFile(output("cleanup.asc"),LinkOption.NOFOLLOW_LINKS));
    require(dirId!=null&&dirId.equals(Files.readAttributes(cwd,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS).fileKey()));
    for(var e:originals.entrySet())try{
     if(e.getValue().equals(stamp(e.getKey())))Files.delete(e.getKey());
    }catch(Exception ignored){}
    Files.delete(cwd);
   }catch(Exception e){System.err.println("Setup cleanup incomplete");}
  }
  synchronized void respond(com.sun.net.httpserver.HttpExchange x){
   boolean retiring=false;
   try{
    require(signer!=null&&"GET".equals(x.getRequestMethod()));
    String[] a=x.getRequestURI().toString().split("/",-1);
    require(a.length>=3&&a[0].isEmpty()&&a[2].matches("[a-f0-9]{64}"));
    String nonce=a[2],kind;
    long now=System.currentTimeMillis();
    Map<?,?> payload;
    if(a.length==3&&"download".equals(a[1])){
     if(issued.size()>=64)issued.remove(issued.keySet().iterator().next());
     issued.put(nonce,now+90000);kind="proof";
     payload=Map.of("id",id,"method","01-java21","ready","QD_READY_1","proof",proof,"fingerprint",sender);
    }else{
     require(a.length==4&&"accept".equals(a[1])&&issued.getOrDefault(nonce,0L)>now&&a[3].matches("[A-Za-z0-9_-]{86}"));
     var claim=new LinkedHashMap<String,String>();
     claim.put("purpose","Quilldrop preview accepted v1");claim.put("id",id);claim.put("nonce",nonce);claim.put("receiver",sender);
     verify(JWS+"."+b64(bytes(json(claim)))+"."+a[3]);
     retiring=true;kind="shutdown";payload=Map.of("kind","listener-closing","ack",digest(a[3]));
    }
    String body=json(Map.of("purpose","Quilldrop thread lab v2","audience",host,"binding",binding,"nonce",nonce,"fingerprint",pin,"issued",now,"expires",now+60000,"pairing",payload));
    var signature=Signature.getInstance("SHA256withECDSA");
    signature.initSign(signer.getPrivate());signature.update(bytes(body));
    var encoder=Base64.getEncoder();
    byte[] response=bytes(json(Map.of("body",body,"key",encoder.encodeToString(signer.getPublic().getEncoded()),"signature",encoder.encodeToString(signature.sign()))));
    var headers=x.getResponseHeaders();headers.set("Content-Type","application/json");headers.set("Cache-Control","no-store");
    headers.set("X-Content-Type-Options","nosniff");headers.set("Connection","close");
    headers.set("Content-Disposition","attachment; filename=\"Quilldrop-"+nonce+"-"+kind+".json\"");
    x.sendResponseHeaders(200,response.length);
    x.getResponseBody().write(response);
   }catch(Exception invalid){try{x.sendResponseHeaders(404,-1);}catch(IOException ignored){}}
   finally{x.close();if(retiring)close();}
  }
 }
 static String terminalState;
 static void echo(boolean on)throws Exception{
  if(on){
   if(terminalState!=null)require(new ProcessBuilder("/bin/stty",terminalState).inheritIO().start().waitFor()==0);
  }else if(System.console()!=null){
   var proc=new ProcessBuilder("/bin/stty","-g").redirectInput(ProcessBuilder.Redirect.INHERIT).start();
   String state=text(proc.getInputStream().readAllBytes()).trim();
   require(proc.waitFor()==0&&state.matches("[0-9a-fA-F:]+"));
   terminalState=state;
   require(new ProcessBuilder("/bin/stty","-echo","-icanon","min","1","time","0").inheritIO().start().waitFor()==0);
  }
 }
 public static void main(String[] args){
  var app=new Receiver();
  int status=0;
  Runtime.getRuntime().addShutdownHook(new Thread(()->{app.stop();try{echo(true);}catch(Exception ignored){}}));
  try{
   // The direct pair command is an offline test adapter. Desktop setup uses bridge.
   if(args.length>0&&(args[0].equals("check")||args[0].equals("bridge"))){
    app.failure="CODEX";
    String thread=System.getenv("CODEX_THREAD_ID");
    require(thread!=null&&UUID.fromString(thread).toString().equals(thread)&&!thread.equals(new UUID(0,0).toString()));
    app.failure="RUNTIME";
   }
   require(Runtime.version().feature()>=11&&System.getProperty("os.name").equals("Linux"));
   if(args.length==1&&args[0].equals("check")){
    Cipher.getInstance("AES/GCM/NoPadding");Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    Signature.getInstance("SHA256withECDSAinP1363Format");
    app.failure="STORAGE";Path dir=Files.createTempDirectory(storage(),"qd-check-");Files.delete(dir);
    System.out.println("QD_READY_1");return;
   }
   boolean bridge=args.length==3&&args[0].equals("bridge");
   require(bridge||(args.length==2&&args[0].equals("pair")));
   app.failure="PROCESS";echo(false);
   Preview preview=bridge?app.new Preview(args[1],args[2]):null;
   if(!bridge)app.pair(args[1]);
   app.failure="PROCESS";emit(Map.of("ready",true));
   if(bridge){app.failure="PREVIEW";preview.start();app.failure="PROCESS";}
   try{
    var reader=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8));
    for(String line;(line=reader.readLine())!=null;)if(!app.process(line)){
     if(bridge)preview.cleanup();
     break;
    }
   }finally{if(bridge)preview.close();}
  }catch(Exception e){
   if(app.endError!=null)emit(Map.of("error",app.endError));
   else System.err.println("QD_BLOCKED_1 "+app.failure);
   status=1;
  }finally{if(!app.stop())status=1;}
  if(status!=0)System.exit(status);
 }
}
