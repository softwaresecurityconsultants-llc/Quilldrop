// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;

/** Independent sender fixture: uses the original Receiver's public-format primitives. */
class ReceiverFixture {
 static byte[] bytes(String s){return s.getBytes(java.nio.charset.StandardCharsets.UTF_8);}
 static void save(String name,byte[] b)throws Exception{Files.write(Path.of(name),b);}
 static KeyPair generate(String algorithm)throws Exception{var g=KeyPairGenerator.getInstance(algorithm);if(algorithm.equals("EC"))g.initialize(new ECGenParameterSpec("secp256r1"));else g.initialize(3072);return g.generateKeyPair();}
 static String sign(KeyPair pair,Map<String,Object> payload)throws Exception {String input=Receiver.JWS+"."+Receiver.b64(bytes(Receiver.json(payload)));var s=Signature.getInstance("SHA256withECDSAinP1363Format");s.initSign(pair.getPrivate());s.update(bytes(input));return input+"."+Receiver.b64(s.sign());}
 static Receiver sender()throws Exception {
  var invitation=Receiver.parse(Files.readString(Path.of("invitation.json")));var reply=Receiver.parse(Files.readString(Files.list(Path.of(".")).filter(p->p.getFileName().toString().endsWith("pairing-reply.json")).findFirst().orElseThrow()));
  Receiver r=new Receiver();r.id=(String)invitation.get("id");r.sender=Receiver.fingerprint((String)invitation.get("key"));r.recipient=Receiver.fingerprint((String)reply.get("key"));
  String[] own=((String)invitation.get("key")).split("\\."),other=((String)reply.get("key")).split("\\.");
  var ec=KeyFactory.getInstance("EC");var rsa=KeyFactory.getInstance("RSA");
  r.signing=new KeyPair(ec.generatePublic(new X509EncodedKeySpec(Receiver.un(own[0]))),ec.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of("sender-ec.key")))));
  r.encryption=new KeyPair(rsa.generatePublic(new X509EncodedKeySpec(Receiver.un(own[1]))),rsa.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of("sender-rsa.key")))));
  r.verifyKey=ec.generatePublic(new X509EncodedKeySpec(Receiver.un(other[0])));r.wrapKey=rsa.generatePublic(new X509EncodedKeySpec(Receiver.un(other[1])));
  return r;
 }
 public static void main(String[] args)throws Exception {
  switch(args[0]){
   case "init": {
    KeyPair ec=generate("EC"),rsa=generate("RSA");String key=Receiver.b64(ec.getPublic().getEncoded())+"."+Receiver.b64(rsa.getPublic().getEncoded());
    Map<String,Object> invite=new HashMap<>();invite.put("id",UUID.randomUUID().toString());invite.put("key",key);invite.put("format","qd2");invite.put("method","01-java21");invite.put("expires",System.currentTimeMillis()/1000+3600);
    if(args.length>2 && args[2].equals("identity")) {
     KeyPair mac=generate("EC");var point=((java.security.interfaces.ECPublicKey)mac.getPublic()).getW();byte[] raw=new byte[65];raw[0]=4;
     byte[] x=point.getAffineX().toByteArray(),y=point.getAffineY().toByteArray();System.arraycopy(x,Math.max(0,x.length-32),raw,1+Math.max(0,32-x.length),Math.min(32,x.length));System.arraycopy(y,Math.max(0,y.length-32),raw,33+Math.max(0,32-y.length),Math.min(32,y.length));
     var sig=Signature.getInstance("SHA256withECDSA");sig.initSign(mac.getPrivate());sig.update(bytes("Quilldrop Mac invitation v1\n"+invite.get("id")+"\n"+Receiver.fingerprint(key)));
     invite.put("identity",Map.of("public",Base64.getEncoder().encodeToString(raw),"signature",Base64.getEncoder().encodeToString(sig.sign())));
    }
    String signature=sign(ec,invite);invite.put("signature",signature);save("invitation.json",bytes(Receiver.json(invite)));save("profile.json",bytes(Receiver.json(Map.of("storageRoot",args[1]))));save("sender-ec.key",ec.getPrivate().getEncoded());save("sender-rsa.key",rsa.getPrivate().getEncoded());System.out.println(Receiver.fingerprint(key));break;
   }
   case "proof": {var r=sender();var reply=Receiver.parse(Files.readString(Files.list(Path.of(".")).filter(p->p.toString().endsWith("pairing-reply.json")).findFirst().orElseThrow()));System.out.println(Receiver.json(r.unpack((String)reply.get("proof"),"proof")));break;}
   case "request": {var r=sender();save("request.asc",bytes(r.seal(Map.of("kind","request","n",1,"uid",UUID.randomUUID().toString(),"body","CLI hello 😀"))));break;}
   case "batch": {
    var r=sender();byte[] key=Receiver.random(32);
    byte[] block=Receiver.gcm(javax.crypto.Cipher.ENCRYPT_MODE,key,new byte[12],bytes("abc"),null);
    byte[] header=bytes(r.seal(Map.of("kind","request","n",2,"uid",UUID.randomUUID().toString(),"bodySize",0,
      "files",List.of(Map.of("name","a.txt","size",3)),"key",Receiver.b64(key),"digests",List.of(Receiver.hash(block)))));
    try(var out=new java.io.DataOutputStream(Files.newOutputStream(Path.of("batch.asc")))){
     out.writeInt(header.length);out.write(header);out.write(block);
    }
    break;
   }
   case "end": {var r=sender();save("end.asc",bytes(r.seal(Map.of("kind","end","nonce",UUID.randomUUID().toString()))));break;}
   case "verify": {var r=sender();System.out.println(Receiver.json(r.unpack(Files.readString(Path.of(args[1])),args[2])));break;}
   case "accept": {var r=sender();var claim=new LinkedHashMap<String,Object>();claim.put("purpose","Quilldrop preview accepted v1");claim.put("id",r.id);claim.put("nonce",args[1]);claim.put("receiver",r.recipient);System.out.println(sign(r.signing,claim).split("\\.")[2]);break;}
   default:throw new IllegalArgumentException();
  }
 }
}
