// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.io.*;
import java.util.*;
import java.util.zip.*;
/** Package the Java build tool and its pinned ASM dependencies; no scripting runtime required. */
public final class PackageTool {
 public static void main(String[] args)throws Exception {
  Path root=Path.of(args.length==0?".":args[0]);Files.createDirectories(root.resolve("dist"));Set<String> seen=new HashSet<>();
  try(var out=new ZipOutputStream(Files.newOutputStream(root.resolve("dist/ReceiverObfuscator.jar")))) {
   put(out,seen,"META-INF/MANIFEST.MF","Manifest-Version: 1.0\nMain-Class: ReceiverObfuscator\n\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
   put(out,seen,"META-INF/licenses/ASM-BSD-3.txt",Files.readAllBytes(root.resolve("licenses/ASM-BSD-3.txt")));
   try(var paths=Files.walk(root.resolve("build/tool"))){for(Path p:paths.filter(x->x.toString().endsWith(".class")).sorted().collect(java.util.stream.Collectors.toList()))put(out,seen,root.resolve("build/tool").relativize(p).toString().replace(File.separatorChar,'/'),Files.readAllBytes(p));}
   for(String name:new String[]{"asm.jar","asm-tree.jar","asm-commons.jar"})try(var zip=new ZipFile(root.resolve("lib").resolve(name).toFile())) {
    var entries=zip.entries();while(entries.hasMoreElements()){var entry=entries.nextElement();String n=entry.getName(),u=n.toUpperCase(Locale.ROOT);if(entry.isDirectory()||n.endsWith("module-info.class")||u.endsWith("MANIFEST.MF")||u.endsWith(".SF")||u.endsWith(".RSA")||u.endsWith(".DSA")||seen.contains(n))continue;try(var in=zip.getInputStream(entry)){put(out,seen,n,in.readAllBytes());}}
   }
  }
 }
 static void put(ZipOutputStream out,Set<String> seen,String name,byte[] data)throws Exception{if(!seen.add(name))return;ZipEntry entry=new ZipEntry(name);entry.setTimeLocal(java.time.LocalDateTime.of(1980,1,1,0,0));out.putNextEntry(entry);out.write(data);out.closeEntry();}
}
