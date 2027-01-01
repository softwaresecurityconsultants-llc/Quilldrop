// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.io.*;
import java.util.*;
import java.util.jar.*;
/** Deterministic Java 11 runtime JAR, containing generated classes only. */
public final class PackReceiver {
 public static void main(String[] args)throws Exception {
  Path root=Path.of(args[0]),output=Path.of(args[1]);
  try(var out=new JarOutputStream(Files.newOutputStream(output))) {
   JarEntry manifest=new JarEntry("META-INF/MANIFEST.MF");manifest.setTimeLocal(java.time.LocalDateTime.of(1980,1,1,0,0));out.putNextEntry(manifest);out.write("Manifest-Version: 1.0\nMain-Class: Receiver\n\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));out.closeEntry();
   List<Path> classes;
   try(var walk=Files.walk(root)){classes=walk.filter(p->p.toString().endsWith(".class")).sorted().collect(java.util.stream.Collectors.toList());}
   if(classes.isEmpty())throw new IllegalArgumentException("No generated classes");
   for(Path p:classes){JarEntry entry=new JarEntry(root.relativize(p).toString().replace(File.separatorChar,'/'));entry.setTimeLocal(java.time.LocalDateTime.of(1980,1,1,0,0));out.putNextEntry(entry);Files.copy(p,out);out.closeEntry();}
  }
 }
}
