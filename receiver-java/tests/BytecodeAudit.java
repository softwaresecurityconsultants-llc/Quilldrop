// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import java.nio.file.*;
import java.util.*;
class BytecodeAudit implements Opcodes {
 public static void main(String[] args)throws Exception {
  int rawStrings=0,rawCalls=0,reflective=0,superCalls=0;
  Properties map=new Properties();try(var in=Files.newInputStream(Path.of(args[1]))){map.load(in);}
  try(var paths=Files.list(Path.of(args[0]))){for(Path p:(Iterable<Path>)paths.filter(x->x.toString().endsWith(".class"))::iterator){
   ClassNode c=new ClassNode();new ClassReader(Files.readAllBytes(p)).accept(c,0);
   if(c.version!=V11)throw new AssertionError("Not Java 11 bytecode: "+p);
   for(MethodNode m:c.methods)for(AbstractInsnNode ins:m.instructions){
    boolean utility="true".equals(map.getProperty("utility."+c.name+"."+m.name));
    if(ins instanceof LdcInsnNode && ((LdcInsnNode)ins).cst instanceof String)rawStrings++;
    if(ins instanceof MethodInsnNode){MethodInsnNode call=(MethodInsnNode)ins;
     if(call.owner.startsWith("Receiver$")&&!call.owner.equals(c.name)&&call.name.startsWith("a")){reflective++;continue;}
     if(call.name.equals("<init>")&&ins.getOpcode()==INVOKESPECIAL){superCalls++;continue;}
     if(call.owner.startsWith("Receiver"))continue;
     boolean box=call.name.equals("valueOf")||call.name.endsWith("Value");
     if(!box && !utility) {System.err.println("Untransformed call: "+c.name+"."+m.name+" -> "+call.owner+"."+call.name);rawCalls++;}
    }
    if(ins instanceof InvokeDynamicInsnNode){InvokeDynamicInsnNode call=(InvokeDynamicInsnNode)ins;if(!utility&&!call.bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory"))throw new AssertionError("Unexpected invokedynamic: "+call.bsm);}
   }
  }}
  if(rawStrings!=0||rawCalls!=0)throw new AssertionError("raw strings="+rawStrings+", calls="+rawCalls);
  System.out.println("Java 11 payload verified; no plaintext LDC strings; no untransformed sensitive API calls; declared utilities are direct; reflection bootstrap calls="+reflective+"; direct utility / required super constructors="+superCalls);
 }
}
