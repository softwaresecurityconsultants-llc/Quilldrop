// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.lang.reflect.*;
class ReceiverProbe {
 static final java.util.Properties mapping=new java.util.Properties();
 static String mapped(String key,String fallback){return mapping.getProperty(key,fallback);}
 static Class<?> target()throws Exception{Class<?> c=Class.forName("Receiver");try{return (Class<?>)c.getMethod("implementation").invoke(null);}catch(NoSuchMethodException e){return c;}}
 static Object call(Object o,Class<?> c,String name,Class<?>[] signature,Object... args)throws Exception{var m=c.getDeclaredMethod(mapped("method."+c.getName()+"."+name,name),signature);m.setAccessible(true);return m.invoke(o,args);}
 public static void main(String[] args)throws Exception {
  String map=System.getenv("RECEIVER_MAPPING");if(map!=null)try(var in=java.nio.file.Files.newInputStream(java.nio.file.Path.of(map))){mapping.load(in);}
  Class<?> c=target();
  if(args[0].equals("echo")) {
   if(System.console()==null)throw new AssertionError("A real PTY is required");
   call(null,c,"echo",new Class<?>[]{boolean.class},false);
   call(null,c,"echo",new Class<?>[]{boolean.class},true);
   System.out.println("ECHO_RESTORED");
  } else if(args[0].equals("exit")) {
   System.setSecurityManager(new SecurityManager(){
    @Override public void checkPermission(java.security.Permission p){}
    @Override public void checkExit(int status){throw new SecurityException("TEST_EXIT_"+status);}
   });
   try {call(null,c,"main",new Class<?>[]{String[].class},(Object)new String[0]);throw new AssertionError("main should exit");}
   catch(InvocationTargetException e){if(!(e.getCause() instanceof SecurityException))throw e;}
   finally{System.setSecurityManager(null);}
   System.out.println("EXIT_INTERCEPTED");
  } else if(args[0].equals("timer")) {
   var ctor=c.getDeclaredConstructor();ctor.setAccessible(true);Object app=ctor.newInstance();
   Class<?> preview=Class.forName(mapped("class.Receiver$Preview","Receiver$Preview"),true,c.getClassLoader());var pctor=preview.getDeclaredConstructor(c,String.class,String.class);pctor.setAccessible(true);
   Object p=pctor.newInstance(app,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa--3000--preview.chatgpt.site",args[1]);
   call(p,preview,"start",new Class<?>[0]);
   Class<?> task=Class.forName(mapped("class.Receiver$Preview$1","Receiver$Preview$1"),true,c.getClassLoader());var tctor=task.getDeclaredConstructor(preview);tctor.setAccessible(true);Object t=tctor.newInstance(p);
   call(t,task,"run",new Class<?>[0]);call(app,c,"stop",new Class<?>[0]);System.out.println("TIMER_CLOSED");
  }
 }
}
