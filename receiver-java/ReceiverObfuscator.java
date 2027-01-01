// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.*;
import javax.tools.ToolProvider;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

/** Receiver-specific bytecode transformer and import-free source packager. JDK 17+. */
public final class ReceiverObfuscator implements Opcodes {
    private String D;
    private final Map<String,String> classNames=new LinkedHashMap<>(), inverseClasses=new HashMap<>(), methodNames=new LinkedHashMap<>(), fieldNames=new LinkedHashMap<>(), sourceNames=new LinkedHashMap<>();
    private final Properties mapping=new Properties();
    private final Set<String> identifiers=new HashSet<>();
    private String opaque(){String n;do{n="a"+Integer.toUnsignedString(random.nextInt(),36);}while(!identifiers.add(n));return n;}
    private static final String CALL = "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/Object;[Ljava/lang/Object;I)Ljava/lang/Object;";
    private final Random random;
    private final boolean tamper;
    private final int levels;
    private String runtimeFile="Receiver.java";
    private boolean unicodeSource=true;
    private boolean directUtilities=true;
    private final Map<String,String> methodOrigins=new HashMap<>();
    private int bridges, calls, fields, constructors, strings, guards, concats;
    private final Set<String> local = new HashSet<>();
    private ReceiverObfuscator(long seed, boolean tamper, int levels) { random = new Random(seed); this.tamper = tamper; this.levels=levels; }
    public static void main(String[] args) throws Exception {
        if (args.length < 2) throw new IllegalArgumentException("Usage: ReceiverObfuscator input/Receiver.java output/Receiver.java [--tamper-protection|--no-tamper-protection] [--seed N] [--reflection-levels N]");
        boolean protect = true;
        int levels=1;
        String runtimeFile="Receiver.java";
        boolean unicodeSource=true;
        boolean directUtilities=true;
        long seed = new java.security.SecureRandom().nextLong();
        for (int i=2;i<args.length;i++) {
            if (args[i].equals("--tamper-protection")) protect=true;
            else if(args[i].equals("--no-tamper-protection")) protect=false;
            else if(args[i].equals("--unicode-source")) unicodeSource=true;
            else if(args[i].equals("--no-unicode-source")) unicodeSource=false;
            else if(args[i].equals("--all-reflective")) directUtilities=false;
            else if (args[i].equals("--seed")) {
                if(i+1>=args.length)throw new IllegalArgumentException("--seed requires an integer");
                seed=Long.parseLong(args[++i]);
            } else if(args[i].equals("--reflection-levels")) {
                if(i+1>=args.length)throw new IllegalArgumentException("--reflection-levels requires an integer");
                levels=Integer.parseInt(args[++i]);
                if(levels<1||levels>16)throw new IllegalArgumentException("--reflection-levels must be between 1 and 16");
            } else if(args[i].equals("--runtime-file")) {
                if(i+1>=args.length)throw new IllegalArgumentException("--runtime-file requires Receiver.java or Receiver.jar");
                runtimeFile=args[++i];
                if(!runtimeFile.equals("Receiver.java")&&!runtimeFile.equals("Receiver.jar"))throw new IllegalArgumentException("Invalid runtime filename");
            } else throw new IllegalArgumentException("Unknown option: "+args[i]);
        }
        ReceiverObfuscator tool=new ReceiverObfuscator(seed,protect,levels);tool.runtimeFile=runtimeFile;tool.unicodeSource=unicodeSource;tool.directUtilities=directUtilities;tool.run(Path.of(args[0]),Path.of(args[1]));
    }
    private void run(Path input, Path output) throws Exception {
        if (!input.getFileName().toString().equals("Receiver.java") || !output.getFileName().toString().equals("Receiver.java")) throw new IllegalArgumentException("Input and output must be named Receiver.java");
        if (input.toAbsolutePath().normalize().equals(output.toAbsolutePath().normalize()) || (Files.exists(output) && Files.isSameFile(input,output))) throw new IllegalArgumentException("Refusing to overwrite input");
        Files.createDirectories(output.toAbsolutePath().getParent());
        Path work=Files.createTempDirectory(output.toAbsolutePath().getParent(),"compile-");
        try {
            var compiler=ToolProvider.getSystemJavaCompiler();
            if (compiler==null) throw new IllegalStateException("A full JDK is required");
            if (compiler.run(null,null,null,"--release","11","-g","-d",work.toString(),input.toString())!=0) throw new IllegalArgumentException("Input compilation failed");
            List<Path> classes;
            try(var files=Files.list(work)){classes=files.filter(p->p.toString().endsWith(".class")).sorted().collect(java.util.stream.Collectors.toList());}
            for(Path p:classes)local.add(p.getFileName().toString().replace(".class",""));
            if(!local.contains("Receiver"))throw new IllegalArgumentException("Input does not define Receiver");
            for(Path p:classes){String original=p.getFileName().toString().replace(".class","");String renamed=original.equals("Receiver")?original:"Receiver$"+opaque();classNames.put(original,renamed);inverseClasses.put(renamed,original);mapping.setProperty("class."+original,renamed);}
            String ownIdentifiers="Dynamic PayloadLoader loaded names encoded checksums s type parameters fail call baseCall hop concat integrity guard protectionFailure args name caller owner desc target kind data out i j pos start count c m f p ctor t absent recipe constants values result a b high low md digest hex expected message cause bean options empty bridge method resolve bytes decoder input inflater value";
            for(String identifier:ownIdentifiers.split(" "))sourceNames.put(identifier,opaque());
            for(int level=1;level<16;level++)sourceNames.put("Hop"+level,opaque());
            D="Receiver$"+sourceNames.get("Dynamic");
            mapping.setProperty("bootstrap.class.Dynamic",D);
            mapping.setProperty("bootstrap.method.call",sourceNames.get("call"));
            for(Path p:classes){ClassNode c=new ClassNode();new ClassReader(Files.readAllBytes(p)).accept(c,0);for(FieldNode f:c.fields){String key=c.name+"."+f.name;fieldNames.put(key,opaque());mapping.setProperty("field."+classNames.get(c.name)+"."+f.name,fieldNames.get(key));}for(MethodNode m:c.methods){if(!m.name.startsWith("<")&&(m.access&ACC_PUBLIC)==0){String key=c.name+"."+m.name;methodNames.computeIfAbsent(key,k->m.name.startsWith("lambda$")?"lambda$"+opaque():opaque());mapping.setProperty("method."+classNames.get(c.name)+"."+m.name,methodNames.get(key));}}}
            for(Path p:classes){ClassNode c=new ClassNode();new ClassReader(Files.readAllBytes(p)).accept(c,0);for(MethodNode m:c.methods){String renamed=methodNames.getOrDefault(c.name+"."+m.name,m.name);methodOrigins.put(classNames.get(c.name)+"."+renamed,m.name);if(isUtility(classNames.get(c.name),renamed))mapping.setProperty("utility."+classNames.get(c.name)+"."+renamed,"true");}}
            Remapper rename=new Remapper(){
                @Override public String map(String name){return classNames.getOrDefault(name,name);}
                @Override public String mapFieldName(String owner,String name,String descriptor){return fieldNames.getOrDefault(owner+"."+name,name);}
                @Override public String mapMethodName(String owner,String name,String descriptor){return methodNames.getOrDefault(owner+"."+name,name);}
            };
            local.clear();local.addAll(classNames.values());
            List<String> names=new ArrayList<>(),data=new ArrayList<>(),hashes=new ArrayList<>();
            Path payload=output.toAbsolutePath().getParent().resolve("payload");Files.createDirectories(payload);
            try(var old=Files.list(payload)){for(Path p:old.filter(x->x.getFileName().toString().startsWith("Receiver")&&x.toString().endsWith(".class")).collect(java.util.stream.Collectors.toList()))Files.delete(p);}
            try(var loader=new java.net.URLClassLoader(new java.net.URL[]{work.toUri().toURL()},getClass().getClassLoader())) {
                for(Path p:classes){ClassWriter renamedWriter=new ClassWriter(0);new ClassReader(Files.readAllBytes(p)).accept(new ClassRemapper(renamedWriter,rename),0);byte[] bytes=transform(renamedWriter.toByteArray(),loader);String className=classNames.get(p.getFileName().toString().replace(".class",""));Files.write(payload.resolve(className+".class"),bytes);names.add(className);var packed=new java.io.ByteArrayOutputStream(); try(var zip=new java.util.zip.DeflaterOutputStream(packed)){zip.write(bytes);} byte[] hidden=packed.toByteArray();for(int z=0;z<hidden.length;z++)hidden[z]^=(byte)167;data.add(Base64.getEncoder().encodeToString(hidden));hashes.add(hex(MessageDigest.getInstance("SHA-256").digest(bytes)));}
            }
            String dispatch="return baseCall(caller,owner,name,desc,target,args,kind);";
            StringBuilder layerSource=new StringBuilder();
            if(levels>1) {
                dispatch="return hop(\"Receiver$"+sourceNames.get("Hop1")+"\",\""+sourceNames.get("call")+"\",caller,owner,name,desc,target,args,kind);";
                for(int level=1;level<levels;level++) {
                    String next=level==levels-1?D:"Receiver$"+sourceNames.get("Hop"+(level+1));
                    String method=sourceNames.get(level==levels-1?"baseCall":"call");
                    layerSource.append("public static final class Hop").append(level).append(" { public static Object call(Class<?> caller,String owner,String name,String desc,Object target,Object[] args,int kind) { return Dynamic.hop(\"").append(next).append("\",\"").append(method).append("\",caller,owner,name,desc,target,args,kind); } }\n");
                }
            }
            String source=TEMPLATE.replace("@@DISPATCH@@",dispatch).replace("@@LAYERS@@",layerSource.toString()).replace("@@NAMES@@",array(names)).replace("@@HASHES@@",array(hashes)).replace("@@TAMPER@@",Boolean.toString(tamper));
            // All Java string literals in the launcher, including payload and bootstrap names, are masked.
            Pattern literals=Pattern.compile("\"(?:[^\"\\\\]|\\\\.)*\"");
            Matcher m=literals.matcher(source);StringBuilder out=new StringBuilder();
            while(m.find()) {
                String value=unescape(m.group().substring(1,m.group().length()-1));
                String replacement;
                if(value.length()>500){List<String> chunks=new ArrayList<>();for(int i=0;i<value.length();i+=500)chunks.add(mask(value.substring(i,Math.min(i+500,value.length()))));replacement="("+String.join(" + ",chunks)+")";}
                else replacement=mask(value);
                m.appendReplacement(out,Matcher.quoteReplacement(replacement));
            }
            m.appendTail(out);
            String emitted=renameSource(out.toString()).replace("@@DATA@@",payloadArray(data)).replace("@@SUPPRESS@@",compilerSuppression());
            if(unicodeSource)emitted=unicodeCode(emitted);
            Files.writeString(output,emitted,StandardCharsets.UTF_8);
            try(var mapOut=Files.newOutputStream(output.toAbsolutePath().getParent().resolve("mapping.properties"))){mapping.store(mapOut,"Private test/debug map; do not deploy with Receiver");}
            String report="reflection levels="+levels+", method calls="+calls+", constructors="+constructors+", external fields="+fields+", masked strings="+strings+", string concatenations="+concats+", protection points="+guards+", bridge methods="+bridges+"\n";
            Files.writeString(output.toAbsolutePath().getParent().resolve("transformation.txt"),report);
            System.out.print(report);
        } finally {try(var tree=Files.walk(work)){for(Path p:tree.sorted(Comparator.reverseOrder()).collect(java.util.stream.Collectors.toList()))Files.delete(p);}}
    }
    private static String unicodeCode(String source) {
        StringBuilder out=new StringBuilder(source.length()+100000);char quote=0;
        final char[] digits="0123456789abcdef".toCharArray();
        for(int i=0;i<source.length();i++) {
            char c=source.charAt(i);
            if(quote!=0){out.append(c);if(c==92&&i+1<source.length()){out.append(source.charAt(++i));continue;}if(c==quote)quote=0;continue;}
            if(c==34||c==39){quote=c;out.append(c);continue;}
            if(Character.isWhitespace(c)){out.append(c);continue;}
            out.append((char)92).append('u').append(digits[c>>>12]).append(digits[(c>>>8)&15]).append(digits[(c>>>4)&15]).append(digits[c&15]);
        }
        return out.toString();
    }
    private static String compilerSuppression(){
        StringBuilder out=new StringBuilder("@SuppressWarnings(\"");
        for(char c:"unchecked".toCharArray())out.append((char)92).append('u').append(String.format(java.util.Locale.ROOT,"%04x",(int)c));
        return out.append("\")").toString();
    }
    private String renameSource(String source) {
        Pattern tokens=Pattern.compile("\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'|//[^\\r\\n]*|/\\*[\\s\\S]*?\\*/|[A-Za-z_$][A-Za-z0-9_$]*");
        Matcher m=tokens.matcher(source);StringBuffer out=new StringBuffer();
        while(m.find()){String token=m.group();m.appendReplacement(out,Matcher.quoteReplacement(sourceNames.getOrDefault(token,token)));}m.appendTail(out);return out.toString();
    }
    private static String hex(byte[] bytes) {StringBuilder out=new StringBuilder();for(byte b:bytes)out.append(String.format(java.util.Locale.ROOT,"%02x",b & 255));return out.toString();}
    private String payloadArray(List<String> data) {
        List<String> expressions=new ArrayList<>();
        for(String value:data){List<String> chunks=new ArrayList<>();for(int i=0;i<value.length();i+=12000)chunks.add("\""+value.substring(i,Math.min(i+12000,value.length()))+"\"");expressions.add("String.join("+sourceNames.get("Dynamic")+"."+sourceNames.get("s")+"(new int[]{}),new String[]{"+String.join(",",chunks)+"})");}
        return "new String[]{"+String.join(",",expressions)+"}";
    }
    private static String unescape(String s) {return s.replace("\\\"","\"").replace("\\\\","\\");}
    private static String array(List<String> values) {return "new String[]{"+String.join(",",values.stream().map(x->"\""+x+"\"").collect(java.util.stream.Collectors.toList()))+"}";}
    private String mask(String text) {
        StringJoiner j=new StringJoiner(",","Dynamic.s(new int[]{","})");
        for(int i=0;i<text.length();i++){int shift=1+random.nextInt(16),noise=random.nextInt();int value=(noise&~(0xffff<<shift))|(text.charAt(i)<<shift);j.add(Integer.toString(value));j.add(Integer.toString(shift));}
        return j.toString();
    }
    private void pushString(InsnList out,String text) {
        strings++;push(out,text.length()*2);out.add(new IntInsnNode(NEWARRAY,T_INT));
        for(int i=0;i<text.length();i++) {
            int shift=1+random.nextInt(16),noise=random.nextInt(),value=(noise&~(0xffff<<shift))|(text.charAt(i)<<shift);
            out.add(new InsnNode(DUP));push(out,2*i);push(out,value);out.add(new InsnNode(IASTORE));
            out.add(new InsnNode(DUP));push(out,2*i+1);push(out,shift);out.add(new InsnNode(IASTORE));
        }
        out.add(new MethodInsnNode(INVOKESTATIC,D,"s","([I)Ljava/lang/String;",false));
    }
    private String bridgeName(){bridges++;return opaque();}
    private static void push(InsnList out,int n){out.add(new LdcInsnNode(n));}
    private boolean isUtility(String owner,String name){
        if(!directUtilities)return false;
        String original=inverseClasses.getOrDefault(owner,owner),method=methodOrigins.getOrDefault(owner+"."+name,name);
        if(original.equals("Receiver$Parser"))return true;
        if(!original.equals("Receiver"))return false;
        return Arrays.asList("require","bytes","text","safe","parse","str","num","json","b64","un","hash","digest").contains(method)||method.startsWith("lambda$json$")||method.startsWith("lambda$safe$");
    }
    private byte[] transform(byte[] original,ClassLoader loader) {
        ClassNode c=new ClassNode();new ClassReader(original).accept(c,0);
        List<MethodNode> extra=new ArrayList<>();
        for(MethodNode m:c.methods) {
            boolean utility=isUtility(c.name,m.name);
            Deque<TypeInsnNode> allocations=new ArrayDeque<>();
            for(AbstractInsnNode ins:m.instructions.toArray()) {
                if(utility){if(ins instanceof LdcInsnNode&&((LdcInsnNode)ins).cst instanceof String){InsnList code=new InsnList();pushString(code,(String)((LdcInsnNode)ins).cst);m.instructions.insertBefore(ins,code);m.instructions.remove(ins);}continue;}
                if(ins instanceof TypeInsnNode && ins.getOpcode()==NEW){allocations.push((TypeInsnNode)ins);continue;}
                if(ins instanceof LdcInsnNode && ((LdcInsnNode)ins).cst instanceof String){String text=(String)((LdcInsnNode)ins).cst;if(text.equals("Receiver.java"))text=runtimeFile;InsnList code=new InsnList();pushString(code,text);m.instructions.insertBefore(ins,code);m.instructions.remove(ins);continue;}
                if(ins instanceof LdcInsnNode && ((LdcInsnNode)ins).cst instanceof Type && ((Type)((LdcInsnNode)ins).cst).getSort()!=Type.METHOD) {Type t=(Type)((LdcInsnNode)ins).cst;
                    InsnList code=new InsnList();pushString(code,t.getSort()==Type.OBJECT?t.getInternalName():t.getDescriptor());code.add(new LdcInsnNode(Type.getObjectType(c.name)));code.add(new MethodInsnNode(INVOKESTATIC,D,"type","(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Class;",false));m.instructions.insertBefore(ins,code);m.instructions.remove(ins);continue;
                }
                if(ins instanceof InvokeDynamicInsnNode && ((InvokeDynamicInsnNode)ins).bsm.getOwner().equals("java/lang/invoke/StringConcatFactory")) {InvokeDynamicInsnNode indy=(InvokeDynamicInsnNode)ins;
                    String recipe;Object[] constants;
                    if(indy.bsm.getName().equals("makeConcatWithConstants")){recipe=(String)indy.bsmArgs[0];constants=Arrays.copyOfRange(indy.bsmArgs,1,indy.bsmArgs.length);}else{recipe="\1".repeat(Type.getArgumentTypes(indy.desc).length);constants=new Object[0];}
                    MethodNode bridge=new MethodNode(ACC_PRIVATE|ACC_STATIC|ACC_SYNTHETIC,bridgeName(),indy.desc,null,null);InsnList b=bridge.instructions;
                    pushString(b,recipe);push(b,constants.length);b.add(new TypeInsnNode(ANEWARRAY,"java/lang/Object"));
                    for(int i=0;i<constants.length;i++){if(!(constants[i] instanceof String))throw new IllegalArgumentException("Unsupported concat constant");b.add(new InsnNode(DUP));push(b,i);pushString(b,(String)constants[i]);b.add(new InsnNode(AASTORE));}
                    arguments(b,Type.getArgumentTypes(indy.desc),0);b.add(new MethodInsnNode(INVOKESTATIC,D,"concat","(Ljava/lang/String;[Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",false));result(b,Type.getReturnType(indy.desc));extra.add(bridge);m.instructions.set(ins,new MethodInsnNode(INVOKESTATIC,c.name,bridge.name,bridge.desc,false));concats++;continue;
                }
                if(ins instanceof MethodInsnNode) {MethodInsnNode method=(MethodInsnNode)ins;
                    boolean ctor=method.name.equals("<init>");
                    if(ctor) {
                        if(allocations.isEmpty() || !allocations.peek().desc.equals(method.owner)) {
                            // JVM-required invokespecial super()/this() initialization cannot be reflective.
                            if(!method.owner.equals(c.superName)&&!method.owner.equals(c.name))throw new IllegalArgumentException("Unsupported allocation pattern in "+c.name+"."+m.name);
                            continue;
                        }
                        TypeInsnNode allocation=allocations.pop();AbstractInsnNode dup=allocation.getNext();
                        if(dup==null||dup.getOpcode()!=DUP)throw new IllegalArgumentException("Unsupported NEW pattern");
                        m.instructions.remove(dup);m.instructions.remove(allocation);
                    } else if(method.getOpcode()==INVOKESPECIAL) throw new IllegalArgumentException("Non-constructor super call is unsupported");
                    Type[] args=Type.getArgumentTypes(method.desc);
                    Type returnType=ctor?Type.getObjectType(method.owner):Type.getReturnType(method.desc);
                    boolean receiver=!ctor&&method.getOpcode()!=INVOKESTATIC;
                    Type[] params=receiver?prepend(Type.getObjectType(method.owner),args):args;
                    String descriptor=Type.getMethodDescriptor(returnType,params);
                    MethodNode bridge=bridge(c.name,method.owner,method.name,method.desc,descriptor,receiver,ctor?1:0,returnType);
                    extra.add(bridge);m.instructions.set(ins,new MethodInsnNode(INVOKESTATIC,c.name,bridge.name,descriptor,false));
                    if(ctor)constructors++;else calls++;
                } else if(ins instanceof FieldInsnNode && !local.contains(((FieldInsnNode)ins).owner)) {FieldInsnNode field=(FieldInsnNode)ins;
                    boolean get=field.getOpcode()==GETFIELD||field.getOpcode()==GETSTATIC;
                    boolean receiver=field.getOpcode()==GETFIELD||field.getOpcode()==PUTFIELD;
                    Type value=Type.getType(field.desc);Type[] args=get?new Type[0]:new Type[]{value};
                    if(receiver)args=prepend(Type.getObjectType(field.owner),args);
                    Type result=get?value:Type.VOID_TYPE;String desc=Type.getMethodDescriptor(result,args);
                    MethodNode bridge=bridge(c.name,field.owner,field.name,field.desc,desc,receiver,get?2:3,result);
                    extra.add(bridge);m.instructions.set(ins,new MethodInsnNode(INVOKESTATIC,c.name,bridge.name,desc,false));fields++;
                }
            }
            if(!allocations.isEmpty())throw new IllegalArgumentException("Unmatched NEW");
            if(tamper&&!utility&&!m.name.equals("<init>")&&!m.name.equals("<clinit>")&&m.instructions.size()>0&&(m.name.equals("main")||random.nextInt(3)==0)){m.instructions.insert(new MethodInsnNode(INVOKESTATIC,D,"guard","()V",false));guards++;}
        }
        c.methods.addAll(extra);
        for(MethodNode method:c.methods){method.localVariables=null;method.parameters=null;for(AbstractInsnNode ins:method.instructions){if(ins instanceof MethodInsnNode){MethodInsnNode call=(MethodInsnNode)ins;if(call.owner.equals(D))call.name=sourceNames.getOrDefault(call.name,call.name);}}}
        ClassWriter writer=new ClassWriter(ClassWriter.COMPUTE_FRAMES|ClassWriter.COMPUTE_MAXS){
            @Override protected String getCommonSuperClass(String a,String b){try{Class<?> x=Class.forName(inverseClasses.getOrDefault(a,a).replace('/','.'),false,loader),y=Class.forName(inverseClasses.getOrDefault(b,b).replace('/','.'),false,loader);if(x.isAssignableFrom(y))return a;if(y.isAssignableFrom(x))return b;if(x.isInterface()||y.isInterface())return "java/lang/Object";do{x=x.getSuperclass();}while(!x.isAssignableFrom(y));String originalName=x.getName().replace('.','/');return classNames.getOrDefault(originalName,originalName);}catch(Exception e){throw new IllegalArgumentException("Cannot resolve hierarchy",e);}}
        };c.accept(writer);return writer.toByteArray();
    }
    private MethodNode bridge(String caller,String owner,String name,String targetDesc,String desc,boolean receiver,int kind,Type returnType) {
        MethodNode m=new MethodNode(ACC_STATIC|ACC_PRIVATE|ACC_SYNTHETIC,bridgeName(),desc,null,null);InsnList b=m.instructions;
        b.add(new LdcInsnNode(Type.getObjectType(caller)));pushString(b,owner);pushString(b,name);pushString(b,targetDesc);
        if(receiver)b.add(new VarInsnNode(ALOAD,0));else b.add(new InsnNode(ACONST_NULL));
        Type[] params=Type.getArgumentTypes(desc);Type[] args=receiver?Arrays.copyOfRange(params,1,params.length):params;
        arguments(b,args,receiver?1:0);push(b,kind);b.add(new MethodInsnNode(INVOKESTATIC,D,"call",CALL,false));result(b,returnType);return m;
    }
    private static Type[] prepend(Type x,Type[] a){Type[] b=new Type[a.length+1];b[0]=x;System.arraycopy(a,0,b,1,a.length);return b;}
    private static final String[] BOX={null,"java/lang/Boolean","java/lang/Character","java/lang/Byte","java/lang/Short","java/lang/Integer","java/lang/Float","java/lang/Long","java/lang/Double"};
    private static void arguments(InsnList b,Type[] args,int offset) {
        push(b,args.length);b.add(new TypeInsnNode(ANEWARRAY,"java/lang/Object"));
        for(int i=0;i<args.length;i++){Type t=args[i];b.add(new InsnNode(DUP));push(b,i);b.add(new VarInsnNode(t.getOpcode(ILOAD),offset));offset+=t.getSize();if(t.getSort()>=Type.BOOLEAN&&t.getSort()<=Type.DOUBLE)b.add(new MethodInsnNode(INVOKESTATIC,BOX[t.getSort()],"valueOf","("+t.getDescriptor()+")L"+BOX[t.getSort()]+";",false));b.add(new InsnNode(AASTORE));}
    }
    private static void result(InsnList b,Type t) {
        if(t.getSort()==Type.VOID){b.add(new InsnNode(POP));b.add(new InsnNode(RETURN));return;}
        if(t.getSort()>=Type.BOOLEAN&&t.getSort()<=Type.DOUBLE){String box=BOX[t.getSort()];b.add(new TypeInsnNode(CHECKCAST,box));b.add(new MethodInsnNode(INVOKEVIRTUAL,box,t.getClassName()+"Value","()"+t.getDescriptor(),false));}
        else b.add(new TypeInsnNode(CHECKCAST,t.getInternalName()));
        b.add(new InsnNode(t.getOpcode(IRETURN)));
    }
    private static final String TEMPLATE =
        "public class Receiver {\n" +
        "    private static volatile Class<?> loaded;\n" +
        "    public static synchronized Class<?> implementation() throws Exception {\n" +
        "        if (loaded == null) loaded = new PayloadLoader().loadClass(\"Receiver\");\n" +
        "        return loaded;\n" +
        "    }\n" +
        "    public static void main(String[] args) throws Throwable {\n" +
        "        try {\n" +
        "            var m = implementation().getDeclaredMethod(\"main\", String[].class);\n" +
        "            m.setAccessible(true);\n" +
        "            m.invoke(null, (Object) args);\n" +
        "        } catch (Throwable t) {\n" +
        "            if (t.getClass().getName().equals(\"java.lang.reflect.InvocationTargetException\")) throw t.getCause();\n" +
        "            throw t;\n" +
        "        }\n" +
        "    }\n" +
        "    private static final class PayloadLoader extends ClassLoader {\n" +
        "        private final String[] names = @@NAMES@@;\n" +
        "        private final String[] encoded = @@DATA@@;\n" +
        "        private final String[] checksums = @@HASHES@@;\n" +
        "        PayloadLoader() { super(Receiver.class.getClassLoader()); }\n" +
        "        @Override protected synchronized Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {\n" +
        "            for (int i = 0; i < names.length; i++) if (names[i].equals(name)) {\n" +
        "                Class<?> c = findLoadedClass(name);\n" +
        "                if (c == null) {\n" +
        "                    try {\n" +
        "                        var decoder = Class.forName(\"java.util.Base64\").getMethod(\"getDecoder\").invoke(null);\n" +
        "                        byte[] bytes = (byte[]) Class.forName(\"java.util.Base64$Decoder\").getMethod(\"decode\", String.class).invoke(decoder, encoded[i]);\n" +
        "                        for (int j=0;j<bytes.length;j++) bytes[j]^=(byte)167;\n" +
        "                        var input = Class.forName(\"java.io.ByteArrayInputStream\").getConstructor(byte[].class).newInstance((Object)bytes);\n" +
        "                        var inflater = Class.forName(\"java.util.zip.InflaterInputStream\").getConstructor(Class.forName(\"java.io.InputStream\")).newInstance(input);\n" +
        "                        bytes = (byte[])Class.forName(\"java.io.InputStream\").getMethod(\"readAllBytes\").invoke(inflater);\n" +
        "                        Class.forName(\"java.io.InputStream\").getMethod(\"close\").invoke(inflater);\n" +
        "                        if (@@TAMPER@@) Dynamic.integrity(bytes, checksums[i]);\n" +
        "                        c = defineClass(name, bytes, 0, bytes.length);\n" +
        "                    } catch (Throwable t) { throw new ClassNotFoundException(name, t); }\n" +
        "                }\n" +
        "                if (resolve) resolveClass(c);\n" +
        "                return c;\n" +
        "            }\n" +
        "            return super.loadClass(name, resolve);\n" +
        "        }\n" +
        "    }\n" +
        "    public static final class Dynamic {\n" +
        "        public static String s(int[] data) {\n" +
        "            char[] out = new char[data.length / 2];\n" +
        "            for (int i = 0; i < out.length; i++) out[i] = (char) (data[2*i] >>> data[2*i+1]);\n" +
        "            return new String(out);\n" +
        "        }\n" +
        "        public static Class<?> type(String name, Class<?> caller) throws Exception {\n" +
        "            if (name.equals(\"V\")) return Void.TYPE;\n" +
        "            if (name.equals(\"Z\")) return Boolean.TYPE;\n" +
        "            if (name.equals(\"B\")) return Byte.TYPE;\n" +
        "            if (name.equals(\"C\")) return Character.TYPE;\n" +
        "            if (name.equals(\"S\")) return Short.TYPE;\n" +
        "            if (name.equals(\"I\")) return Integer.TYPE;\n" +
        "            if (name.equals(\"J\")) return Long.TYPE;\n" +
        "            if (name.equals(\"F\")) return Float.TYPE;\n" +
        "            if (name.equals(\"D\")) return Double.TYPE;\n" +
        "            return Class.forName(name.replace('/', '.'), false, caller.getClassLoader());\n" +
        "        }\n" +
        "        private static Class<?>[] parameters(String descriptor, Class<?> caller) throws Exception {\n" +
        "            int count = 0;\n" +
        "            for (int i = 1; descriptor.charAt(i) != ')'; count++) {\n" +
        "                while (descriptor.charAt(i) == '[') i++;\n" +
        "                if (descriptor.charAt(i++) == 'L') { while (descriptor.charAt(i++) != ';') {} }\n" +
        "            }\n" +
        "            Class<?>[] out = new Class<?>[count];\n" +
        "            int pos = 1;\n" +
        "            for (int i = 0; i < count; i++) {\n" +
        "                int start = pos;\n" +
        "                while (descriptor.charAt(pos) == '[') pos++;\n" +
        "                if (descriptor.charAt(pos++) == 'L') { while (descriptor.charAt(pos++) != ';') {} }\n" +
        "                String name = descriptor.substring(start, pos);\n" +
        "                if (name.charAt(0) == 'L') name = name.substring(1, name.length()-1);\n" +
        "                out[i] = type(name, caller);\n" +
        "            }\n" +
        "            return out;\n" +
        "        }\n" +
        "        @@SUPPRESS@@\n" +
        "        private static <T extends Throwable> Object fail(Throwable t) throws T { throw (T)t; }\n" +
        "        public static Object call(Class<?> caller, String owner, String name, String desc, Object target, Object[] args, int kind) {\n" +
        "            @@DISPATCH@@\n" +
        "        }\n" +
        "        private static Object hop(String bridge, String method, Class<?> caller, String owner, String name, String desc, Object target, Object[] args, int kind) {\n" +
        "            try {\n" +
        "                var c = Class.forName(bridge, false, Dynamic.class.getClassLoader());\n" +
        "                var m = c.getDeclaredMethod(method, Class.class, String.class, String.class, String.class, Object.class, Object[].class, int.class);\n" +
        "                return m.invoke(null, caller, owner, name, desc, target, args, kind);\n" +
        "            } catch (Throwable t) {\n" +
        "                if (t.getClass().getName().equals(\"java.lang.reflect.InvocationTargetException\")) t=t.getCause();\n" +
        "                return Dynamic.<RuntimeException>fail(t);\n" +
        "            }\n" +
        "        }\n" +
        "        public static Object baseCall(Class<?> caller, String owner, String name, String desc, Object target, Object[] args, int kind) {\n" +
        "            try {\n" +
        "                Class<?> c = type(owner, caller);\n" +
        "                if (kind == 2 || kind == 3) {\n" +
        "                    var f = c.getField(name);\n" +
        "                    if (kind == 2) return f.get(target);\n" +
        "                    f.set(target, args[0]); return null;\n" +
        "                }\n" +
        "                Class<?>[] p = parameters(desc, caller);\n" +
        "                if (kind == 1) {\n" +
        "                    var ctor = c.getDeclaredConstructor(p);\n" +
        "                    ctor.trySetAccessible();\n" +
        "                    return ctor.newInstance(args);\n" +
        "                }\n" +
        "                try {\n" +
        "                    var m = c.getMethod(name, p);\n" +
        "                    m.trySetAccessible();\n" +
        "                    return m.invoke(target, args);\n" +
        "                } catch (NoSuchMethodException absent) {\n" +
        "                    var m = c.getDeclaredMethod(name, p);\n" +
        "                    m.setAccessible(true);\n" +
        "                    return m.invoke(target, args);\n" +
        "                }\n" +
        "            } catch (Throwable t) {\n" +
        "                // InvocationTargetException is deliberately unwrapped: Receiver catches concrete exceptions.\n" +
        "                if (t.getClass().getName().equals(\"java.lang.reflect.InvocationTargetException\")) t = t.getCause();\n" +
        "                return Dynamic.<RuntimeException>fail(t);\n" +
        "            }\n" +
        "        }\n" +
        "        public static Object concat(String recipe, Object[] constants, Object[] values) {\n" +
        "            String result = \"\";\n" +
        "            int a = 0, b = 0;\n" +
        "            for (int i = 0; i < recipe.length(); i++) {\n" +
        "                char c = recipe.charAt(i);\n" +
        "                result += c == 1 ? String.valueOf(values[a++]) : c == 2 ? String.valueOf(constants[b++]) : String.valueOf(c);\n" +
        "            }\n" +
        "            return result;\n" +
        "        }\n" +
        "        private static RuntimeException protectionFailure(String message, Throwable cause) {\n" +
        "            return (RuntimeException) call(Dynamic.class, \"java/lang/SecurityException\", \"<init>\", \"(Ljava/lang/String;Ljava/lang/Throwable;)V\", null, new Object[]{message, cause}, 1);\n" +
        "        }\n" +
        "        public static void integrity(byte[] data, String expected) {\n" +
        "            Object md = call(Dynamic.class, \"java/security/MessageDigest\", \"getInstance\", \"(Ljava/lang/String;)Ljava/security/MessageDigest;\", null, new Object[]{\"SHA-256\"}, 0);\n" +
        "            byte[] digest = (byte[]) call(Dynamic.class, \"java/security/MessageDigest\", \"digest\", \"([B)[B\", md, new Object[]{data}, 0);\n" +
        "            char[] hex = (char[]) call(Dynamic.class, \"java/lang/String\", \"toCharArray\", \"()[C\", expected, new Object[0], 0);\n" +
        "            if (hex.length != digest.length * 2) throw protectionFailure(\"Payload integrity check failed\", null);\n" +
        "            for (int i=0;i<digest.length;i++) {\n" +
        "                int high=hex[i*2] <= '9' ? hex[i*2]-'0' : hex[i*2]-'a'+10;\n" +
        "                int low=hex[i*2+1] <= '9' ? hex[i*2+1]-'0' : hex[i*2+1]-'a'+10;\n" +
        "                if ((byte)((high<<4)|low)!=digest[i]) throw protectionFailure(\"Payload integrity check failed\", null);\n" +
        "            }\n" +
        "        }\n" +
        "        public static void guard() {\n" +
        "            if (!@@TAMPER@@) return;\n" +
        "            try {\n" +
        "                Object bean = call(Dynamic.class, \"java/lang/management/ManagementFactory\", \"getRuntimeMXBean\", \"()Ljava/lang/management/RuntimeMXBean;\", null, new Object[0], 0);\n" +
        "                Object options = call(Dynamic.class, \"java/lang/management/RuntimeMXBean\", \"getInputArguments\", \"()Ljava/util/List;\", bean, new Object[0], 0);\n" +
        "                boolean empty = (Boolean) call(Dynamic.class, \"java/util/List\", \"isEmpty\", \"()Z\", options, new Object[0], 0);\n" +
        "                if (!empty) throw protectionFailure(\"JVM options are prohibited when tamper protection is enabled\", null);\n" +
        "            } catch (RuntimeException e) { throw e; }\n" +
        "            catch (Throwable t) { throw protectionFailure(\"Protection check failed\", t); }\n" +
        "        }\n" +
        "    }\n" +
        "    @@LAYERS@@\n" +
        "}\n";
}
