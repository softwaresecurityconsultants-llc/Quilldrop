// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.*;
import java.nio.file.*;
import java.security.cert.CertificateFactory;
import javax.imageio.ImageIO;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;

// Only the three shapes in the Quilldrop icon are supported.
class DesktopAssets {
    static int num(Element shape, String attr) {
        return Integer.parseInt(shape.getAttribute(attr));
    }
    static void write(Path path, byte[] bytes) throws Exception {
        if (Files.isSymbolicLink(path)) throw new IllegalArgumentException(path.toString());
        if (!Files.exists(path) || !java.util.Arrays.equals(Files.readAllBytes(path), bytes))
            Files.write(path, bytes);
    }
    public static void main(String[] args) throws Exception {
        var base = Path.of("crates/desktop/icons");
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var shapes = factory.newDocumentBuilder().parse(base.resolve("icon.svg").toFile())
            .getDocumentElement().getChildNodes();
        var image = new BufferedImage(128, 128, BufferedImage.TYPE_INT_ARGB);
        var g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        for (int i=0; i<shapes.getLength(); i++) {
            if (!(shapes.item(i) instanceof Element)) continue;
            var s = (Element)shapes.item(i);
            g.setColor(Color.decode(s.getAttribute(s.hasAttribute("stroke") ? "stroke" : "fill")));
            switch (s.getTagName()) {
                case "rect":
                    int d = num(s,"rx") * 2;
                    g.fillRoundRect(num(s,"x"),num(s,"y"),num(s,"width"),num(s,"height"),d,d);
                    break;
                case "circle":
                    int r = num(s,"r");
                    g.fillOval(num(s,"cx")-r,num(s,"cy")-r,r*2,r*2);
                    break;
                case "polyline":
                    var line = new Polygon();
                    for (var point : s.getAttribute("points").split(" ")) {
                        var xy = point.split(",");
                        line.addPoint(Integer.parseInt(xy[0]),Integer.parseInt(xy[1]));
                    }
                    g.setStroke(new BasicStroke(num(s,"stroke-width"), BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND));
                    g.drawPolyline(line.xpoints,line.ypoints,line.npoints);
                    break;
                default: throw new IllegalArgumentException(s.getTagName());
            }
        }
        g.dispose();
        var out = new ByteArrayOutputStream();
        ImageIO.write(image,"png",out);
        var png = out.toByteArray();
        write(base.resolve("icon.png"),png);
        var ico = ByteBuffer.allocate(22+png.length).order(ByteOrder.LITTLE_ENDIAN);
        ico.putShort((short)0).putShort((short)1).putShort((short)1).putInt(0x8080)
            .putShort((short)1).putShort((short)32).putInt(png.length).putInt(22).put(png);
        write(base.resolve("icon.ico"),ico.array());
        var certs = Path.of("crates/preflight/certs");
        for (var name : new String[]{"leaf","we1x"}) {
            try (var in = Files.newInputStream(certs.resolve(name+".pem"))) {
                write(certs.resolve(name+".der"), CertificateFactory.getInstance("X.509").generateCertificate(in).getEncoded());
            }
        }
    }
}
