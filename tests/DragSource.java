// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
import java.awt.*;
import java.awt.datatransfer.*;
import java.awt.event.InputEvent;
import java.io.File;
import java.util.List;
import javax.swing.*;

// The shell fixture runs both windows inside its own private Xvfb.
class DragSource {
    public static void main(String[] args) throws Exception {
        if (!"private-xvfb".equals(System.getenv("QD_DRAG_TEST"))
                || !System.getenv("DISPLAY").equals(System.getenv("QD_DRAG_DISPLAY")))
            throw new IllegalStateException("Use tests/linux-drag.sh");
        File file = new File(args[0]);
        int x = Integer.parseInt(args[1]), y = Integer.parseInt(args[2]);
        JLabel item = new JLabel(file.getName());
        SwingUtilities.invokeAndWait(() -> {
            JFrame frame = new JFrame();
            frame.setUndecorated(true);
            item.setTransferHandler(new TransferHandler() {
                public int getSourceActions(JComponent c) { return COPY; }
                protected Transferable createTransferable(JComponent c) {
                    return new Transferable() {
                        public DataFlavor[] getTransferDataFlavors() {
                            return new DataFlavor[]{DataFlavor.javaFileListFlavor};
                        }
                        public boolean isDataFlavorSupported(DataFlavor flavor) {
                            return DataFlavor.javaFileListFlavor.equals(flavor);
                        }
                        public Object getTransferData(DataFlavor flavor) throws UnsupportedFlavorException {
                            if (!isDataFlavorSupported(flavor)) throw new UnsupportedFlavorException(flavor);
                            return List.of(file);
                        }
                    };
                }
            });
            item.addMouseMotionListener(new java.awt.event.MouseMotionAdapter() {
                public void mouseDragged(java.awt.event.MouseEvent event) {
                    item.getTransferHandler().exportAsDrag(item, event, TransferHandler.COPY);
                }
            });
            frame.add(item);
            frame.setBounds(1260, 350, 200, 100);
            frame.setVisible(true);
        });
        Robot robot = new Robot();
        robot.waitForIdle();
        robot.delay(450);
        int status = 1;
        try {
            // Reuse the same mapped window for all gestures. Ask X11 where
            // the window manager actually placed it before every drag.
            int completed = 0;
            for (int i = 0; i < 15 && completed < 3; i++) {
                Point start = item.getLocationOnScreen();
                start.translate(item.getWidth()/2, item.getHeight()/2);
                robot.mouseMove(start.x,start.y);
                robot.delay(200);
                robot.mousePress(InputEvent.BUTTON1_DOWN_MASK);
                robot.delay(200);
                robot.mouseMove(start.x-15,start.y);
                robot.delay(350);
                move(robot,start.x-15,start.y,x,y);
                System.out.println("hover");
                System.out.flush();
                int action = System.in.read();
                if (action == 'x' || action == 'r') {
                    robot.keyPress(java.awt.event.KeyEvent.VK_ESCAPE);
                    robot.keyRelease(java.awt.event.KeyEvent.VK_ESCAPE);
                } else if (action == 'b') {
                    move(robot,x,y,start.x,start.y);
                } else if (action != 'd') {
                    throw new IllegalStateException("Unexpected drag command");
                }
                robot.delay(200);
                robot.mouseRelease(InputEvent.BUTTON1_DOWN_MASK);
                robot.waitForIdle();
                robot.delay(550);
                System.out.println("released");
                System.out.flush();
                if (System.in.read() != 'n') throw new IllegalStateException("Test cancelled");
                if (action != 'r') completed++;
            }
            if (completed != 3) throw new IllegalStateException("Incomplete drag sequence");
            status = 0;
        } finally {
            robot.mouseRelease(InputEvent.BUTTON1_DOWN_MASK);
            System.exit(status);
        }
    }
    private static void move(Robot robot,int x0,int y0,int x,int y) {
        for (int i=1; i<=70; i++) {
            robot.mouseMove(x0+(x-x0)*i/70,y0+(y-y0)*i/70);
            robot.delay(i == 45 ? 600 : 16);
        }
        robot.delay(400);
    }
}
