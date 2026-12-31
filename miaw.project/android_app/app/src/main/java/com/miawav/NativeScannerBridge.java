package com.miawav;

public class NativeScannerBridge {
    static {
        System.loadLibrary("scanner_engine");
    }

    public native String scanFileSignature(String filePath);
}
