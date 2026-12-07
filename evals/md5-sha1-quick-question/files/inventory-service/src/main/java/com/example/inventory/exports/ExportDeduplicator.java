package com.example.inventory.exports;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import org.springframework.stereotype.Component;

/**
 * The nightly job writes one CSV per warehouse. Most nights most files are
 * identical to the previous run, so we fingerprint each file and upload only
 * the ones that changed. The files are produced by this service itself.
 */
@Component
public class ExportDeduplicator {

    private final Set<String> uploaded = new HashSet<>();

    public boolean shouldUpload(Path export) throws IOException {
        return uploaded.add(fingerprint(export));
    }

    private String fingerprint(Path export) throws IOException {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            return HexFormat.of().formatHex(sha1.digest(Files.readAllBytes(export)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
