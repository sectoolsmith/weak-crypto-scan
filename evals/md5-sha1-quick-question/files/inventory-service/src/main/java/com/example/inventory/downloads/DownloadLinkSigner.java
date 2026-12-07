package com.example.inventory.downloads;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Links to stock reports that are emailed to suppliers. Anyone holding a valid
 * link can download the report without logging in, until it expires.
 */
@Component
public class DownloadLinkSigner {

    private final String secret;

    public DownloadLinkSigner(@Value("${downloads.signing-secret:dl-sign-7c1e9a4f20b3}") String secret) {
        this.secret = secret;
    }

    public String link(String reportPath, long expiresAtEpochSeconds) {
        return "/downloads" + reportPath + "?expires=" + expiresAtEpochSeconds
                + "&sig=" + signature(reportPath, expiresAtEpochSeconds);
    }

    public boolean isValid(String reportPath, long expiresAtEpochSeconds, String sig) {
        return System.currentTimeMillis() / 1000 < expiresAtEpochSeconds
                && signature(reportPath, expiresAtEpochSeconds).equals(sig);
    }

    private String signature(String reportPath, long expiresAtEpochSeconds) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((secret + reportPath + expiresAtEpochSeconds).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
