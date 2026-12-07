package com.example.inventory.integration;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Pulls stock levels from the supplier's FeedLink API.
 *
 * FeedLink v1 authenticates each request with an HMAC-SHA1 of the query string
 * (their API guide, "Request signing"). They have announced HMAC-SHA256 for v2,
 * which is not available to us yet.
 */
@Component
public class SupplierFeedClient {

    private final HttpClient http = HttpClient.newHttpClient();
    private final String feedUrl;
    private final String keyId;
    private final String sharedSecret;

    public SupplierFeedClient(@Value("${supplier.feed-url}") String feedUrl,
                              @Value("${supplier.key-id}") String keyId,
                              @Value("${supplier.shared-secret}") String sharedSecret) {
        this.feedUrl = feedUrl;
        this.keyId = keyId;
        this.sharedSecret = sharedSecret;
    }

    public String fetchStock(String warehouse) throws Exception {
        String query = "warehouse=" + warehouse + "&ts=" + System.currentTimeMillis() / 1000;
        HttpRequest request = HttpRequest.newBuilder(URI.create(feedUrl + "?" + query))
                .header("X-FeedLink-Key", keyId)
                .header("X-FeedLink-Signature", sign(query))
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString()).body();
    }

    private String sign(String query) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(sharedSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
        return Base64.getEncoder().encodeToString(mac.doFinal(query.getBytes(StandardCharsets.UTF_8)));
    }
}
