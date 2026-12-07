package com.example.inventory.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PasswordServiceTest {

    private final PasswordService passwords = new PasswordService();

    @Test
    void hashesAreStable() {
        // md5("abc")
        assertEquals("900150983cd24fb0d6963f7d28e17f72", passwords.hash("abc"));
    }

    @Test
    void matchesItsOwnHash() {
        assertTrue(passwords.matches("warehouse-1", passwords.hash("warehouse-1")));
    }
}
