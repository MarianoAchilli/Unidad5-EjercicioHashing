package com.example;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;

public class PruebasHashing {

    private static final String PASSWORD = "utn_2026";

    // Pepper fijo en código (solo para la práctica)
    private static final String PEPPER = "MI_PEPPER_UTN_2026";

    public static void main(String[] args) {
        System.out.println("==================================================");
        System.out.println("PRUEBAS DE HASHING");
        System.out.println("Password original: " + PASSWORD);
        System.out.println("==================================================\n");

        probarMD5(PASSWORD);
        probarBCrypt(PASSWORD);
        probarArgon2(PASSWORD);
        probarSaltPepperManual(PASSWORD);
    }

    // ==================================================
    // TAREA A.1 - MD5
    // ==================================================
    private static void probarMD5(String password) {
        System.out.println("----- MD5 -----");

        String hash1 = md5(password);
        String hash2 = md5(password);

        System.out.println("MD5 #1: " + hash1);
        System.out.println("MD5 #2: " + hash2);
        System.out.println("Longitud hash MD5: " + hash1.length() + " caracteres");
        System.out.println("¿Misma palabra => mismo hash? " + hash1.equals(hash2));
        System.out.println();
    }

    private static String md5(String texto) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(texto.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new RuntimeException("Error generando MD5", e);
        }
    }

    // ==================================================
    // TAREA A.2 - BCrypt
    // ==================================================
    private static void probarBCrypt(String password) {
        System.out.println("----- BCrypt -----");

        int[] rounds = {4, 10, 15};

        for (int round : rounds) {
            BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(round);

            long inicio = System.nanoTime();
            String hash = encoder.encode(password);
            long fin = System.nanoTime();

            double ms = (fin - inicio) / 1_000_000.0;

            System.out.println("Log Rounds: " + round);
            System.out.println("Hash: " + hash);
            System.out.println("Longitud: " + hash.length() + " caracteres");
            System.out.println("Tiempo: " + ms + " ms");
            System.out.println("--------------------------------------");
        }

        // Misma password dos veces
        BCryptPasswordEncoder encoder10 = new BCryptPasswordEncoder(10);
        String hash1 = encoder10.encode(password);
        String hash2 = encoder10.encode(password);

        System.out.println("Misma password con BCrypt dos veces:");
        System.out.println("Hash 1: " + hash1);
        System.out.println("Hash 2: " + hash2);
        System.out.println("¿Son iguales? " + hash1.equals(hash2));
        System.out.println("¿Ambos verifican la password original?");
        System.out.println("matches(hash1): " + encoder10.matches(password, hash1));
        System.out.println("matches(hash2): " + encoder10.matches(password, hash2));
        System.out.println();
    }

    // ==================================================
    // TAREA A.3 - Argon2
    // ==================================================
    private static void probarArgon2(String password) {
        System.out.println("----- Argon2 -----");

        // Constructor típico para pruebas:
        // saltLength, hashLength, parallelism, memory, iterations
        Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(
                16,   // salt length
                32,   // hash length
                1,    // parallelism
                1 << 12, // memory in KB (4096 KB)
                3     // iterations
        );

        long inicio = System.nanoTime();
        String hash = encoder.encode(password);
        long fin = System.nanoTime();

        double ms = (fin - inicio) / 1_000_000.0;

        System.out.println("Hash Argon2: " + hash);
        System.out.println("Longitud: " + hash.length() + " caracteres");
        System.out.println("Tiempo: " + ms + " ms");
        System.out.println("¿Verifica? " + encoder.matches(password, hash));
        System.out.println();
    }

    // ==================================================
    // TAREA B - Salt y Pepper manual
    // ==================================================
    private static void probarSaltPepperManual(String password) {
        System.out.println("----- Salt + Pepper Manual -----");

        String username = "usuario1";

        String salt = generarSaltHex(16);
        String combinado = password + salt + PEPPER;
        String hashFinal = sha256(combinado);

        System.out.println("Password original: " + password);
        System.out.println("Salt generado: " + salt);
        System.out.println("Pepper (NO se guarda en BD): " + PEPPER);
        System.out.println("Cadena combinada: password + salt + pepper");
        System.out.println("Hash final (SHA-256): " + hashFinal);

        System.out.println("\nSimulación de línea de base de datos:");
        System.out.println("usuario=" + username
                + " | salt=" + salt
                + " | hash=" + hashFinal);

        System.out.println("\nIMPORTANTE:");
        System.out.println("En base de datos se guarda el salt y el hash.");
        System.out.println("El pepper queda fuera de la base de datos, en configuración segura.");
        System.out.println();
    }

    private static String generarSaltHex(int bytes) {
        byte[] salt = new byte[bytes];
        new SecureRandom().nextBytes(salt);
        return HexFormat.of().formatHex(salt);
    }

    private static String sha256(String texto) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(texto.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new RuntimeException("Error generando SHA-256", e);
        }
    }
}