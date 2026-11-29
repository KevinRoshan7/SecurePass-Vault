package authentication;

import java.security.MessageDigest;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.spec.KeySpec;

/**
 * Handles user authentication, registrations, hashing verification, and session state.
 */
public class AuthenticationManager {

    //Master Password Hashing to PBKDF2
    private static final int PBKDF2_ITERATIONS = 210_000;
    private static final int HASH_BIT_LENGTH = 256;
    
    /**
     * Registers a new user. Returns true if successful, false if username already exists.
     */
    public static boolean register(String username, String password) throws Exception {
        if(username == null || username.isBlank() || password == null || password.length == 0) {
        throw new IllegalArgumentException("Username and password must not be empty");
        }
        try {Map<String, User> registry = FileManager.loadUserRegistry();

        if (registry.containsKey(username.toLowerCase().strip())) {
            return false;
        }

        // 1. Generate unique random salt
        byte[] salt = EncryptionUtil.generateSalt();

        // 2. Hash master password with salt
        String passwordHash = HexFormat.of().formatHex(
        deriveAuthVerifier(password.toCharArray(), salt)
        );
        // 3. Save User details
        User newUser = new User(username, passwordHash, salt);
        registry.put(username.toLowerCase().strip(), newUser);
        FileManager.saveUserRegistry(registry);

        return true;}
        finally{
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Authenticates a user and starts a new session.
     * Returns a valid Session object if successful, null if failed.
     */
    public static Session login(String username, String password) throws Exception {
        if (username == null || username.isBlank()
        || password == null || password.isEmpty()) {
        return null;
        }
        Map<String, User> registry = FileManager.loadUserRegistry();
        String lookupKey = username.toLowerCase().strip();

        if (!registry.containsKey(lookupKey)) {
            return null;
        }

        User user = registry.get(lookupKey);
        if (verifyPassword(
        password.toCharArray(),
        user.getSalt(),
        user.getPasswordHash())) {
            SecretKey sessionKey =EncryptionUtil.deriveKey(password, user.getSalt());

            byte[] rawKeyBytes = sessionKey.getEncoded();

            return new Session(
              user.getUsername(),
              sessionKey,
              rawKeyBytes
           );
        }

        return null;
    }

    /**
     * Safely logs out the user by clearing sensitive session memory.
     */
    public static void logout(Session session) {
        if (session != null) {
            session.invalidate();
        }
    }
/**
     * Instead of directly comparing hexadecimal strings, we compare byte arrays.
     */
    private static boolean verifyPassword(
        char[] password,
        byte[] salt,
        String expectedHexHash) throws Exception {

    byte[] actual = deriveAuthVerifier(password, salt);
    byte[] expected = HexFormat.of().parseHex(expectedHexHash);

    try {
    return MessageDigest.isEqual(actual, expected);
    } finally {
      Arrays.fill(actual, (byte) 0);
      Arrays.fill(expected, (byte) 0);
    }
}
    
    /**
     * Hashes a password concatenated with a salt using PBKDF2.
     */
    private static byte[] deriveAuthVerifier(char[] password, byte[] salt)
        throws Exception {

    KeySpec spec = new PBEKeySpec(
        password,
        salt,
        PBKDF2_ITERATIONS,
        HASH_BIT_LENGTH
    );

    try {
        SecretKeyFactory factory =
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

        return factory.generateSecret(spec).getEncoded();

    } finally {
        ((PBEKeySpec) spec).clearPassword();
    }
}
}
