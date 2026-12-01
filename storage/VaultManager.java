
package storage;

import authentication.User;
import authentication.Session;
import models.Credential;
import models.CredentialRecord;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

public class VaultManager {

    private final String username;
    private final Session session;
    private final List<Credential> credentials;
    private boolean locked = false;

    public VaultManager(Session session) throws IOException {
        this.session = Objects.requireNonNull(session);
        this.username = session.getUsername()
                .toLowerCase(Locale.ROOT).strip();
        this.credentials = new ArrayList<>();

        ensureActiveSession();
        loadVault();
    }

    /**
     * Prevents vault operations after logout or locking.
     */
    private void ensureActiveSession() {
        if (locked || !session.isValid()) {
            throw new IllegalStateException(
                    "Vault is locked or session is invalid"
            );
        }
    }

    /**
     * Loads and decrypts saved credentials.
     */
    private void loadVault() throws IOException {
        ensureActiveSession();

        Map<String, User> registry =
                FileManager.loadUserRegistry();

        User user = registry.get(username);

        if (user == null) {
            throw new IOException("User not found in registry");
        }

        try {
            for (CredentialRecord record : user.getCredentials()) {

                char[] password = EncryptionUtil.decrypt(
                        record.getEncryptedPassword(),
                        session.getSessionKey(),
                        record.getIv()
                ).toCharArray();

                try {
                    Credential credential = new Credential(
                            record.getId(),
                            record.getWebsite(),
                            record.getUsername(),
                            password,
                            record.getCategory(),
                            record.getCreatedDate(),
                            record.getModifiedDate()
                    );

                    credentials.add(credential);

                } finally {
                    Arrays.fill(password, '\0');
                }
            }

        } catch (Exception e) {
            credentials.forEach(Credential::wipePassword);
            credentials.clear();

            throw new IOException(
                    "Vault decryption failed. Existing data preserved.",
                    e
            );
        }
    }

    /**
     * Encrypts all credentials and saves them atomically.
     */
    public synchronized void syncToDisk() throws IOException {
        ensureActiveSession();

        synchronized (FileManager.class) {

            Map<String, User> registry =
                    FileManager.loadUserRegistry();

            User user = registry.get(username);

            if (user == null) {
                throw new IOException("User not found during save");
            }

            List<CredentialRecord> encryptedRecords =
                    new ArrayList<>();

            for (Credential credential : credentials) {

                char[] password = credential.getPassword();

                try {
                    byte[] iv = EncryptionUtil.generateIv();

                    byte[] encryptedPassword =
                            EncryptionUtil.encrypt(
                                    new String(password),
                                    session.getSessionKey(),
                                    iv
                            );

                    CredentialRecord record = new CredentialRecord(
                            credential.getId(),
                            credential.getWebsite(),
                            credential.getUsername(),
                            encryptedPassword,
                            iv,
                            credential.getCategory(),
                            credential.getCreatedDate(),
                            credential.getModifiedDate()
                    );

                    encryptedRecords.add(record);

                } catch (Exception e) {
                    throw new IOException(
                            "Credential encryption failed", e
                    );
                } finally {
                    Arrays.fill(password, '\0');
                }
            }

            user.setCredentials(encryptedRecords);
            registry.put(username, user);

            FileManager.saveUserRegistry(registry);
        }
    }

    /**
     * Creates an independent copy of a credential.
     */
    private Credential copyCredential(Credential credential) {
        char[] password = credential.getPassword();

        try {
            return new Credential(
                    credential.getId(),
                    credential.getWebsite(),
                    credential.getUsername(),
                    password,
                    credential.getCategory(),
                    credential.getCreatedDate(),
                    credential.getModifiedDate()
            );
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Adds a credential and rolls back if saving fails.
     */
    public synchronized void addCredential(Credential credential)
            throws IOException {

        ensureActiveSession();
        Objects.requireNonNull(credential);

        boolean duplicate = credentials.stream()
                .anyMatch(c -> c.getId().equals(credential.getId()));

        if (duplicate) {
            throw new IllegalArgumentException(
                    "Credential ID already exists"
            );
        }

        Credential copy = copyCredential(credential);
        credentials.add(copy);

        try {
            syncToDisk();
        } catch (IOException | RuntimeException e) {
            credentials.remove(copy);
            copy.wipePassword();
            throw e;
        }
    }

    /**
     * Finds a credential by its persistent UUID.
     */
    private int findCredentialIndex(UUID id) {
        for (int i = 0; i < credentials.size(); i++) {
            if (credentials.get(i).getId().equals(id)) {
                return i;
            }
        }

        throw new IllegalArgumentException(
                "Credential not found: " + id
        );
    }

    /**
     * Updates a credential with rollback support.
     */
    public synchronized void updateCredential(
            UUID id,
            char[] newPassword,
            String newCategory
    ) throws IOException {

        ensureActiveSession();

        int index = findCredentialIndex(id);

        Credential original = credentials.get(index);
        Credential updated = copyCredential(original);

        try {
            updated.setPassword(newPassword);
            updated.setCategory(newCategory);

            credentials.set(index, updated);
            syncToDisk();

        } catch (IOException | RuntimeException e) {
            credentials.set(index, original);
            updated.wipePassword();
            throw e;
        }

        original.wipePassword();
    }

    /**
     * Deletes a credential with rollback support.
     */
    public synchronized void deleteCredential(UUID id)
            throws IOException {

        ensureActiveSession();

        int index = findCredentialIndex(id);
        Credential removed = credentials.remove(index);

        try {
            syncToDisk();
        } catch (IOException | RuntimeException e) {
            credentials.add(index, removed);
            throw e;
        }

        removed.wipePassword();
    }

    /**
     * Returns independent copies of loaded credentials.
     * Callers must wipe passwords after use.
     */
    public synchronized List<Credential> getCredentials() {
        ensureActiveSession();

        List<Credential> result = new ArrayList<>();

        for (Credential credential : credentials) {
            result.add(copyCredential(credential));
        }

        return result;
    }

    /**
     * Searches credentials by website, username or category.
     */
    public synchronized List<Credential> searchCredentials(
            String query
    ) {
        ensureActiveSession();

        if (query == null || query.isBlank()) {
            return getCredentials();
        }

        String lowerQuery = query.toLowerCase(Locale.ROOT).strip();

        List<Credential> matches = new ArrayList<>();

        for (Credential credential : credentials) {

            if (credential.getWebsite()
                    .toLowerCase(Locale.ROOT).contains(lowerQuery)
                    || credential.getUsername()
                    .toLowerCase(Locale.ROOT).contains(lowerQuery)
                    || credential.getCategory()
                    .toLowerCase(Locale.ROOT).contains(lowerQuery)) {

                matches.add(copyCredential(credential));
            }
        }

        return matches;
    }

    /**
     * Clears decrypted credentials and invalidates the session.
     */
    public synchronized void lockVault() {
        locked = true;

        credentials.forEach(Credential::wipePassword);
        credentials.clear();

        session.invalidate();
    }
}
