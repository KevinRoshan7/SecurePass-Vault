import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import models.CredentialRecord;

public class User {
    private final String username;
    private final String passwordHash;
    private final byte[] authSalt;
    private final byte[] vaultSalt;
    private final List<CredentialRecord> credentials;

    public User(String username, String passwordHash, byte[] authSalt, byte[] vaultSalt) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be blank");
        }
        this.username = username;
        this.passwordHash = Objects.requireNonNull(passwordHash, "passwordHash");
        this.authSalt = Objects.requireNonNull(authSalt, "authSalt").clone();
        this.vaultSalt = Objects.requireNonNull(vaultSalt, "vaultSalt").clone();
        this.credentials = new ArrayList<>();
    }

    public String getUsername() {
        return username;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public byte[] getAuthSalt() {
        return authSalt.clone();
    }

    public byte[] getVaultSalt() {
        return vaultSalt.clone();
    }

    public List<CredentialRecord> getCredentials() {
        return Collections.unmodifiableList(credentials);
    }

    public void setCredentials(List<CredentialRecord> updated) {
        this.credentials.clear();
        if (updated != null) {
            this.credentials.addAll(updated);
        }
    }
}
