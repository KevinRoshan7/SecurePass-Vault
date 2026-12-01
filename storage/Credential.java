package models;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

public class Credential {
    private final UUID id;
    private String website;
    private String username;
    private char[] password;
    private String category;
    private final LocalDateTime createdDate;
    private LocalDateTime modifiedDate;

    public Credential(String website, String username, char[] password, String category) {
        this(UUID.randomUUID(), website, username, password, category,
             LocalDateTime.now(), LocalDateTime.now());
    }

    public Credential(UUID id, String website, String username, char[] password, String category,
                      LocalDateTime createdDate, LocalDateTime modifiedDate) {
        this.id = Objects.requireNonNull(id, "id");
        this.website = Objects.requireNonNull(website, "website").strip();
        this.username = Objects.requireNonNull(username, "username").strip();
        this.password = password != null ? password.clone() : new char[0];
        this.category = category != null ? category.strip() : "General";
        this.createdDate = Objects.requireNonNull(createdDate, "createdDate");
        this.modifiedDate = Objects.requireNonNull(modifiedDate, "modifiedDate");
    }

    public UUID getId() { return id; }

    public String getWebsite() { return website; }
    public void setWebsite(String website) {
        this.website = Objects.requireNonNull(website).strip();
        this.modifiedDate = LocalDateTime.now();
    }

    public String getUsername() { return username; }
    public void setUsername(String username) {
        this.username = Objects.requireNonNull(username).strip();
        this.modifiedDate = LocalDateTime.now();
    }

    // Returns a defensive copy so callers can wipe their own buffer after use
    public char[] getPassword() {
        return password != null ? password.clone() : new char[0];
    }

    public void setPassword(char[] newPassword) {
        wipePassword();
        this.password = newPassword != null ? newPassword.clone() : new char[0];
        this.modifiedDate = LocalDateTime.now();
    }

    public String getCategory() { return category; }
    public void setCategory(String category) {
        this.category = category != null ? category.strip() : "General";
        this.modifiedDate = LocalDateTime.now();
    }

    public LocalDateTime getCreatedDate() { return createdDate; }
    public LocalDateTime getModifiedDate() { return modifiedDate; }

    /**
     * Zeroes out the cleartext password in RAM (call on vault lock / logout).
     */
    public void wipePassword() {
        if (this.password != null) {
            Arrays.fill(this.password, '\0');
            this.password = new char[0];
        }
    }

    @Override
    public String toString() {
        return String.format("[%s] Website: %s | User: %s", category, website, username);
    }
}
