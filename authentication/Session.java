import java.time.LocalDateTime;
import java.util.Arrays;
import javax.crypto.SecretKey;

public class Session {
    private final String username;
    private final LocalDateTime loginTime;
    private SecretKey sessionKey;
    private byte[] rawKeyBytes; 
    private boolean valid = true;

    public Session(String username, SecretKey sessionKey, byte[] rawKeyBytes) {
        this.username = username;
        this.sessionKey = sessionKey;
        this.rawKeyBytes = rawKeyBytes;
        this.loginTime = LocalDateTime.now();
    }

    public boolean isValid() {
        return valid && sessionKey != null;
    }

    public SecretKey getSessionKey() {
        if (!isValid()) {
            throw new IllegalStateException("Session is invalid or logged out");
        }
        return sessionKey;
    }

    public void invalidate() {
        valid = false;
        if (rawKeyBytes != null) {
            Arrays.fill(rawKeyBytes, (byte) 0);
            rawKeyBytes = null;
        }
        this.sessionKey = null;
    }

    public String getUsername() { return username; }
    public LocalDateTime getLoginTime() { return loginTime; }
}
