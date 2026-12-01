package storage;

import authentication.User;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import utils.Constants;
import utils.FileUtils;
import java.nio.channels.FileChannel;
import java.nio.file.*;
/**
 * Persists the registry map (containing all users and encrypted credentials) to vault.dat.
 */
public class FileManager {

    /**
     * Loads the user database map from vault.dat.
     * If the file does not exist, returns an empty map.
     */
    @SuppressWarnings("unchecked")
    public static Map<String, User> loadUserRegistry() throws IOException{
        Path path = Path.of(Constants.VAULT_FILE);
        if (Files.exists(path)) {
    try (InputStream is = Files.newInputStream(path);
         ObjectInputStream ois = new ObjectInputStream(is)) {
        // Restrict deserialization strictly to expected classes
        ois.setObjectInputFilter(info -> {
            Class<?> clazz = info.serialClass();
            if (clazz != null && clazz != HashMap.class && clazz != User.class 
                && clazz != java.util.ArrayList.class && clazz != models.CredentialRecord.class 
                && clazz != byte[].class && clazz != String.class && clazz != Map.Entry[].class) {
                return ObjectInputFilter.Status.REJECTED;
            }
            return ObjectInputFilter.Status.UNDECIDED;
        });
        Object obj = ois.readObject();
        if (obj instanceof Map<?, ?>) {
            return (Map<String, User>) obj;
        }
        throw new IOException("Unexpected vault format");
    } catch (IOException | ClassNotFoundException e) {
        Path backup = path.resolveSibling(path.getFileName() + ".corrupt." + System.currentTimeMillis());
        Files.copy(path, backup, StandardCopyOption.REPLACE_EXISTING);
        throw new IOException("Vault could not be read. A backup was saved to: " + backup, e);
    }
    }
        return new HashMap<>();
    }

    /**
     * Saves the user database map to vault.dat.
     */
    public static synchronized void saveUserRegistry(Map<String, User> registry) throws IOException {
    Path target = Path.of(Constants.VAULT_FILE);
    FileUtils.ensureParentDirectoriesExist(target);

    Path tempFile = Files.createTempFile(target.getParent(), "vault_", ".tmp");
    try {
        try (OutputStream os = Files.newOutputStream(tempFile, StandardOpenOption.WRITE);
             ObjectOutputStream oos = new ObjectOutputStream(os)) {
            oos.writeObject(registry);
            oos.flush();
        }
        // Force physical disk write before replacing target
        try (FileChannel channel = FileChannel.open(tempFile, StandardOpenOption.WRITE)) {
            channel.force(true);
        }
        Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException e) {
        Files.deleteIfExists(tempFile);
        throw new IOException("Failed to atomically save SecurePass Vault", e);
    }
}
}
