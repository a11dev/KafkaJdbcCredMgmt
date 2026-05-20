package it.yourorg.security;

import io.confluent.connect.jdbc.util.JdbcCredentialsProvider;
// Alcune versioni espongono questa classe helper; in caso contrario crea tu un semplice record/POJO.
import io.confluent.connect.jdbc.util.JdbcCredentials; 
import io.confluent.connect.jdbc.util.BasicJdbcCredentials;

import org.apache.kafka.common.Configurable;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// JNA
import com.sun.jna.*;
import com.sun.jna.platform.win32.*;
import com.sun.jna.platform.win32.WinCrypt.DATA_BLOB;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.platform.win32.WinBase.FILETIME;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import org.apache.kafka.common.Configurable;

public class WindowsOrFileJdbcCredentialsProvider implements JdbcCredentialsProvider, Configurable {
  private static final Logger log = LoggerFactory.getLogger(WindowsOrFileJdbcCredentialsProvider.class);

  private static final String WINCRED_TARGET = "credentials.wincred.target";
  private int    wincredType = WinCred.CRED_TYPE_GENERIC;
  String wincredTarget;
  
  String username;
  String password;

  @Override
  public JdbcCredentials getJdbcCredentials() {
        log.info("Starting WindowsOrFileJdbcCredentialsProvider");
        log.debug("wincredTarget:"+wincredTarget);
           WinCred.CREDENTIAL.ByReference pcred = new WinCred.CREDENTIAL.ByReference();
    boolean ok = Advapi32.INSTANCE.CredRead(wincredTarget, wincredType, 0, pcred);
    if (!ok) {
      int err = Kernel32.INSTANCE.GetLastError();
      throw new RuntimeException("CredRead fallita per '" + wincredTarget + "' (err=" + err + ")");
    }
    try {
      WinCred.CREDENTIAL cred = pcred;
      // Il blob contiene tipicamente "username:password" o solo password, dipende da come la salvi.
      String secret = cred.getCredentialBlobString();
      String user = cred.UserName == null ? null : cred.UserName.toString();
      String pass;
       System.out.println("User rilevata da WinCred: " + user); // <<< Aggiungi questa riga
      if (secret.contains(":")) {
        int idx = secret.indexOf(':');
        if (user == null) user = secret.substring(0, idx);
        pass = secret.substring(idx + 1);
      } else {
        pass = secret;
      }
      require(user != null && !user.isEmpty(), "Username assente in WinCred");
      require(pass != null && !pass.isEmpty(), "Password assente in WinCred");
      return new BasicJdbcCredentials(user, pass);
    } finally {
      Advapi32.INSTANCE.CredFree(pcred.getPointer());
    }
  }

 
  @Override
  public void configure(Map<String, ?> map) {
    wincredTarget = (String) map.get(WINCRED_TARGET);
  }


// public class WindowsOrFileJdbcCredentialsProvider implements JdbcCredentialsProvider, Configurable {

//   private enum Source { WINCRED, FILE }
//   private Source source;

//   // wincred
//   private String wincredTarget;
//   private int    wincredType = WinCred.CRED_TYPE_GENERIC;

//   // file
//   private Path   encPath;
//   private String fileFormat; // "properties" | "json"
//   private String aesEnvVar;  // KEK env var (se usi AES)
//   private String dpapiScope; // "user" | "machine"

//   private Map<String, ?> rawConfigs;

//   @Override
//   public void configure(Map<String, ?> configs) {
//     this.rawConfigs = configs;

//     String src = string(configs, "credentials.source", "wincred").toUpperCase(Locale.ROOT);
//     this.source = Source.valueOf(src);

//     if (source == Source.WINCRED) {
//       this.wincredTarget = string(configs, "credentials.wincred.target", null);
//       String t = string(configs, "credentials.wincred.type", "GENERIC");
//       this.wincredType = "GENERIC".equalsIgnoreCase(t) ? WinCred.CRED_TYPE_GENERIC : WinCred.CRED_TYPE_GENERIC; // estendi se ti serve
//       require(wincredTarget != null, "credentials.wincred.target mancante");
//     } else {
//       this.encPath = Paths.get(string(configs, "credentials.file.path", ""));
//       this.fileFormat = string(configs, "credentials.file.format", "properties");
//       this.aesEnvVar = string(configs, "credentials.file.aes.kek.env", null);
//       this.dpapiScope = string(configs, "credentials.file.dpapi.scope", null);
//       require(Files.isRegularFile(encPath), "credentials.file.path non valido");
//     }
//   }

// @Override
// public JdbcCredentials getJdbcCredentials() {
//  return source == Source.WINCRED
//         ? readFromWindowsCredentialManager()
//         : readFromEncryptedFile();
// }

//   // ===== WINCRED =====
//   private JdbcCredentials readFromWindowsCredentialManager() {
//     WinCred.CREDENTIAL.ByReference pcred = new WinCred.CREDENTIAL.ByReference();
//     boolean ok = Advapi32.INSTANCE.CredRead(wincredTarget, wincredType, 0, pcred);
//     if (!ok) {
//       int err = Kernel32.INSTANCE.GetLastError();
//       throw new RuntimeException("CredRead fallita per '" + wincredTarget + "' (err=" + err + ")");
//     }
//     try {
//       WinCred.CREDENTIAL cred = pcred;
//       // Il blob contiene tipicamente "username:password" o solo password, dipende da come la salvi.
//       String secret = cred.getCredentialBlobString();
//       String user = cred.UserName == null ? null : cred.UserName.toString();
//       String pass;
//        System.out.println("User rilevata da WinCred: " + user); // <<< Aggiungi questa riga
//       if (secret.contains(":")) {
//         int idx = secret.indexOf(':');
//         if (user == null) user = secret.substring(0, idx);
//         pass = secret.substring(idx + 1);
//       } else {
//         pass = secret;
//       }
//       require(user != null && !user.isEmpty(), "Username assente in WinCred");
//       require(pass != null && !pass.isEmpty(), "Password assente in WinCred");
//       return toCredentials(user, pass);
//     } finally {
//       Advapi32.INSTANCE.CredFree(pcred.getPointer());
//     }
//   }

//   private JdbcCredentials toCredentials(String user, String pass) {
//   final String u = user;
//   final String p = pass;
//   return new JdbcCredentials() {
//     @Override public String getUsername() { return u; }
//     @Override public String getPassword() { return p; }
//   };
// }

//   // ===== FILE CIFRATO =====
//   private JdbcCredentials readFromEncryptedFile() {
//     try {
//       byte[] enc = Files.readAllBytes(encPath);

//       String username;
//       String password;

//       if (dpapiScope != null) {
//         // Usa DPAPI per decifrare direttamente il file (il file deve contenere testo in chiaro post-unprotect)
//         byte[] plain = dpapiUnprotect(enc, "machine".equalsIgnoreCase(dpapiScope));
//         Properties props = parseProps(plain);
//         username = props.getProperty("username");
//         password = props.getProperty("password");
//       } else {
//         // AES-GCM con chiave da env-var
//         require(aesEnvVar != null, "Devi specificare credentials.file.aes.kek.env oppure usare DPAPI");
//         byte[] kek = base64OrAscii(System.getenv(aesEnvVar));
//         byte[] plain = aesGcmDecrypt(enc, kek);
//         Properties props = parseProps(plain);
//         username = props.getProperty("username");
//         password = props.getProperty("password");
//       }
//       require(username != null && password != null, "username/password mancanti nel secret");
//       return toCredentials(username, password);
//     } catch (Exception e) {
//       throw new RuntimeException("Errore lettura credenziali da file cifrato: " + e.getMessage(), e);
//     }
//   }

//   private Properties parseProps(byte[] plain) throws Exception {
//     String txt = new String(plain, StandardCharsets.UTF_8).trim();
//     Properties p = new Properties();
//     if ("json".equalsIgnoreCase(fileFormat)) {
//       // minimal JSON parse senza dipendenze (assumi {"username":"..","password":".."})
//       Map<String,String> map = new HashMap<>();
//       String t = txt.replaceAll("[{}\"\\s]", "");
//       for (String kv : t.split(",")) {
//         String[] parts = kv.split(":",2);
//         if (parts.length==2) map.put(parts[0], parts[1]);
//       }
//       p.setProperty("username", map.get("username"));
//       p.setProperty("password", map.get("password"));
//     } else {
//       p.load(new java.io.StringReader(txt));
//     }
//     return p;
//   }

//   // === AES-GCM: formato [12 byte IV][cipher...][16 byte TAG] ===
//   private byte[] aesGcmDecrypt(byte[] payload, byte[] kek) throws Exception {
//     byte[] iv = Arrays.copyOfRange(payload, 0, 12);
//     byte[] cipherPlusTag = Arrays.copyOfRange(payload, 12, payload.length);
//     Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
//     c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, iv));
//     return c.doFinal(cipherPlusTag);
//   }

//   private byte[] base64OrAscii(String v) {
//     if (v == null) throw new IllegalArgumentException("Env var non impostata");
//     try { return Base64.getDecoder().decode(v); }
//     catch (IllegalArgumentException ex) { return v.getBytes(StandardCharsets.UTF_8); }
//   }

  // === DPAPI ===
  private byte[] dpapiUnprotect(byte[] cipher, boolean machineScope) {
    DATA_BLOB in = new DATA_BLOB(cipher);
    DATA_BLOB out = new DATA_BLOB();
    boolean ok = Crypt32.INSTANCE.CryptUnprotectData(in, null, null, null, null,
      machineScope ? Crypt32.CRYPTPROTECT_LOCAL_MACHINE : 0, out);
    if (!ok) {
      int err = Kernel32.INSTANCE.GetLastError();
      throw new RuntimeException("CryptUnprotectData fallita (err=" + err + ")");
    }
    byte[] plain = out.getData();
    Crypt32.INSTANCE.LocalFree(out.pbData);
    return plain;
  }

  private static String string(Map<String, ?> m, String k, String def) {
    Object v = m.get(k);
    return v == null ? def : String.valueOf(v);
  }

  private static void require(boolean cond, String msg) {
    if (!cond) throw new IllegalArgumentException(msg);
  }

//   // ====== JNA mapping minimal per WinCred/Crypt32 ======

  public interface Advapi32 extends Library {
    Advapi32 INSTANCE = Native.load("Advapi32", Advapi32.class);
    boolean CredRead(String target, int type, int flags, WinCred.CREDENTIAL.ByReference pcred);
    void CredFree(Pointer cred);
  }

  public static class WinCred {
    public static final int CRED_TYPE_GENERIC = 1;
    public static class CREDENTIAL extends Structure {
      public static class ByReference extends CREDENTIAL implements Structure.ByReference {}
      public int Flags;
      public int Type;
      public WString TargetName;
      public WString Comment;
      public FILETIME LastWritten;
      public int CredentialBlobSize;
      public Pointer CredentialBlob;
      public int Persist;
      public int AttributeCount;
      public Pointer Attributes;
      public WString TargetAlias;
      public WString UserName;

      @Override protected List<String> getFieldOrder() {
        return Arrays.asList("Flags","Type","TargetName","Comment","LastWritten",
          "CredentialBlobSize","CredentialBlob","Persist","AttributeCount","Attributes",
          "TargetAlias","UserName");
      }

      public String getCredentialBlobString() {
        if (CredentialBlob == null || CredentialBlobSize <= 0) return "";
        byte[] data = CredentialBlob.getByteArray(0, CredentialBlobSize);
        return new String(data, StandardCharsets.UTF_16LE);
      }
    }
  }

  public interface Crypt32 extends Library {
    Crypt32 INSTANCE = Native.load("Crypt32", Crypt32.class);
    int CRYPTPROTECT_LOCAL_MACHINE = 0x00000004;
    boolean CryptUnprotectData(DATA_BLOB pDataIn, PointerByReference ppszDataDescr,
                               DATA_BLOB pOptionalEntropy, Pointer pvReserved,
                               Pointer pPromptStruct, int dwFlags, DATA_BLOB pDataOut);
    Pointer LocalFree(Pointer hMem);
  }
}
