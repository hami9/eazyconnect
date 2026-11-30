use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::PrivateFile;
use cubehash_core::primitives::hmac_sha256_parts;
use cubehash_core::OsBoundHardwareProvider;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SealedKeyMaterial {
    device_secret: [u8; 32],
    ed25519_seed: [u8; 32],
    machine_guid: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct KeystoreDiskFile {
    version: u32,
    client_id: String,
    backend: String,
    ed25519_public_hex: String,
    sealed_blob_hex: String,
    #[serde(default)]
    trusted_peers: HashMap<String, String>,
}

/// Hardware-bound OS keystore and Ed25519 identity manager.
///
/// On Windows, seals CSPRNG `device_secret` and `Ed25519` signing keys via DPAPI
/// (`CryptProtectData` / `CryptUnprotectData`), binds to Windows Registry `MachineGuid`,
/// probes TPM 2.0 CNG (`Microsoft Platform Crypto Provider`), and optionally mixes
/// `--hw-secret` 2FA passphrase entropy. Never derives keys deterministically from username/ID.
#[derive(Clone)]
pub struct DeviceIdentity {
    client_id: String,
    backend_label: String,
    signing_key: SigningKey,
    hw: OsBoundHardwareProvider,
    keystore_path: Option<PathBuf>,
    trusted_peers: HashMap<String, [u8; 32]>,
    sealed_blob_hex: String,
}

impl DeviceIdentity {
    /// Creates an in-memory OS-CSPRNG identity (intended for ephemeral sessions or automated tests).
    pub fn ephemeral_csprng(client_id: impl Into<String>) -> Result<Self, String> {
        let client_id = validate_id(&client_id.into())?;
        let mut device_secret = [0u8; 32];
        let mut ed_seed = [0u8; 32];
        getrandom::getrandom(&mut device_secret).map_err(|e| e.to_string())?;
        getrandom::getrandom(&mut ed_seed).map_err(|e| e.to_string())?;

        let signing_key = SigningKey::from_bytes(&ed_seed);
        let machine_id = detect_os_machine_id();
        let tpm = detect_tpm_cng();
        let hw = OsBoundHardwareProvider::from_host_and_secret_with_machine_id(
            &device_secret,
            client_id.as_bytes(),
            machine_id.as_deref().map(str::as_bytes),
        );

        device_secret.zeroize();
        ed_seed.zeroize();

        Ok(Self {
            client_id,
            backend_label: if tpm {
                "ephemeral-csprng+tpm2-cng".to_string()
            } else {
                "ephemeral-csprng".to_string()
            },
            signing_key,
            hw,
            keystore_path: None,
            trusted_peers: HashMap::new(),
            sealed_blob_hex: String::new(),
        })
    }

    /// Loads an OS-sealed device identity from `keystore_dir` or generates & seals a fresh one.
    pub fn load_or_create(
        client_id: impl Into<String>,
        keystore_dir: Option<&Path>,
        passphrase: Option<&str>,
    ) -> Result<Self, String> {
        let client_id = validate_id(&client_id.into())?;
        let base_dir = match keystore_dir {
            Some(d) => d.to_path_buf(),
            None => default_keystore_dir()?,
        };
        fs::create_dir_all(&base_dir)
            .map_err(|e| format!("failed to create keystore directory: {e}"))?;

        let safe_name = hex::encode(client_id.as_bytes());
        let file_path = base_dir.join(format!("{safe_name}.eazyconnect-id.json"));
        let machine_id = detect_os_machine_id();
        let tpm_available = detect_tpm_cng();
        let entropy = build_dpapi_entropy(&client_id, passphrase);

        let file =
            PrivateFile::lock(&file_path).map_err(|e| format!("failed to lock keystore: {e}"))?;
        if file_path.try_exists().map_err(|e| e.to_string())? {
            let raw = fs::read_to_string(&file_path)
                .map_err(|e| format!("failed to read keystore {}: {e}", file_path.display()))?;
            let disk: KeystoreDiskFile =
                serde_json::from_str(&raw).map_err(|e| format!("corrupted keystore file: {e}"))?;
            if disk.client_id != client_id {
                return Err("keystore client_id mismatch".to_string());
            }

            let sealed_bytes = hex::decode(&disk.sealed_blob_hex)
                .map_err(|e| format!("invalid sealed keystore hex: {e}"))?;
            let mut plain_json = platform_unprotect(&sealed_bytes, &entropy)?;
            let mat: SealedKeyMaterial = serde_json::from_slice(&plain_json)
                .map_err(|_| "failed to parse unsealed keystore payload".to_string())?;
            plain_json.zeroize();

            if let (Some(expected_guid), Some(current_guid)) =
                (mat.machine_guid.as_deref(), machine_id.as_deref())
            {
                if expected_guid != current_guid {
                    return Err(
                        "hardware MachineGuid mismatch: keystore belongs to another device"
                            .to_string(),
                    );
                }
            }

            let signing_key = SigningKey::from_bytes(&mat.ed25519_seed);
            let actual_pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
            if actual_pub_hex != disk.ed25519_public_hex {
                return Err("keystore Ed25519 public key integrity check failed".to_string());
            }

            let mut effective_secret =
                derive_effective_device_secret(&mat.device_secret, passphrase);
            let hw = OsBoundHardwareProvider::from_host_and_secret_with_machine_id(
                &effective_secret,
                client_id.as_bytes(),
                machine_id.as_deref().map(str::as_bytes),
            );
            effective_secret.zeroize();

            let mut trusted_peers = HashMap::new();
            for (peer, hex_pub) in disk.trusted_peers {
                if let Ok(bytes) = hex::decode(&hex_pub) {
                    if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                        trusted_peers.insert(peer, arr);
                    }
                }
            }

            return Ok(Self {
                client_id,
                backend_label: if tpm_available {
                    format!("{}+tpm2-cng", platform_backend_name())
                } else {
                    platform_backend_name().to_string()
                },
                signing_key,
                hw,
                keystore_path: Some(file_path),
                trusted_peers,
                sealed_blob_hex: disk.sealed_blob_hex,
            });
        }

        let mut device_secret = [0u8; 32];
        let mut ed25519_seed = [0u8; 32];
        getrandom::getrandom(&mut device_secret).map_err(|e| e.to_string())?;
        getrandom::getrandom(&mut ed25519_seed).map_err(|e| e.to_string())?;

        let signing_key = SigningKey::from_bytes(&ed25519_seed);
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let mat = SealedKeyMaterial {
            device_secret,
            ed25519_seed,
            machine_guid: machine_id.clone(),
        };
        let mut mat_json = serde_json::to_vec(&mat).map_err(|e| e.to_string())?;
        let sealed_bytes = platform_protect(&mat_json, &entropy)?;
        mat_json.zeroize();

        let backend = if tpm_available {
            format!("{}+tpm2-cng", platform_backend_name())
        } else {
            platform_backend_name().to_string()
        };
        let sealed_blob_hex = hex::encode(&sealed_bytes);
        let disk = KeystoreDiskFile {
            version: 1,
            client_id: client_id.clone(),
            backend: backend.clone(),
            ed25519_public_hex: pub_hex,
            sealed_blob_hex: sealed_blob_hex.clone(),
            trusted_peers: HashMap::new(),
        };
        write_private_json(&file, &disk)?;

        let mut effective_secret = derive_effective_device_secret(&device_secret, passphrase);
        let hw = OsBoundHardwareProvider::from_host_and_secret_with_machine_id(
            &effective_secret,
            client_id.as_bytes(),
            machine_id.as_deref().map(str::as_bytes),
        );
        effective_secret.zeroize();
        device_secret.zeroize();
        ed25519_seed.zeroize();

        Ok(Self {
            client_id,
            backend_label: backend,
            signing_key,
            hw,
            keystore_path: Some(file_path),
            trusted_peers: HashMap::new(),
            sealed_blob_hex,
        })
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn backend_label(&self) -> &str {
        &self.backend_label
    }

    pub fn hardware_provider(&self) -> &OsBoundHardwareProvider {
        &self.hw
    }

    pub fn ed25519_pub(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn ed25519_pub_hex(&self) -> String {
        hex::encode(self.ed25519_pub())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn verify_signature(pub_bytes: &[u8; 32], message: &[u8], sig_bytes: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(pub_bytes) else {
            return false;
        };
        let sig = ed25519_dalek::Signature::from_bytes(sig_bytes);
        vk.verify_strict(message, &sig).is_ok()
    }

    /// Checks whether `peer_id`'s presented Ed25519 key matches the pinned key (TOFU on first sight).
    pub fn verify_or_pin_peer(&mut self, peer_id: &str, peer_pub: [u8; 32]) -> Result<(), String> {
        self.update_peer_pin(peer_id, peer_pub, false)
    }

    /// Explicitly sets/updates a pinned peer Ed25519 key after out-of-band verification.
    pub fn pin_peer_key(&mut self, peer_id: &str, peer_pub: [u8; 32]) -> Result<(), String> {
        self.update_peer_pin(peer_id, peer_pub, true)
    }

    pub fn trusted_peer_key(&self, peer_id: &str) -> Option<[u8; 32]> {
        self.trusted_peers.get(peer_id).copied()
    }

    fn update_peer_pin(
        &mut self,
        peer_id: &str,
        peer_pub: [u8; 32],
        replace: bool,
    ) -> Result<(), String> {
        VerifyingKey::from_bytes(&peer_pub)
            .map_err(|_| "invalid Ed25519 public key".to_string())?;
        if let Some(path) = &self.keystore_path {
            let file = PrivateFile::lock(path).map_err(|e| e.to_string())?;
            let bytes = fs::read(path).map_err(|e| e.to_string())?;
            let mut disk: KeystoreDiskFile =
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if disk.client_id != self.client_id
                || disk.ed25519_public_hex != self.ed25519_pub_hex()
                || disk.sealed_blob_hex != self.sealed_blob_hex
            {
                return Err("device identity changed on disk; reload the keystore".to_string());
            }
            let presented = hex::encode(peer_pub);
            let current = disk.trusted_peers.get(peer_id);
            if !replace && current.is_some_and(|pinned| pinned != &presented) {
                return Err(format!(
                    "SECURITY ALERT: Ed25519 key for '{peer_id}' changed!"
                ));
            }
            if current != Some(&presented) {
                disk.trusted_peers.insert(peer_id.to_string(), presented);
                write_private_json(&file, &disk)?;
            }
        } else if !replace
            && self
                .trusted_peers
                .get(peer_id)
                .is_some_and(|pinned| pinned != &peer_pub)
        {
            return Err(format!(
                "SECURITY ALERT: Ed25519 key for '{peer_id}' changed!"
            ));
        }
        self.trusted_peers.insert(peer_id.to_string(), peer_pub);
        Ok(())
    }
}

/// Validates a node/user identifier, preventing path traversal and control characters.
pub fn validate_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("identifier must be 1..=64 characters".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("identifier may only contain ASCII alphanumeric, '_', '-', or '.'".to_string());
    }
    if trimmed.contains("..") {
        return Err("identifier cannot contain '..'".to_string());
    }
    Ok(trimmed.to_string())
}

/// Seals a local secret (such as a cached bearer token) using the host DPAPI / OS enclave.
pub fn seal_local_secret(context: &str, secret: &[u8]) -> Result<String, String> {
    let entropy = build_dpapi_entropy("eazyconnect-config-seal", Some(context));
    let sealed = platform_protect(secret, &entropy)?;
    Ok(hex::encode(sealed))
}

/// Unseals a previously sealed local secret for `context`.
pub fn unseal_local_secret(context: &str, sealed_hex: &str) -> Result<Vec<u8>, String> {
    let raw = hex::decode(sealed_hex).map_err(|e| format!("invalid sealed secret hex: {e}"))?;
    let entropy = build_dpapi_entropy("eazyconnect-config-seal", Some(context));
    platform_unprotect(&raw, &entropy)
}

fn derive_effective_device_secret(device_secret: &[u8; 32], passphrase: Option<&str>) -> [u8; 32] {
    match passphrase.filter(|s| !s.is_empty()) {
        Some(pass) => hmac_sha256_parts(
            device_secret,
            &[b"eazyconnect-keystore-2fa-v1", pass.as_bytes()],
        ),
        None => *device_secret,
    }
}

fn build_dpapi_entropy(label: &str, passphrase: Option<&str>) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(64);
    entropy.extend_from_slice(b"eazyconnect-dpapi-entropy-v1\0");
    entropy.extend_from_slice(label.as_bytes());
    if let Some(pass) = passphrase.filter(|s| !s.is_empty()) {
        entropy.push(0);
        entropy.extend_from_slice(pass.as_bytes());
    }
    entropy
}

fn default_keystore_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return Ok(PathBuf::from(local_app_data)
                .join("EazyConnect")
                .join("keystore"));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return Ok(PathBuf::from(xdg).join("eazyconnect").join("keystore"));
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return Ok(PathBuf::from(home).join(".eazyconnect").join("keystore"));
    }
    Err("unable to determine default keystore directory; pass --keystore-dir".to_string())
}

fn write_private_json(file: &PrivateFile, disk: &KeystoreDiskFile) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(disk).map_err(|e| e.to_string())?;
    file.write(&json)
        .map_err(|e| format!("failed to write keystore: {e}"))
}

#[cfg(windows)]
fn platform_backend_name() -> &'static str {
    "windows-dpapi"
}

#[cfg(not(windows))]
fn platform_backend_name() -> &'static str {
    "os-keyring"
}

/// Reads the OS-unique machine identifier (`MachineGuid` from Windows Registry, `/etc/machine-id` on Unix).
#[cfg(windows)]
pub fn detect_os_machine_id() -> Option<String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0"
        .encode_utf16()
        .collect();
    let value_name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: Null-terminated UTF-16 subkey name and output handle pointer.
    let status =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS {
        return None;
    }

    let mut data_type = 0u32;
    let mut byte_len = 256u32;
    let mut buf = vec![0u8; byte_len as usize];
    // SAFETY: Valid open HKEY with sized buffer; handle is closed immediately after query.
    let q_status = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut data_type,
            buf.as_mut_ptr(),
            &mut byte_len,
        )
    };
    // SAFETY: Valid open handle from RegOpenKeyExW.
    unsafe {
        RegCloseKey(hkey);
    }
    if q_status != ERROR_SUCCESS || data_type != REG_SZ || byte_len < 2 {
        return None;
    }
    let words_len = (byte_len as usize / 2).min(buf.len() / 2);
    let (chunks, _) = buf[..words_len * 2].as_chunks::<2>();
    let words: Vec<u16> = chunks
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&w| w != 0)
        .collect();
    let guid = String::from_utf16_lossy(&words);
    if guid.trim().is_empty() {
        None
    } else {
        Some(guid)
    }
}

#[cfg(not(windows))]
pub fn detect_os_machine_id() -> Option<String> {
    fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Probes availability of Windows TPM 2.0 CNG Platform Crypto Provider (or `/dev/tpmrm0` on Unix).
#[cfg(windows)]
pub fn detect_tpm_cng() -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        NCryptFreeObject, NCryptOpenStorageProvider, NCRYPT_HANDLE, NCRYPT_PROV_HANDLE,
    };
    let prov_name: Vec<u16> = "Microsoft Platform Crypto Provider\0"
        .encode_utf16()
        .collect();
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: Valid null-terminated provider name and output handle pointer.
    let status = unsafe { NCryptOpenStorageProvider(&mut prov, prov_name.as_ptr(), 0) };
    if status == 0 && prov != 0 {
        // SAFETY: Valid provider handle returned by NCryptOpenStorageProvider.
        unsafe {
            NCryptFreeObject(prov as NCRYPT_HANDLE);
        }
        true
    } else {
        false
    }
}

#[cfg(not(windows))]
pub fn detect_tpm_cng() -> bool {
    Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists()
}

#[cfg(windows)]
fn platform_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut pt = plaintext.to_vec();
    let mut ent = entropy.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: pt.len() as u32,
        pbData: pt.as_mut_ptr(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent.len() as u32,
        pbData: ent.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: Blobs point to valid aligned buffers; out_blob.pbData is freed via LocalFree below.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            &ent_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    pt.zeroize();
    ent.zeroize();

    if ok == 0 || out_blob.pbData.is_null() {
        return Err("Windows DPAPI CryptProtectData failed".to_string());
    }
    // SAFETY: out_blob.pbData is valid for out_blob.cbData bytes until LocalFree.
    let sealed =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec() };
    // SAFETY: out_blob.pbData was allocated by CryptProtectData.
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(sealed)
}

#[cfg(windows)]
fn platform_unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut ct = ciphertext.to_vec();
    let mut ent = entropy.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: ct.len() as u32,
        pbData: ct.as_mut_ptr(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent.len() as u32,
        pbData: ent.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: Blobs point to valid aligned buffers; out_blob.pbData is zeroized and freed via LocalFree.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &ent_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    ct.zeroize();
    ent.zeroize();

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(
            "Windows DPAPI CryptUnprotectData rejected sealed data (wrong device/user/passphrase)"
                .to_string(),
        );
    }
    // SAFETY: out_blob.pbData is valid for out_blob.cbData bytes; zeroized before LocalFree.
    let plain = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let out = slice.to_vec();
        slice.zeroize();
        out
    };
    // SAFETY: out_blob.pbData was allocated by CryptUnprotectData.
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(plain)
}

#[cfg(not(windows))]
fn platform_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    let key = account_wrapping_key(true)?;
    seal_with_account_key(&key, plaintext, entropy)
}

#[cfg(not(windows))]
fn platform_unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    let payload = parse_keyring_seal(ciphertext)?;
    let key = account_wrapping_key(false)?;
    open_with_account_key(&key, payload, entropy)
}

// Use an explicit format marker to reject legacy machine-ID seals before key lookup.
#[cfg(any(not(windows), test))]
const KEYRING_SEAL: &[u8] = b"eazyconnect-keyring-v1\0";

#[cfg(any(not(windows), test))]
fn parse_keyring_seal(ciphertext: &[u8]) -> Result<&[u8], String> {
    let payload = ciphertext.strip_prefix(KEYRING_SEAL).ok_or_else(|| {
        "unsupported or legacy machine-ID seal; preserve the original, recover vault data with the previous version and re-enroll with a new identity".to_string()
    })?;
    if payload.len() < 24 + 16 {
        return Err("truncated keyring seal".to_string());
    }
    Ok(payload)
}

#[cfg(any(not(windows), test))]
fn seal_with_account_key(
    root: &[u8; 32],
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, String> {
    let key = zeroize::Zeroizing::new(hmac_sha256_parts(root, &[KEYRING_SEAL, context]));
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let ciphertext = cubehash_core::primitives::aead_seal(&key, &nonce, KEYRING_SEAL, plaintext)
        .map_err(|e| e.to_string())?;
    Ok([KEYRING_SEAL, &nonce, &ciphertext].concat())
}

#[cfg(any(not(windows), test))]
fn open_with_account_key(
    root: &[u8; 32],
    payload: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, String> {
    let key = zeroize::Zeroizing::new(hmac_sha256_parts(root, &[KEYRING_SEAL, context]));
    let (nonce, ciphertext) = payload
        .split_at_checked(24)
        .ok_or("truncated keyring nonce")?;
    cubehash_core::primitives::aead_open(
        &key,
        nonce.try_into().map_err(|_| "invalid nonce")?,
        KEYRING_SEAL,
        ciphertext,
    )
    .map_err(|_| "account key or secret context mismatch".to_string())
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "macos",
    target_os = "ios"
))]
fn account_wrapping_key(create: bool) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;

    // A common lock and the matching keyring account serialize first use even
    // when processes use different application config or identity directories.
    let home = std::env::var_os("HOME").ok_or("HOME required for keyring storage")?;
    let home = fs::canonicalize(home).map_err(|e| format!("unable to locate account home: {e}"))?;
    let account = hex::encode(Sha256::digest(home.as_os_str().as_bytes()));
    let _lock = PrivateFile::lock(&home.join(".eazyconnect").join("keyring-root"))
        .map_err(|e| format!("failed to lock keyring initialization: {e}"))?;
    let entry = keyring::Entry::new("eazyconnect.wrapping-key.v1", &account)
        .map_err(|e| format!("OS keyring unavailable: {e}"))?;
    match entry.get_secret() {
        Ok(raw) => {
            let raw = zeroize::Zeroizing::new(raw);
            let key: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| "invalid OS keyring key length")?;
            Ok(zeroize::Zeroizing::new(key))
        }
        Err(keyring::Error::NoEntry) if create => {
            let mut key = zeroize::Zeroizing::new([0u8; 32]);
            getrandom::getrandom(key.as_mut()).map_err(|e| e.to_string())?;
            entry
                .set_secret(key.as_ref())
                .map_err(|e| format!("cannot save OS keyring secret: {e}"))?;
            Ok(key)
        }
        Err(e) => Err(format!("OS keyring secret unavailable: {e}")),
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "macos",
    target_os = "ios"
)))]
fn account_wrapping_key(_: bool) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    Err("no supported OS credential store on this platform".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cubehash_core::HardwareProvider;

    #[test]
    fn concurrent_identity_creation_preserves_one_key_and_all_peer_pins() {
        let directory = tempfile::tempdir().unwrap();
        let start = std::sync::Barrier::new(4);
        let records = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for index in 0..4 {
                let dir = directory.path();
                let barrier = &start;
                workers.push(scope.spawn(move || {
                    barrier.wait();
                    let mut identity =
                        DeviceIdentity::load_or_create("shared", Some(dir), None).unwrap();
                    let peer = format!("peer-{index}");
                    let key = DeviceIdentity::ephemeral_csprng(&peer)
                        .unwrap()
                        .ed25519_pub();
                    identity.verify_or_pin_peer(&peer, key).unwrap();
                    (identity.ed25519_pub(), peer, key)
                }));
            }
            workers
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        let stored =
            DeviceIdentity::load_or_create("shared", Some(directory.path()), None).unwrap();
        for (identity, peer, key) in records {
            assert_eq!(stored.ed25519_pub(), identity);
            assert_eq!(stored.trusted_peer_key(&peer), Some(key));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(stored.keystore_path.unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn unix_seals_require_the_original_account_key_and_context() {
        let secret = b"client key";
        let root = [17; 32];
        let sealed = seal_with_account_key(&root, secret, b"vault").unwrap();
        let payload = parse_keyring_seal(&sealed).unwrap();
        assert_eq!(
            open_with_account_key(&root, payload, b"vault").unwrap(),
            secret
        );
        assert!(open_with_account_key(&[42; 32], payload, b"vault").is_err());
        assert!(open_with_account_key(&root, payload, b"identity").is_err());
        assert!(parse_keyring_seal(KEYRING_SEAL).is_err());
        assert!(parse_keyring_seal(&[0; 72]).unwrap_err().contains("legacy"));
    }

    #[cfg(not(windows))]
    #[test]
    fn legacy_identity_is_left_intact_for_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join(format!("{}.eazyconnect-id.json", hex::encode("legacy")));
        let original = serde_json::to_vec(&KeystoreDiskFile {
            version: 1,
            client_id: "legacy".into(),
            backend: "host-bound".into(),
            ed25519_public_hex: hex::encode([0; 32]),
            sealed_blob_hex: hex::encode([0; 72]),
            trusted_peers: HashMap::new(),
        })
        .unwrap();
        fs::write(&path, &original).unwrap();
        let err = DeviceIdentity::load_or_create("legacy", Some(directory.path()), None)
            .err()
            .expect("legacy seal requires explicit recovery");
        assert!(err.contains("legacy"));
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    fn test_dpapi_keystore_persistence_and_tofu_pins() {
        let unique = format!(
            "eazy_hw_ks_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        let mut id1 = DeviceIdentity::load_or_create("node-alpha", Some(&dir), Some("pin-99"))
            .expect("create keystore");
        let pub1 = id1.ed25519_pub();
        let hw1 = id1.hardware_provider().device_hw_id();

        let peer_a = DeviceIdentity::ephemeral_csprng("peer-b").unwrap();
        let peer_b = DeviceIdentity::ephemeral_csprng("peer-b").unwrap();
        id1.verify_or_pin_peer("peer-b", peer_a.ed25519_pub())
            .expect("pin peer-b");

        let mut id2 = DeviceIdentity::load_or_create("node-alpha", Some(&dir), Some("pin-99"))
            .expect("reload keystore");
        assert_eq!(id2.ed25519_pub(), pub1);
        assert_eq!(id2.hardware_provider().device_hw_id(), hw1);
        assert!(id2
            .verify_or_pin_peer("peer-b", peer_a.ed25519_pub())
            .is_ok());
        assert!(id2
            .verify_or_pin_peer("peer-b", peer_b.ed25519_pub())
            .is_err());

        assert!(DeviceIdentity::load_or_create("node-alpha", Some(&dir), Some("wrong")).is_err());

        let sealed = seal_local_secret("token-ctx", b"super-secret-bearer").unwrap();
        let unsealed = unseal_local_secret("token-ctx", &sealed).unwrap();
        assert_eq!(unsealed, b"super-secret-bearer");
        assert!(unseal_local_secret("other-ctx", &sealed).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_identifier_validation_rejects_traversal() {
        assert!(validate_id("../etc").is_err());
        assert!(validate_id("").is_err());
        assert!(validate_id("valid-node_01.lan").is_ok());
    }
}
