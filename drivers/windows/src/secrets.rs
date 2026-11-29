//! Win32 Windows Credential Manager `SecretStoreBackend` (`blackveil/*` prefix).
//!
//! Security invariants (`docs/API.md` §4.1–§4.2):
//! - Strictly scoped under `blackveil/` target prefix.
//! - Never logs credential values.

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    OkResult, SecretDeleteParams, SecretDeleteResult, SecretGetParams, SecretGetResult,
    SecretListKeysResult, SecretSetParams,
};
use blackveil_driver_common::traits::SecretStoreBackend;
use windows::Win32::Foundation::ERROR_NOT_FOUND;
use windows::Win32::Security::Credentials::{
    CRED_ENUMERATE_FLAGS, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW,
    CredEnumerateW, CredFree, CredReadW, CredWriteW,
};
use windows::core::{PCWSTR, PWSTR};

const TARGET_PREFIX: &str = "blackveil/";
const MAX_KEY_LEN: usize = 256;
const MAX_CRED_BLOB_BYTES: usize = 2560;

/// Windows Credential Manager vault scoped to `blackveil/*`.
#[derive(Default)]
pub struct WindowsSecretStore;

impl WindowsSecretStore {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

fn validate_key(key: &str) -> DriverResult<()> {
    if key.is_empty()
        || key.len() > MAX_KEY_LEN
        || key.starts_with(TARGET_PREFIX)
        || key.contains('\0')
        || key.contains('*')
        || key.contains('?')
        || key.chars().any(char::is_control)
    {
        return Err(DriverError::InvalidParams(
            "invalid secret key: expected 1..=256 non-wildcard characters without 'blackveil/' prefix".to_owned(),
        ));
    }
    Ok(())
}

fn to_wide_target(key: &str) -> DriverResult<Vec<u16>> {
    validate_key(key)?;
    let full = format!("{TARGET_PREFIX}{key}");
    Ok(full.encode_utf16().chain(std::iter::once(0)).collect())
}

fn is_not_found(err: &windows::core::Error) -> bool {
    err.code() == ERROR_NOT_FOUND.to_hresult()
}

/// Converts a null-terminated `PWSTR` into a Rust `String`.
///
/// # Safety
/// `ptr` must be non-null and point to a valid null-terminated UTF-16 buffer.
unsafe fn pwstr_to_string(ptr: PWSTR) -> DriverResult<String> {
    if ptr.is_null() {
        return Err(DriverError::CredentialStoreError(
            "credential target name pointer was null".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `ptr` points to a null-terminated UTF-16 string.
    let len = unsafe {
        let mut cur = ptr.0;
        let mut count = 0usize;
        while *cur != 0 {
            cur = cur.add(1);
            count += 1;
        }
        count
    };
    // SAFETY: `ptr.0` is valid for `len` u16 elements per the scan above.
    let slice = unsafe { std::slice::from_raw_parts(ptr.0, len) };
    String::from_utf16(slice).map_err(|err| DriverError::CredentialStoreError(err.to_string()))
}

impl SecretStoreBackend for WindowsSecretStore {
    fn get(&self, params: SecretGetParams) -> DriverResult<SecretGetResult> {
        let target_wide = to_wide_target(&params.key)?;
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();

        // SAFETY: `target_wide` is null-terminated UTF-16 and `cred_ptr` is a valid out-pointer.
        let res = unsafe {
            CredReadW(
                PCWSTR(target_wide.as_ptr()),
                CRED_TYPE_GENERIC,
                Some(0),
                &mut cred_ptr,
            )
        };

        if let Err(err) = res {
            if is_not_found(&err) {
                return Ok(SecretGetResult {
                    found: false,
                    value: None,
                });
            }
            return Err(DriverError::CredentialStoreError(err.to_string()));
        }

        if cred_ptr.is_null() {
            return Ok(SecretGetResult {
                found: false,
                value: None,
            });
        }

        // SAFETY: `CredReadW` succeeded and returned a valid heap-allocated `CREDENTIALW`
        // freed unconditionally below via `CredFree`.
        let parsed = unsafe {
            let cred = &*cred_ptr;
            let bytes = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
            };
            let result = String::from_utf8(bytes.to_vec())
                .map_err(|err| DriverError::CredentialStoreError(err.to_string()));
            CredFree(cred_ptr.cast());
            result
        }?;

        Ok(SecretGetResult {
            found: true,
            value: Some(parsed),
        })
    }

    fn set(&self, params: SecretSetParams) -> DriverResult<OkResult> {
        let mut target_wide = to_wide_target(&params.key)?;
        let mut blob = params.value.into_bytes();
        if blob.len() > MAX_CRED_BLOB_BYTES {
            return Err(DriverError::CredentialStoreError(format!(
                "secret value exceeds Windows Credential Manager {MAX_CRED_BLOB_BYTES}-byte limit"
            )));
        }

        let blob_size = u32::try_from(blob.len())
            .map_err(|err| DriverError::CredentialStoreError(err.to_string()))?;

        let mut user_wide: Vec<u16> = "blackveil"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let cred = CREDENTIALW {
            Flags: Default::default(),
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR(target_wide.as_mut_ptr()),
            Comment: PWSTR::null(),
            LastWritten: Default::default(),
            CredentialBlobSize: blob_size,
            CredentialBlob: if blob.is_empty() {
                std::ptr::null_mut()
            } else {
                blob.as_mut_ptr()
            },
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: PWSTR::null(),
            UserName: PWSTR(user_wide.as_mut_ptr()),
        };

        // SAFETY: `cred` and all referenced buffers (`target_wide`, `blob`, `user_wide`) remain
        // valid and pinned in place for the duration of the synchronous `CredWriteW` call.
        unsafe { CredWriteW(&cred, 0) }
            .map_err(|err| DriverError::CredentialStoreError(err.to_string()))?;

        Ok(OkResult::success())
    }

    fn delete(&self, params: SecretDeleteParams) -> DriverResult<SecretDeleteResult> {
        let target_wide = to_wide_target(&params.key)?;

        // SAFETY: `target_wide` is a valid null-terminated UTF-16 string.
        let res = unsafe { CredDeleteW(PCWSTR(target_wide.as_ptr()), CRED_TYPE_GENERIC, Some(0)) };
        match res {
            Ok(()) => Ok(SecretDeleteResult { deleted: true }),
            Err(err) if is_not_found(&err) => Ok(SecretDeleteResult { deleted: false }),
            Err(err) => Err(DriverError::CredentialStoreError(err.to_string())),
        }
    }

    fn list_keys(&self) -> DriverResult<SecretListKeysResult> {
        let filter: Vec<u16> = format!("{TARGET_PREFIX}*")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut count: u32 = 0;
        let mut creds_ptr: *mut *mut CREDENTIALW = std::ptr::null_mut();

        // SAFETY: `filter` is null-terminated UTF-16; `count` and `creds_ptr` are valid out-params.
        let res = unsafe {
            CredEnumerateW(
                PCWSTR(filter.as_ptr()),
                Some(CRED_ENUMERATE_FLAGS(0)),
                &mut count,
                &mut creds_ptr,
            )
        };

        if let Err(err) = res {
            if is_not_found(&err) {
                return Ok(SecretListKeysResult { keys: Vec::new() });
            }
            return Err(DriverError::CredentialStoreError(err.to_string()));
        }

        if creds_ptr.is_null() || count == 0 {
            if !creds_ptr.is_null() {
                // SAFETY: `creds_ptr` was allocated by `CredEnumerateW`.
                unsafe { CredFree(creds_ptr.cast()) };
            }
            return Ok(SecretListKeysResult { keys: Vec::new() });
        }

        let mut keys = Vec::with_capacity(count as usize);
        // SAFETY: `CredEnumerateW` returned `count` valid `*mut CREDENTIALW` entries freed below.
        let parse_res: DriverResult<()> = unsafe {
            let entries = std::slice::from_raw_parts(creds_ptr, count as usize);
            for &entry_ptr in entries {
                if entry_ptr.is_null() {
                    continue;
                }
                let target = pwstr_to_string((*entry_ptr).TargetName)?;
                if let Some(stripped) = target.strip_prefix(TARGET_PREFIX) {
                    keys.push(stripped.to_owned());
                }
            }
            CredFree(creds_ptr.cast());
            Ok(())
        };
        parse_res?;
        keys.sort();

        Ok(SecretListKeysResult { keys })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_store_round_trip_with_unique_temp_key() {
        let store = WindowsSecretStore::new();
        let pid = std::process::id();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let key = format!("__bv_test_{pid}_{nonce}");
        let secret_value = "bv-test-secret-value-123";

        // Ensure cleanup even on assertion failure via a drop guard.
        struct CleanupGuard<'a>(&'a WindowsSecretStore, String);
        impl Drop for CleanupGuard<'_> {
            fn drop(&mut self) {
                let _ = self.0.delete(SecretDeleteParams {
                    key: self.1.clone(),
                });
            }
        }
        let _guard = CleanupGuard(&store, key.clone());

        store
            .set(SecretSetParams {
                key: key.clone(),
                value: secret_value.to_owned(),
            })
            .expect("secret.set should succeed");

        let got = store
            .get(SecretGetParams { key: key.clone() })
            .expect("secret.get should succeed");
        assert!(got.found);
        assert_eq!(got.value.as_deref(), Some(secret_value));

        let listed = store.list_keys().expect("secret.list_keys should succeed");
        assert!(listed.keys.contains(&key));

        let deleted = store
            .delete(SecretDeleteParams { key: key.clone() })
            .expect("secret.delete should succeed");
        assert!(deleted.deleted);

        let after_delete = store
            .get(SecretGetParams { key })
            .expect("secret.get after delete should succeed");
        assert!(!after_delete.found);
        assert_eq!(after_delete.value, None);
    }

    #[test]
    fn secret_store_rejects_invalid_keys() {
        let store = WindowsSecretStore::new();
        assert!(store.get(SecretGetParams { key: String::new() }).is_err());
        assert!(
            store
                .get(SecretGetParams {
                    key: "blackveil/foo".to_owned()
                })
                .is_err()
        );
        assert!(
            store
                .get(SecretGetParams {
                    key: "bad*key".to_owned()
                })
                .is_err()
        );
    }
}
