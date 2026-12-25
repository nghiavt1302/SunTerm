//! macOS Keychain integration for Touch ID / quick unlock.
//!
//! On unsigned dev builds or headless CI environments, Keychain calls may fail
//! with errSecMissingEntitlement / errSecInteractionNotAllowed. All errors are
//! returned gracefully as `VaultError::Keychain`.

use zeroize::Zeroize;

use crate::crypto::{DataKey, KEY_LEN};
use crate::error::{VaultError, VaultResult};

const KEYCHAIN_SERVICE: &str = "com.terminalclient.vault";
const KEYCHAIN_ACCOUNT: &str = "vault-dek";

#[cfg(target_os = "macos")]
mod platform {
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    use super::*;

    pub fn store_dek_in_keychain(dek: &DataKey) -> VaultResult<()> {
        set_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, dek.as_bytes())
            .map_err(|e| VaultError::Keychain(format!("failed to store DEK in Keychain: {e}")))
    }

    pub fn load_dek_from_keychain() -> VaultResult<DataKey> {
        let mut raw = get_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
            .map_err(|e| VaultError::Keychain(format!("failed to load DEK from Keychain: {e}")))?;
        if raw.len() != KEY_LEN {
            raw.zeroize();
            return Err(VaultError::Keychain(format!(
                "unexpected DEK length in Keychain: {}",
                raw.len()
            )));
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&raw);
        raw.zeroize();
        Ok(DataKey::from_bytes(bytes))
    }

    pub fn delete_dek_from_keychain() -> VaultResult<()> {
        delete_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
            .map_err(|e| VaultError::Keychain(format!("failed to delete DEK from Keychain: {e}")))
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use super::*;

    pub fn store_dek_in_keychain(_dek: &DataKey) -> VaultResult<()> {
        Err(VaultError::Keychain(
            "Keychain unlock is only supported on macOS".into(),
        ))
    }

    pub fn load_dek_from_keychain() -> VaultResult<DataKey> {
        Err(VaultError::Keychain(
            "Keychain unlock is only supported on macOS".into(),
        ))
    }

    pub fn delete_dek_from_keychain() -> VaultResult<()> {
        Err(VaultError::Keychain(
            "Keychain unlock is only supported on macOS".into(),
        ))
    }
}

pub use platform::{delete_dek_from_keychain, load_dek_from_keychain, store_dek_in_keychain};
