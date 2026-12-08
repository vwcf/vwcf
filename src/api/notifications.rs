// Live sync over WebSockets and the push relay are not ported yet. Clients pick up changes
// when they sync. `Notify` keeps upstream's methods so handlers stay unchanged; they do nothing.

use axum::{extract::FromRequestParts, http::request::Parts};

use crate::db::{
    DbConn,
    models::{Cipher, CollectionId, Device, Folder, PushId, User, UserId},
};

pub struct Notify;

impl<S: Send + Sync> FromRequestParts<S> for Notify {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(_parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Notify)
    }
}

impl Notify {
    pub async fn send_logout(&self, _user: &User, _acting_device: Option<&Device>, _conn: &DbConn) {}

    pub async fn send_user_update(&self, _ut: UpdateType, _user: &User, _push_uuid: Option<&PushId>, _conn: &DbConn) {}

    pub async fn send_folder_update(&self, _ut: UpdateType, _folder: &Folder, _device: &Device, _conn: &DbConn) {}

    pub async fn send_cipher_update(
        &self,
        _ut: UpdateType,
        _cipher: &Cipher,
        _user_ids: &[UserId],
        _device: &Device,
        _collection_uuids: Option<Vec<CollectionId>>,
        _conn: &DbConn,
    ) {
    }
}

// https://github.com/bitwarden/server/blob/375af7c43b10d9da03525d41452f95de3f921541/src/Core/Enums/PushType.cs
#[derive(Copy, Clone, Eq, PartialEq)]
#[allow(dead_code, reason = "All upstream update types, not every one is sent yet")]
pub enum UpdateType {
    SyncCipherUpdate = 0,
    SyncCipherCreate = 1,
    SyncLoginDelete = 2,
    SyncFolderDelete = 3,
    SyncCiphers = 4,

    SyncVault = 5,
    SyncOrgKeys = 6,
    SyncFolderCreate = 7,
    SyncFolderUpdate = 8,
    // SyncCipherDelete = 9, // Redirects to `SyncLoginDelete` on upstream
    SyncSettings = 10,

    LogOut = 11,

    SyncSendCreate = 12,
    SyncSendUpdate = 13,
    SyncSendDelete = 14,

    AuthRequest = 15,
    AuthRequestResponse = 16,

    // SyncOrganizations = 17, // Not supported
    // SyncOrganizationStatusChanged = 18, // Not supported
    // SyncOrganizationCollectionSettingChanged = 19, // Not supported

    // Notification = 20, // Not supported
    // NotificationStatus = 21, // Not supported

    // RefreshSecurityTasks = 22, // Not supported
    None = 100,
}
