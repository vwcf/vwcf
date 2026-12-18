//! Object storage for encrypted cipher attachments and file Sends on Cloudflare R2.
//!
//! The R2 bucket binding (`STORAGE`) is opt-in in `wrangler.jsonc` so deployments on a card-free
//! Workers Free account keep working for personal vaults and text Sends.

use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::Response,
};
use worker::{
    Bucket, MultipartUpload, ResponseBody, UploadedPart,
    send::{SendFuture, SendWrapper},
};

use crate::{
    api::{ApiResult, EmptyResult},
    db::models::{AttachmentId, CipherId, SendFileId, SendId},
    error::MapResult,
};

const STORAGE_BINDING: &str = "STORAGE";
/// Part size for R2 multipart uploads (10 MiB, >= R2's 5 MiB minimum). Files up to this size use
/// a single `put`, and larger files stream in exact 10 MiB parts to cut R2 Class A ops in half
/// while keeping peak isolate memory well below Workers' 128 MiB cap.
const MULTIPART_PART_SIZE: usize = 10 * 1024 * 1024;
/// Maximum keys accepted by R2 `delete_multiple` in a single call.
const DELETE_BATCH_SIZE: usize = 1000;

/// Extension carrying a native Workers `ReadableStream` directly to `#[event(fetch)]`, so R2
/// downloads stream zero-copy without copying bytes through WASM or consuming Worker CPU.
#[derive(Clone)]
pub struct RawStreamBody(SendWrapper<web_sys::ReadableStream>);

impl RawStreamBody {
    pub fn into_inner(self) -> web_sys::ReadableStream {
        self.0.0
    }
}

pub fn is_configured() -> bool {
    crate::env().bucket(STORAGE_BINDING).is_ok()
}

pub fn require_configured() -> EmptyResult {
    drop(bucket()?);
    Ok(())
}

pub fn bucket() -> ApiResult<Bucket> {
    crate::env().bucket(STORAGE_BINDING).map_err(|_| {
        crate::Error::new_msg(
            "File storage (R2) is not configured. Bind an R2 bucket as `STORAGE` to use attachments and file Sends.",
        )
    })
}

pub async fn exists(bucket: &Bucket, key: &str) -> ApiResult<bool> {
    let key = key.to_owned();
    SendFuture::new(async move { bucket.head(key).await })
        .await
        .map(|obj| obj.is_some())
        .map_res("Error checking stored file")
}

fn is_safe_key_segment(seg: &str) -> bool {
    !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_storage_prefix(prefix: &str) -> bool {
    let rest = prefix.strip_prefix("sends/").or_else(|| prefix.strip_prefix("attachments/"));
    let Some(rest) = rest else {
        return false;
    };
    let Some(id) = rest.strip_suffix('/') else {
        return false;
    };
    is_safe_key_segment(id)
}

fn is_valid_storage_key(key: &str) -> bool {
    let rest = key.strip_prefix("sends/").or_else(|| key.strip_prefix("attachments/"));
    let Some(rest) = rest else {
        return false;
    };
    let Some((owner_id, file_id)) = rest.split_once('/') else {
        return false;
    };
    is_safe_key_segment(owner_id) && is_safe_key_segment(file_id)
}

pub fn attachment_key(cipher_id: &CipherId, file_id: &AttachmentId) -> String {
    debug_assert!(is_safe_key_segment(cipher_id.as_ref()) && is_safe_key_segment(file_id.as_ref()));
    format!("attachments/{cipher_id}/{file_id}")
}

pub fn send_key(send_id: &SendId, file_id: &SendFileId) -> String {
    debug_assert!(is_safe_key_segment(send_id.as_ref()) && is_safe_key_segment(file_id.as_ref()));
    format!("sends/{send_id}/{file_id}")
}

pub fn send_prefix(send_id: &SendId) -> String {
    debug_assert!(is_safe_key_segment(send_id.as_ref()));
    format!("sends/{send_id}/")
}

/// Feeds incoming bytes into a fixed-size chunk buffer and returns any complete parts that should
/// be uploaded before keeping the trailing remainder.
///
/// Only flushes when total buffered bytes strictly exceed `part_size`, so files `<= part_size`
/// stay in `buf` for a single `put` and larger files produce equal-sized non-final parts with a
/// non-empty final part (matching R2's multipart rules).
fn push_into_parts(buf: &mut Vec<u8>, mut chunk: &[u8], part_size: usize) -> Vec<Vec<u8>> {
    let mut ready = Vec::new();
    while buf.len() + chunk.len() > part_size {
        let need = part_size - buf.len();
        buf.extend_from_slice(&chunk[..need]);
        chunk = &chunk[need..];
        ready.push(std::mem::replace(buf, Vec::with_capacity(part_size)));
    }
    buf.extend_from_slice(chunk);
    ready
}

/// Stages an upload to R2 so nothing becomes visible until [`StagedUpload::finish`] is called.
/// Callers must call [`StagedUpload::abort`] on any validation error after streaming starts.
pub struct StagedUpload {
    bucket: SendWrapper<Bucket>,
    key: String,
    max_bytes: u64,
    overwrite: bool,
    total_bytes: u64,
    buf: Vec<u8>,
    multipart: Option<SendWrapper<MultipartUpload>>,
    parts: Vec<SendWrapper<UploadedPart>>,
    next_part_number: u16,
}

impl StagedUpload {
    pub fn new(bucket: Bucket, key: String, max_bytes: u64) -> Self {
        Self::with_overwrite(bucket, key, max_bytes, true)
    }

    pub fn new_create_only(bucket: Bucket, key: String, max_bytes: u64) -> Self {
        Self::with_overwrite(bucket, key, max_bytes, false)
    }

    fn with_overwrite(bucket: Bucket, key: String, max_bytes: u64, overwrite: bool) -> Self {
        Self {
            bucket: SendWrapper::new(bucket),
            key,
            max_bytes,
            overwrite,
            total_bytes: 0,
            buf: Vec::new(),
            multipart: None,
            parts: Vec::new(),
            next_part_number: 1,
        }
    }

    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Appends a chunk, returning `Ok(false)` without writing if adding it would exceed `max_bytes`.
    pub async fn write_chunk(&mut self, chunk: &[u8]) -> ApiResult<bool> {
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let Some(next_total) = self.total_bytes.checked_add(chunk_len) else {
            return Ok(false);
        };
        if next_total > self.max_bytes {
            return Ok(false);
        }
        self.total_bytes = next_total;

        let ready_parts = push_into_parts(&mut self.buf, chunk, MULTIPART_PART_SIZE);
        for part in ready_parts {
            self.upload_part(part).await?;
        }
        Ok(true)
    }

    async fn upload_part(&mut self, data: Vec<u8>) -> EmptyResult {
        if self.multipart.is_none() {
            let bucket = &self.bucket.0;
            let key = &self.key;
            let upload = SendFuture::new(async move { bucket.create_multipart_upload(key).execute().await })
                .await
                .map_res("Error starting file upload")?;
            self.multipart = Some(SendWrapper::new(upload));
        }

        let part_number = self.next_part_number;
        let Some(next) = part_number.checked_add(1) else {
            err!("Upload exceeded maximum number of parts");
        };
        self.next_part_number = next;

        let upload = &self.multipart.as_ref().expect("multipart initialized above").0;
        let uploaded = SendFuture::new(async move { upload.upload_part(part_number, data).await })
            .await
            .map_res("Error uploading file part")?;
        self.parts.push(SendWrapper::new(uploaded));
        Ok(())
    }

    /// Commits the staged upload to R2 so the object becomes readable.
    pub async fn finish(mut self) -> EmptyResult {
        if self.multipart.is_some() {
            if !self.buf.is_empty() {
                let tail = std::mem::take(&mut self.buf);
                if let Err(e) = self.upload_part(tail).await {
                    self.abort().await;
                    return Err(e);
                }
            }
            if !self.overwrite {
                // R2's `R2MultipartUpload.complete` API does not support `onlyIf`; re-checking
                // right before completion narrows the overwrite window for >5 MiB uploads
                // (<=5 MiB single-part uploads enforce atomic `etag_does_not_match("*")` below).
                match exists(&self.bucket.0, &self.key).await {
                    Ok(false) => {}
                    Ok(true) => {
                        self.abort().await;
                        err!("File already exists");
                    }
                    Err(e) => {
                        self.abort().await;
                        return Err(e);
                    }
                }
            }
            let upload = self.multipart.take().expect("checked above").0;
            let parts: Vec<UploadedPart> = self.parts.into_iter().map(|p| p.0).collect();
            let bucket = self.bucket.0;
            let key = self.key;
            SendFuture::new(async move {
                let upload_id = upload.upload_id().await;
                if let Err(e) = upload.complete(parts).await {
                    if let Ok(resumed) = bucket.resume_multipart_upload(key.clone(), upload_id)
                        && let Err(abort_err) = resumed.abort().await
                    {
                        warn!("Error aborting R2 multipart upload for '{key}' after complete failure: {abort_err:?}");
                    }
                    return Err(e);
                }
                Ok(())
            })
            .await
            .map_res("Error completing file upload")?;
        } else {
            let bucket = self.bucket.0;
            let key = self.key;
            let data = self.buf;
            let overwrite = self.overwrite;
            let written = SendFuture::new(async move {
                let mut req = bucket.put(key, data);
                if !overwrite {
                    req = req.only_if(worker::Conditional {
                        etag_does_not_match: Some("*".to_owned()),
                        ..Default::default()
                    });
                }
                req.execute().await
            })
            .await
            .map_res("Error saving file")?;
            if !overwrite && written.is_none() {
                err!("File already exists");
            }
        }
        Ok(())
    }

    /// Discards any in-progress R2 multipart upload. Safe to call unconditionally on error paths.
    pub async fn abort(mut self) {
        if let Some(upload) = self.multipart.take() {
            let upload = upload.0;
            if let Err(e) = SendFuture::new(async move { upload.abort().await }).await {
                warn!("Error aborting R2 multipart upload for '{}': {e:?}", self.key);
            }
        }
    }
}

/// Streams a multipart field directly into a [`StagedUpload`], aborting the upload on any error
/// or size-limit overflow. Returns `Ok(Some(staged))` on success, or `Ok(None)` if the field
/// exceeded `staged.max_bytes`.
pub async fn stream_multipart_field(
    field: &mut multer::Field<'_>,
    mut staged: StagedUpload,
) -> ApiResult<Option<StagedUpload>> {
    loop {
        match SendFuture::new(field.chunk()).await {
            Ok(Some(chunk)) => match staged.write_chunk(&chunk).await {
                Ok(true) => {}
                Ok(false) => {
                    staged.abort().await;
                    return Ok(None);
                }
                Err(e) => {
                    staged.abort().await;
                    return Err(e);
                }
            },
            Ok(None) => return Ok(Some(staged)),
            Err(e) => {
                staged.abort().await;
                return Err(crate::Error::new("Error reading uploaded file", e.to_string()));
            }
        }
    }
}

/// Fetches an object (or metadata for `HEAD`) from R2 and builds a zero-copy streaming HTTP response.
pub async fn get_download_response(key: &str, head_only: bool) -> Option<Response> {
    if !is_valid_storage_key(key) {
        warn!("Refusing to download invalid R2 storage key '{}'", key.escape_debug());
        return None;
    }
    let bucket = crate::env().bucket(STORAGE_BINDING).ok()?;
    let key_owned = key.to_owned();

    let (size, body) = if head_only {
        let object = match SendFuture::new(async move { bucket.head(key_owned).await }).await {
            Ok(Some(obj)) => obj,
            Ok(None) => return None,
            Err(e) => {
                warn!("Error checking R2 object '{key}': {e:?}");
                return None;
            }
        };
        (object.size(), None)
    } else {
        let object = match SendFuture::new(async move { bucket.get(key_owned).execute().await }).await {
            Ok(Some(obj)) => obj,
            Ok(None) => return None,
            Err(e) => {
                warn!("Error fetching R2 object '{key}': {e:?}");
                return None;
            }
        };
        let size = object.size();
        let body = object.body()?.response_body().ok()?;
        (size, Some(body))
    };

    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(len) = HeaderValue::from_str(&size.to_string()) {
        response.headers_mut().insert(header::CONTENT_LENGTH, len);
    }

    match body {
        Some(ResponseBody::Stream(stream)) => {
            response.extensions_mut().insert(RawStreamBody(SendWrapper::new(stream)));
        }
        Some(ResponseBody::Body(bytes)) => {
            *response.body_mut() = Body::from(bytes);
        }
        Some(ResponseBody::Empty) | None => {}
    }

    Some(response)
}

/// Deletes a single R2 object. No-op when `STORAGE` is not configured or the key does not exist.
pub async fn delete_key(key: &str) -> EmptyResult {
    if !is_valid_storage_key(key) {
        err!("Invalid storage key");
    }
    let Ok(bucket) = crate::env().bucket(STORAGE_BINDING) else {
        return Ok(());
    };
    let key = key.to_owned();
    SendFuture::new(async move { bucket.delete(key).await }).await.map_res("Error deleting stored file")
}

/// Deletes multiple R2 objects in batches of 1000. No-op when `keys` is empty or `STORAGE` is unconfigured.
pub async fn delete_keys(keys: &[String]) -> EmptyResult {
    if keys.is_empty() {
        return Ok(());
    }
    if keys.iter().any(|k| !is_valid_storage_key(k)) {
        err!("Invalid storage key");
    }
    let Ok(bucket) = crate::env().bucket(STORAGE_BINDING) else {
        return Ok(());
    };
    for chunk in keys.chunks(DELETE_BATCH_SIZE) {
        let batch: Vec<String> = chunk.to_vec();
        let bucket = &bucket;
        SendFuture::new(async move { bucket.delete_multiple(batch).await })
            .await
            .map_res("Error deleting stored files")?;
    }
    Ok(())
}

/// Deletes all R2 objects under a key prefix (e.g. `sends/{send_id}/`).
pub async fn delete_prefix(prefix: &str) -> EmptyResult {
    if !is_valid_storage_prefix(prefix) {
        err!("Invalid storage prefix");
    }
    let Ok(bucket) = crate::env().bucket(STORAGE_BINDING) else {
        return Ok(());
    };
    let mut cursor: Option<String> = None;
    loop {
        let prefix = prefix.to_owned();
        let page_cursor = cursor.clone();
        let bucket_ref = &bucket;
        let (keys, next_cursor) = SendFuture::new(async move {
            let mut req = bucket_ref.list().prefix(prefix);
            if let Some(c) = page_cursor {
                req = req.cursor(c);
            }
            let list = req.execute().await?;
            let keys: Vec<String> = list.objects().into_iter().map(|o| o.key()).collect();
            let next = if list.truncated() {
                list.cursor()
            } else {
                None
            };
            Ok::<_, worker::Error>((keys, next))
        })
        .await
        .map_res("Error listing stored files")?;

        if !keys.is_empty() {
            delete_keys(&keys).await?;
        }
        match next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_formats_match_upstream_layout() {
        assert_eq!(
            attachment_key(&CipherId::from("cipher-1".to_owned()), &AttachmentId::from("att-1".to_owned())),
            "attachments/cipher-1/att-1"
        );
        assert_eq!(
            send_key(&SendId::from("send-1".to_owned()), &SendFileId::from("file-1".to_owned())),
            "sends/send-1/file-1"
        );
        assert_eq!(send_prefix(&SendId::from("send-1".to_owned())), "sends/send-1/");
        assert!(is_valid_storage_key("attachments/cipher-1/att_1"));
        assert!(is_valid_storage_key("sends/send-1/file_1"));
        assert!(!is_valid_storage_key("sends/../other/file"));
        assert!(!is_valid_storage_key("sends/send-1/"));
        assert!(!is_valid_storage_key("other/a/b"));
        assert!(is_valid_storage_prefix("sends/send-1/"));
        assert!(!is_valid_storage_prefix("sends/"));
        assert!(!is_valid_storage_prefix(""));
        assert!(!is_valid_storage_prefix("sends/../"));
    }

    #[test]
    fn push_into_parts_uses_single_put_up_to_part_size() {
        let mut buf = Vec::new();
        assert_eq!(push_into_parts(&mut buf, &[1, 2, 3], 4), Vec::<Vec<u8>>::new());
        assert_eq!(push_into_parts(&mut buf, &[4], 4), Vec::<Vec<u8>>::new());
        assert_eq!(buf, vec![1, 2, 3, 4]);
    }

    #[test]
    fn push_into_parts_splits_exact_part_sizes_above_threshold() {
        let mut buf = Vec::new();
        let mut emitted = Vec::new();
        emitted.extend(push_into_parts(&mut buf, &[1, 2, 3], 4));
        emitted.extend(push_into_parts(&mut buf, &[4, 5, 6, 7, 8, 9, 10], 4));
        assert_eq!(emitted, vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]]);
        assert_eq!(buf, vec![9, 10]);

        // Exact multiple of part_size still leaves a full non-empty final part in buf
        let mut buf2 = Vec::new();
        let emitted2 = push_into_parts(&mut buf2, &[1, 2, 3, 4, 5, 6, 7, 8], 4);
        assert_eq!(emitted2, vec![vec![1, 2, 3, 4]]);
        assert_eq!(buf2, vec![5, 6, 7, 8]);
    }
}
