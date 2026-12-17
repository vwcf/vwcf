//! Port of upstream's `mail.rs` for Cloudflare Workers.
//!
//! Renders Vaultwarden's Handlebars email templates and delivers messages through either:
//! - SMTP over Workers TCP sockets (`worker::Socket`, supporting `starttls`, `force_tls`, and `off`),
//!   when `SMTP_HOST` is configured; or
//! - Cloudflare Email Service (`send_email` binding named `EMAIL`), when bound and `SMTP_HOST` is unset.

use std::fmt::Write as _;

use chrono::{NaiveDateTime, Utc};
use data_encoding::{BASE64, BASE64_MIME};
use percent_encoding::{NON_ALPHANUMERIC, percent_encode};
#[cfg(any(target_arch = "wasm32", test))]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

use crate::{
    CONFIG,
    api::EmptyResult,
    auth::{encode_jwt, generate_delete_claims, generate_invite_claims, generate_verify_email_claims},
    crypto,
    db::models::{Device, DeviceType, User, UserId},
    error::Error,
    util::{is_valid_email, upcase_first},
};

const LOGO_GRAY_PNG: &[u8] = include_bytes!("static/images/logo-gray.png");
const MAIL_GITHUB_PNG: &[u8] = include_bytes!("static/images/mail-github.png");

#[cfg(any(target_arch = "wasm32", test))]
const MAX_SMTP_LINE_BYTES: usize = 8 * 1024;
#[cfg(any(target_arch = "wasm32", test))]
const MAX_SMTP_RESPONSE_LINES: usize = 128;
#[cfg(any(target_arch = "wasm32", test))]
const MAX_SMTP_SUMMARY_BYTES: usize = 512;

// Strip HTML tags matching `<[^>]+>` to prevent XSS and HTML injection, matching upstream's `sanitize_data`.
fn strip_html_tags(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some(rel_close) = bytes[i + 1..].iter().position(|&b| b == b'>')
            && rel_close > 0
        {
            i += 1 + rel_close + 1;
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

// This will sanitize the string values by stripping all the html tags to prevent XSS and HTML Injections
fn sanitize_data(data: &mut serde_json::Value) {
    match data {
        serde_json::Value::String(s) => *s = strip_html_tags(s),
        serde_json::Value::Object(obj) => {
            for d in obj.values_mut() {
                sanitize_data(d);
            }
        }
        serde_json::Value::Array(arr) => {
            for d in arr.iter_mut() {
                sanitize_data(d);
            }
        }
        _ => {}
    }
}

fn get_text(template_name: &'static str, data: serde_json::Value) -> Result<(String, String, String), Error> {
    let mut data = data;
    sanitize_data(&mut data);
    let (subject_html, body_html) = get_template(&format!("{template_name}.html"), &data)?;
    let (_subject_text, body_text) = get_template(template_name, &data)?;
    Ok((subject_html, body_html, body_text))
}

fn get_template(template_name: &str, data: &serde_json::Value) -> Result<(String, String), Error> {
    let text = CONFIG.render_template(template_name, data)?;
    split_template(&text)
}

fn split_template(text: &str) -> Result<(String, String), Error> {
    let mut text_split = text.split("<!---------------->");

    let subject = if let Some(s) = text_split.next() {
        s.trim().to_owned()
    } else {
        err!("Template doesn't contain subject")
    };

    let body = if let Some(s) = text_split.next() {
        s.trim().to_owned()
    } else {
        err!("Template doesn't contain body")
    };

    if text_split.next().is_some() {
        err!("Template contains more than one body");
    }

    Ok((subject, body))
}

pub async fn send_password_hint(address: &str, hint: Option<String>) -> EmptyResult {
    let template_name = if hint.is_some() {
        "email/pw_hint_some"
    } else {
        "email/pw_hint_none"
    };

    let (subject, body_html, body_text) = get_text(
        template_name,
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "hint": hint,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_delete_account(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_delete_claims(user_id.to_string())?;
    let delete_token = encode_jwt(&claims).await;

    let (subject, body_html, body_text) = get_text(
        "email/delete_account",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": delete_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_verify_email(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_verify_email_claims(user_id, address)?;
    let verify_email_token = encode_jwt(&claims).await;

    let (subject, body_html, body_text) = get_text(
        "email/verify_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_register_verify_email(email: &str, token: &str) -> EmptyResult {
    let mut query = Url::parse("https://query.builder").unwrap();
    query.query_pairs_mut().append_pair("email", email).append_pair("token", token).append_pair("fromEmail", "true");
    let Some(query_string) = query.query() else {
        err!("Failed to build verify URL query parameters")
    };

    let (subject, body_html, body_text) = get_text(
        "email/register_verify_email",
        json!({
            // `url.Url` would place the anchor `#` after the query parameters
            "url": format!("{}/#/finish-signup/?{query_string}", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "email": email,
        }),
    )?;

    send_email(email, &subject, body_html, body_text).await
}

pub async fn send_welcome(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/welcome",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_welcome_must_verify(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_verify_email_claims(user_id, address)?;
    let verify_email_token = encode_jwt(&claims).await;

    let (subject, body_html, body_text) = get_text(
        "email/welcome_must_verify",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_new_device_logged_in(address: &str, ip: &str, dt: &NaiveDateTime, device: &Device) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/new_device_logged_in",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "device_name": upcase_first(&device.name),
            "device_type": DeviceType::from_i32(device.atype).to_string(),
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_recover_twofactor(address: &str, ip: &str, dt: &NaiveDateTime) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/recover_twofactor",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_incomplete_2fa_login(
    address: &str,
    ip: &str,
    dt: &NaiveDateTime,
    device_name: &str,
    device_type: &str,
) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/incomplete_2fa_login",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "device_name": upcase_first(device_name),
            "device_type": device_type,
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
            "time_limit": CONFIG.incomplete_2fa_time_limit(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_token(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/twofactor_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email_existing(address: &str, acting_address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email_existing",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "existing_address": address,
            "acting_address": acting_address,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email_invited(address: &str, acting_address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email_invited",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "existing_address": address,
            "acting_address": acting_address,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_protected_action_token(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/protected_action",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_test(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/smtp_test",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email_inner(address, &subject, body_html, body_text, true).await
}

pub async fn send_invite(
    user: &User,
    org_id: &str,
    member_id: &str,
    org_name: &str,
    invited_by_email: Option<String>,
) -> EmptyResult {
    let claims = generate_invite_claims(
        user.uuid.clone(),
        user.email.clone(),
        org_id.to_owned(),
        member_id.to_owned(),
        invited_by_email,
    )?;
    let invite_token = encode_jwt(&claims).await;
    let mut query = Url::parse("https://query.builder").unwrap();
    {
        let mut query_params = query.query_pairs_mut();
        query_params
            .append_pair("email", &user.email)
            .append_pair("organizationName", org_name)
            .append_pair("organizationId", org_id)
            .append_pair("organizationUserId", member_id)
            .append_pair("token", &invite_token);

        if CONFIG.sso_enabled() && CONFIG.sso_only() {
            query_params.append_pair("orgSsoIdentifier", org_id);
        }

        // The web vault requires both of these parameters to be present.
        query_params.append_pair("initOrganization", "false");
        let org_user_has_existing_user = if user.private_key.is_some() {
            "true"
        } else {
            "false"
        };
        query_params.append_pair("orgUserHasExistingUser", org_user_has_existing_user);
    }

    let Some(query_string) = query.query() else {
        err!("Failed to build invite URL query parameters")
    };

    let (subject, body_html, body_text) = get_text(
        "email/send_org_invite",
        json!({
            "url": format!("{}/#/accept-organization/?{query_string}", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
        }),
    )?;

    send_email(&user.email, &subject, body_html, body_text).await
}

fn is_safe_smtp_addr(addr: &str) -> bool {
    !addr.is_empty()
        && !addr.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\\'))
        && is_valid_email(addr)
}

async fn send_email(address: &str, subject: &str, body_html: String, body_text: String) -> EmptyResult {
    send_email_inner(address, subject, body_html, body_text, false).await
}

async fn send_email_inner(
    address: &str,
    subject: &str,
    body_html: String,
    body_text: String,
    expose_error: bool,
) -> EmptyResult {
    if !CONFIG.mail_enabled() {
        err!("Email is not configured on this server")
    }

    let to = address.trim();
    if !is_safe_smtp_addr(to) {
        err!("Recipient email address is invalid")
    }

    let from = CONFIG.smtp_from();
    let from = from.trim();
    if !is_safe_smtp_addr(from) {
        error!("SMTP_FROM '{from}' is not a valid email address");
        if expose_error {
            err!(format!("SMTP_FROM '{from}' is not a valid email address"));
        }
        err!("Email service is misconfigured")
    }

    let subject = sanitize_header_value(subject);
    let from_name = sanitize_header_value(&CONFIG.smtp_from_name());
    let embed_images = CONFIG.smtp_embed_images();

    let res = if let Some(host) = CONFIG.smtp_host() {
        let message = build_mime_message(&MimeMessage {
            from_name: &from_name,
            from_address: from,
            to_address: to,
            subject: &subject,
            body_text: &body_text,
            body_html: &body_html,
            embed_images,
        });
        let security = SmtpSecurity::parse(&CONFIG.smtp_security())?;
        let smtp_cfg = SmtpConfig {
            host,
            port: CONFIG.smtp_port(),
            security,
            helo_name: resolve_helo_name(CONFIG.helo_name().as_deref(), &CONFIG.domain()),
            username: CONFIG.smtp_username(),
            password: CONFIG.smtp_password(),
            auth_mechanisms: parse_auth_mechanisms(CONFIG.smtp_auth_mechanism().as_deref()),
            timeout_secs: CONFIG.smtp_timeout(),
        };
        send_via_smtp(&smtp_cfg, from, to, &message).await
    } else if CONFIG.email_binding_available() {
        send_via_binding(&from_name, from, to, &subject, &body_text, &body_html, embed_images).await
    } else {
        err!("No mail transport is configured")
    };

    if let Err(e) = res {
        error!("Failed to send email: {e}");
        if expose_error {
            return Err(e);
        }
        err!("Error sending email")
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
async fn send_via_binding(
    from_name: &str,
    from_address: &str,
    to_address: &str,
    subject: &str,
    body_text: &str,
    body_html: &str,
    embed_images: bool,
) -> EmptyResult {
    use js_sys::Uint8Array;
    use worker::email::{EmailAddress, EmailAttachment, SendEmailBuilder};

    if !is_safe_smtp_addr(from_address) || !is_safe_smtp_addr(to_address) {
        err!("Invalid email envelope address");
    }

    let binding = crate::env().send_email("EMAIL")?;
    let builder = if from_name.is_empty() {
        SendEmailBuilder::builder(from_address, to_address, subject)
    } else {
        let from = EmailAddress::new(from_name, from_address);
        SendEmailBuilder::builder_with_email_address_and_str(&from, to_address, subject)
    };

    let mut builder = builder.text(body_text).html(body_html);
    let attachments;
    if embed_images {
        attachments = [
            EmailAttachment::new_inline_with_typed_array(
                "logo-gray.png",
                "logo-gray.png",
                "image/png",
                &Uint8Array::from(LOGO_GRAY_PNG),
            ),
            EmailAttachment::new_inline_with_typed_array(
                "mail-github.png",
                "mail-github.png",
                "image/png",
                &Uint8Array::from(MAIL_GITHUB_PNG),
            ),
        ];
        builder = builder.attachments(&attachments);
    }

    let message = builder.build();
    binding.send_with_builder(&message).await.map_err(|e| {
        let msg = e.to_string().as_string().unwrap_or_else(|| format!("{e:?}"));
        Error::new(format!("Cloudflare email error: {msg}"), msg)
    })?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
async fn send_via_binding(
    _from_name: &str,
    _from_address: &str,
    _to_address: &str,
    _subject: &str,
    _body_text: &str,
    _body_html: &str,
    _embed_images: bool,
) -> EmptyResult {
    err!("Cloudflare Email Service binding is only available in the Workers runtime")
}

//
// RFC 5322 / MIME message construction for SMTP
//

struct MimeMessage<'a> {
    from_name: &'a str,
    from_address: &'a str,
    to_address: &'a str,
    subject: &'a str,
    body_text: &'a str,
    body_html: &'a str,
    embed_images: bool,
}

fn sanitize_header_value(value: &str) -> String {
    value.chars().filter(|&c| !c.is_control()).collect::<String>().trim().to_owned()
}

fn encode_rfc2047_if_needed(value: &str) -> String {
    if value.is_ascii() {
        value.to_owned()
    } else {
        format!("=?UTF-8?B?{}?=", BASE64.encode(value.as_bytes()))
    }
}

fn format_from_header(from_name: &str, from_address: &str) -> String {
    if from_name.is_empty() {
        format!("<{from_address}>")
    } else if !from_name.is_ascii() {
        format!("=?UTF-8?B?{}?= <{from_address}>", BASE64.encode(from_name.as_bytes()))
    } else if from_name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'+')) {
        format!("{from_name} <{from_address}>")
    } else {
        let escaped = from_name.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\" <{from_address}>")
    }
}

fn build_mime_message(msg: &MimeMessage<'_>) -> String {
    let from_domain = msg.from_address.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let message_id = format!("<{}@{from_domain}>", crate::util::get_uuid());
    let alt_boundary = format!("vwcf_alt_{}", crypto::generate_id::<16>());

    let mut out = String::with_capacity(msg.body_text.len() + msg.body_html.len() + 1024);
    let _ = write!(
        out,
        "Date: {}\r\n\
         From: {}\r\n\
         To: <{}>\r\n\
         Subject: {}\r\n\
         Message-ID: {message_id}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\
         \r\n\
         --{alt_boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {}\r\n",
        Utc::now().to_rfc2822(),
        format_from_header(msg.from_name, msg.from_address),
        msg.to_address,
        encode_rfc2047_if_needed(msg.subject),
        BASE64_MIME.encode(msg.body_text.as_bytes()),
    );

    if msg.embed_images {
        let rel_boundary = format!("vwcf_rel_{}", crypto::generate_id::<16>());
        let _ = write!(
            out,
            "--{alt_boundary}\r\n\
             Content-Type: multipart/related; boundary=\"{rel_boundary}\"\r\n\
             \r\n\
             --{rel_boundary}\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {}\r\n",
            BASE64_MIME.encode(msg.body_html.as_bytes()),
        );
        for (filename, bytes) in [("logo-gray.png", LOGO_GRAY_PNG), ("mail-github.png", MAIL_GITHUB_PNG)] {
            let _ = write!(
                out,
                "--{rel_boundary}\r\n\
                 Content-Type: image/png; name=\"{filename}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 Content-Disposition: inline; filename=\"{filename}\"\r\n\
                 Content-ID: <{filename}>\r\n\
                 \r\n\
                 {}\r\n",
                BASE64_MIME.encode(bytes),
            );
        }
        let _ = write!(out, "--{rel_boundary}--\r\n");
    } else {
        let _ = write!(
            out,
            "--{alt_boundary}\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {}\r\n",
            BASE64_MIME.encode(msg.body_html.as_bytes()),
        );
    }

    let _ = write!(out, "--{alt_boundary}--\r\n");
    out
}

//
// SMTP client over Workers TCP sockets (`cloudflare:sockets`)
//

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SmtpSecurity {
    StartTls,
    ForceTls,
    Off,
}

impl SmtpSecurity {
    fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "starttls" => Ok(Self::StartTls),
            "force_tls" => Ok(Self::ForceTls),
            "off" => Ok(Self::Off),
            _ => err!(
                "`SMTP_SECURITY` is invalid. It needs to be one of the following options: starttls, force_tls or off"
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SmtpAuthMechanism {
    Plain,
    Login,
    Xoauth2,
}

impl SmtpAuthMechanism {
    #[cfg(any(target_arch = "wasm32", test))]
    fn keyword(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::Login => "LOGIN",
            Self::Xoauth2 => "XOAUTH2",
        }
    }
}

fn parse_auth_mechanisms(raw: Option<&str>) -> Vec<SmtpAuthMechanism> {
    let Some(mechanism) = raw else {
        return vec![SmtpAuthMechanism::Plain, SmtpAuthMechanism::Login];
    };

    let mut selected = Vec::new();
    for token in mechanism.split(',') {
        let cleaned = token.trim_matches(|c| c == '"' || c == '\'' || c == ' ').to_ascii_lowercase();
        let parsed = match cleaned.as_str() {
            "plain" => Some(SmtpAuthMechanism::Plain),
            "login" => Some(SmtpAuthMechanism::Login),
            "xoauth2" => Some(SmtpAuthMechanism::Xoauth2),
            _ => None,
        };
        if let Some(m) = parsed
            && !selected.contains(&m)
        {
            selected.push(m);
        }
    }

    if selected.is_empty() {
        warn!("No valid SMTP Auth mechanism found for '{mechanism}', using default values");
        vec![SmtpAuthMechanism::Plain, SmtpAuthMechanism::Login]
    } else {
        selected
    }
}

fn resolve_helo_name(helo_override: Option<&str>, domain: &str) -> String {
    if let Some(helo) = helo_override.map(str::trim).filter(|h| {
        !h.is_empty() && h.is_ascii() && !h.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    }) {
        return helo.to_owned();
    }
    Url::parse(domain).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_else(|| "localhost".to_owned())
}

struct SmtpConfig {
    #[cfg_attr(not(target_arch = "wasm32"), expect(dead_code, reason = "Only used in the Workers runtime"))]
    host: String,
    #[cfg_attr(not(target_arch = "wasm32"), expect(dead_code, reason = "Only used in the Workers runtime"))]
    port: u16,
    #[cfg_attr(not(any(target_arch = "wasm32", test)), expect(dead_code, reason = "Only used in Workers or tests"))]
    security: SmtpSecurity,
    #[cfg_attr(not(any(target_arch = "wasm32", test)), expect(dead_code, reason = "Only used in Workers or tests"))]
    helo_name: String,
    #[cfg_attr(not(any(target_arch = "wasm32", test)), expect(dead_code, reason = "Only used in Workers or tests"))]
    username: Option<String>,
    #[cfg_attr(not(any(target_arch = "wasm32", test)), expect(dead_code, reason = "Only used in Workers or tests"))]
    password: Option<String>,
    #[cfg_attr(not(any(target_arch = "wasm32", test)), expect(dead_code, reason = "Only used in Workers or tests"))]
    auth_mechanisms: Vec<SmtpAuthMechanism>,
    #[cfg_attr(not(target_arch = "wasm32"), expect(dead_code, reason = "Only used in the Workers runtime"))]
    timeout_secs: u16,
}

#[cfg(any(target_arch = "wasm32", test))]
trait SmtpIo: AsyncRead + AsyncWrite + Unpin + Sized {
    fn upgrade_tls(self) -> Result<Self, Error>;
}

#[cfg(target_arch = "wasm32")]
impl SmtpIo for worker::Socket {
    fn upgrade_tls(self) -> Result<Self, Error> {
        Ok(self.start_tls())
    }
}

#[cfg(target_arch = "wasm32")]
async fn send_via_smtp(cfg: &SmtpConfig, from: &str, to: &str, message: &str) -> EmptyResult {
    use futures_util::{
        future::{Either, select},
        pin_mut,
    };
    use std::time::Duration;
    use worker::{Delay, SecureTransport, Socket};

    let secure_transport = match cfg.security {
        SmtpSecurity::ForceTls => SecureTransport::On,
        SmtpSecurity::StartTls => SecureTransport::StartTls,
        SmtpSecurity::Off => SecureTransport::Off,
    };

    let session = async {
        let socket = Socket::builder()
            .secure_transport(secure_transport)
            .connect(cfg.host.as_str(), cfg.port)
            .map_err(|e| Error::new(format!("SMTP connection error: {e}"), e.to_string()))?;
        socket.opened().await.map_err(|e| Error::new(format!("SMTP connection error: {e}"), e.to_string()))?;
        send_smtp_over_stream(socket, cfg, from, to, message).await
    };

    let timeout = Delay::from(Duration::from_secs(u64::from(cfg.timeout_secs)));
    pin_mut!(session, timeout);
    match select(session, timeout).await {
        Either::Left((res, _)) => res,
        Either::Right(((), _)) => err!(format!("SMTP timeout error: timed out after {}s", cfg.timeout_secs)),
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn send_via_smtp(_cfg: &SmtpConfig, _from: &str, _to: &str, _message: &str) -> EmptyResult {
    err!("SMTP over Workers sockets is only available in the Workers runtime")
}

#[cfg(any(target_arch = "wasm32", test))]
struct SmtpResponse {
    code: u16,
    lines: Vec<String>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl SmtpResponse {
    fn summary(&self) -> String {
        let joined = self.lines.join(" | ");
        if joined.len() <= MAX_SMTP_SUMMARY_BYTES {
            joined
        } else {
            let mut end = MAX_SMTP_SUMMARY_BYTES;
            while end > 0 && !joined.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &joined[..end])
        }
    }

    fn into_error(self) -> Error {
        let detail = self.summary();
        if (400..500).contains(&self.code) {
            let msg = format!("SMTP 4xx error: ({}) {detail}", self.code);
            Error::new(msg.clone(), msg)
        } else if (500..600).contains(&self.code) {
            let mut msg = format!("({}) {detail}", self.code);
            if self.code == 535 {
                msg.push_str(" - Authentication credentials invalid");
            }
            let full = format!("SMTP 5xx error: {msg}");
            Error::new(full.clone(), full)
        } else {
            let msg = format!("SMTP error: unexpected reply ({}) {detail}", self.code);
            Error::new(msg.clone(), msg)
        }
    }
}

#[cfg(any(target_arch = "wasm32", test))]
struct SmtpConn<S> {
    stream: S,
    buf: Vec<u8>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl<S: SmtpIo> SmtpConn<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(512),
        }
    }

    async fn read_line(&mut self) -> Result<String, Error> {
        let mut chunk = [0u8; 512];
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line = self.buf.drain(..=pos).collect::<Vec<u8>>();
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }

            if self.buf.len() >= MAX_SMTP_LINE_BYTES {
                err!("SMTP error: server response line exceeded size limit");
            }

            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| Error::new(format!("SMTP error: {e}"), e.to_string()))?;
            if n == 0 {
                err!("SMTP error: connection closed unexpectedly");
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn read_response(&mut self) -> Result<SmtpResponse, Error> {
        let mut code: Option<u16> = None;
        let mut lines = Vec::new();

        for _ in 0..MAX_SMTP_RESPONSE_LINES {
            let line = self.read_line().await?;
            if line.len() < 3 || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                err!(format!("SMTP error: malformed server reply '{line}'"));
            }
            let line_code: u16 = line[..3].parse().map_err(|_| Error::new_msg("SMTP error: invalid reply code"))?;
            if let Some(expected) = code {
                if line_code != expected {
                    err!(format!("SMTP error: inconsistent multiline reply code ({expected} vs {line_code})"));
                }
            } else {
                code = Some(line_code);
            }

            let sep = line.as_bytes().get(3).copied();
            let text = if line.len() > 4 {
                line[4..].to_owned()
            } else {
                String::new()
            };
            lines.push(text);

            match sep {
                Some(b'-') => {}
                Some(b' ') | None => {
                    return Ok(SmtpResponse {
                        code: line_code,
                        lines,
                    });
                }
                Some(_) => err!(format!("SMTP error: malformed server reply '{line}'")),
            }
        }

        err!("SMTP error: server response exceeded maximum line count")
    }

    async fn write_all_and_flush(&mut self, data: &[u8]) -> EmptyResult {
        self.stream.write_all(data).await.map_err(|e| Error::new(format!("SMTP error: {e}"), e.to_string()))?;
        self.stream.flush().await.map_err(|e| Error::new(format!("SMTP error: {e}"), e.to_string()))?;
        Ok(())
    }

    async fn command(&mut self, cmd: &str) -> Result<SmtpResponse, Error> {
        if cmd.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            err!("SMTP client error: command contains invalid control characters");
        }
        let wire = format!("{cmd}\r\n");
        self.write_all_and_flush(wire.as_bytes()).await?;
        self.read_response().await
    }

    fn upgrade_starttls(self) -> Result<Self, Error> {
        // RFC 3207 section 4.2: discard/reject any plaintext bytes pipelined after 220 Ready to start TLS
        if !self.buf.is_empty() {
            err!("SMTP encryption error: unexpected buffered data before STARTTLS upgrade");
        }
        Ok(Self::new(self.stream.upgrade_tls()?))
    }
}

#[cfg(any(target_arch = "wasm32", test))]
struct EhloCapabilities {
    starttls: bool,
    auth_mechanisms: Vec<SmtpAuthMechanism>,
}

#[cfg(any(target_arch = "wasm32", test))]
fn parse_ehlo_capabilities(lines: &[String]) -> EhloCapabilities {
    let mut starttls = false;
    let mut auth_mechanisms = Vec::new();

    // First line of EHLO response is the server greeting domain; capabilities follow.
    for line in lines.iter().skip(1) {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("STARTTLS") {
            starttls = true;
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        let rest = upper.strip_prefix("AUTH ").or_else(|| upper.strip_prefix("AUTH="));
        if let Some(rest) = rest {
            for token in rest.split_whitespace() {
                let mech = match token {
                    "PLAIN" => Some(SmtpAuthMechanism::Plain),
                    "LOGIN" => Some(SmtpAuthMechanism::Login),
                    "XOAUTH2" => Some(SmtpAuthMechanism::Xoauth2),
                    _ => None,
                };
                if let Some(m) = mech
                    && !auth_mechanisms.contains(&m)
                {
                    auth_mechanisms.push(m);
                }
            }
        }
    }

    EhloCapabilities {
        starttls,
        auth_mechanisms,
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn dot_stuff_smtp_data(message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 64);
    let bytes = message.as_bytes();
    let mut line_start = 0;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\r' || bytes[i] == b'\n' {
            let line = &bytes[line_start..i];
            if line.starts_with(b".") {
                out.push(b'.');
            }
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");

            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
            line_start = i;
        } else {
            i += 1;
        }
    }

    let tail = &bytes[line_start..];
    if tail.starts_with(b".") {
        out.push(b'.');
    }
    out.extend_from_slice(tail);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b".\r\n");
    out
}

#[cfg(any(target_arch = "wasm32", test))]
async fn authenticate_smtp<S: SmtpIo>(
    conn: &mut SmtpConn<S>,
    caps: &EhloCapabilities,
    preferred: &[SmtpAuthMechanism],
    username: &str,
    password: &str,
) -> EmptyResult {
    let Some(mech) = preferred.iter().copied().find(|m| caps.auth_mechanisms.contains(m)) else {
        let supported: Vec<&str> = caps.auth_mechanisms.iter().map(|m| m.keyword()).collect();
        err!(format!(
            "SMTP client error: no compatible AUTH mechanism (server advertised: [{}])",
            supported.join(", ")
        ));
    };

    match mech {
        SmtpAuthMechanism::Plain => {
            let mut payload = Vec::with_capacity(username.len() + password.len() + 2);
            payload.push(0);
            payload.extend_from_slice(username.as_bytes());
            payload.push(0);
            payload.extend_from_slice(password.as_bytes());
            let resp = conn.command(&format!("AUTH PLAIN {}", BASE64.encode(&payload))).await?;
            if resp.code != 235 {
                return Err(resp.into_error());
            }
        }
        SmtpAuthMechanism::Login => {
            let resp = conn.command("AUTH LOGIN").await?;
            if resp.code != 334 {
                return Err(resp.into_error());
            }
            let resp = conn.command(&BASE64.encode(username.as_bytes())).await?;
            if resp.code != 334 {
                return Err(resp.into_error());
            }
            let resp = conn.command(&BASE64.encode(password.as_bytes())).await?;
            if resp.code != 235 {
                return Err(resp.into_error());
            }
        }
        SmtpAuthMechanism::Xoauth2 => {
            let token = format!("user={username}\x01auth=Bearer {password}\x01\x01");
            let resp = conn.command(&format!("AUTH XOAUTH2 {}", BASE64.encode(token.as_bytes()))).await?;
            if resp.code == 334 {
                // Server returned an error challenge; send empty response to receive final 5xx error.
                let err_resp = conn.command("").await?;
                return Err(err_resp.into_error());
            }
            if resp.code != 235 {
                return Err(resp.into_error());
            }
        }
    }

    Ok(())
}

#[cfg(any(target_arch = "wasm32", test))]
async fn send_smtp_over_stream<S: SmtpIo>(
    stream: S,
    cfg: &SmtpConfig,
    from: &str,
    to: &str,
    message: &str,
) -> EmptyResult {
    if !is_safe_smtp_addr(from) || !is_safe_smtp_addr(to) {
        err!("SMTP client error: invalid envelope address");
    }

    let mut conn = SmtpConn::new(stream);

    // 1. Server greeting
    let greeting = conn.read_response().await?;
    if greeting.code != 220 {
        return Err(greeting.into_error());
    }

    // 2. EHLO
    let ehlo = conn.command(&format!("EHLO {}", cfg.helo_name)).await?;
    if ehlo.code != 250 {
        return Err(ehlo.into_error());
    }
    let mut caps = parse_ehlo_capabilities(&ehlo.lines);

    // 3. STARTTLS upgrade when configured
    if cfg.security == SmtpSecurity::StartTls {
        if !caps.starttls {
            err!("SMTP encryption error: server does not advertise STARTTLS");
        }
        let tls_resp = conn.command("STARTTLS").await?;
        if tls_resp.code != 220 {
            return Err(tls_resp.into_error());
        }
        conn = conn.upgrade_starttls()?;
        let ehlo_tls = conn.command(&format!("EHLO {}", cfg.helo_name)).await?;
        if ehlo_tls.code != 250 {
            return Err(ehlo_tls.into_error());
        }
        caps = parse_ehlo_capabilities(&ehlo_tls.lines);
    }

    // 4. Optional SMTP AUTH
    if let (Some(username), Some(password)) = (cfg.username.as_deref(), cfg.password.as_deref()) {
        authenticate_smtp(&mut conn, &caps, &cfg.auth_mechanisms, username, password).await?;
    }

    // 5. Envelope + DATA
    let mail_from = conn.command(&format!("MAIL FROM:<{from}>")).await?;
    if mail_from.code != 250 {
        return Err(mail_from.into_error());
    }

    let rcpt_to = conn.command(&format!("RCPT TO:<{to}>")).await?;
    if rcpt_to.code != 250 && rcpt_to.code != 251 {
        return Err(rcpt_to.into_error());
    }

    let data_ready = conn.command("DATA").await?;
    if data_ready.code != 354 {
        return Err(data_ready.into_error());
    }

    let stuffed = dot_stuff_smtp_data(message);
    conn.write_all_and_flush(&stuffed).await?;
    let data_done = conn.read_response().await?;
    if data_done.code != 250 {
        return Err(data_done.into_error());
    }

    // 6. Best-effort QUIT
    drop(conn.command("QUIT").await);
    drop(conn.stream.shutdown().await);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        pin::Pin,
        sync::{Arc, Mutex},
        task::{Context, Poll},
    };

    use tokio::io::ReadBuf;

    use super::*;

    #[derive(Default)]
    struct MockSmtpState {
        written: Vec<u8>,
        tls_upgraded: bool,
        replies: std::collections::VecDeque<Vec<u8>>,
    }

    struct MockSmtpStream {
        state: Arc<Mutex<MockSmtpState>>,
    }

    impl AsyncRead for MockSmtpStream {
        fn poll_read(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let mut st = self.state.lock().unwrap();
            let Some(front) = st.replies.front_mut() else {
                return Poll::Ready(Ok(()));
            };
            let take = front.len().min(buf.remaining());
            buf.put_slice(&front[..take]);
            front.drain(..take);
            if front.is_empty() {
                st.replies.pop_front();
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for MockSmtpStream {
        fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.state.lock().unwrap().written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SmtpIo for MockSmtpStream {
        fn upgrade_tls(self) -> Result<Self, Error> {
            self.state.lock().unwrap().tls_upgraded = true;
            Ok(self)
        }
    }

    fn mock_stream(replies: &[&str]) -> (MockSmtpStream, Arc<Mutex<MockSmtpState>>) {
        let state = Arc::new(Mutex::new(MockSmtpState {
            replies: replies.iter().map(|s| s.as_bytes().to_vec()).collect(),
            ..Default::default()
        }));
        (
            MockSmtpStream {
                state: Arc::clone(&state),
            },
            state,
        )
    }

    #[test]
    fn strip_html_tags_matches_upstream_regex() {
        assert_eq!(strip_html_tags(""), "");
        assert_eq!(strip_html_tags("hello world"), "hello world");
        assert_eq!(strip_html_tags("<b>bold</b> and <script>alert(1)</script>"), "bold and alert(1)");
        assert_eq!(strip_html_tags("<>"), "<>");
        assert_eq!(strip_html_tags("a < b"), "a < b");
        assert_eq!(strip_html_tags("<a <b >c"), "c");
        assert_eq!(strip_html_tags("<>a>"), "<>a>");
        assert_eq!(strip_html_tags("<<b>"), "");
        assert_eq!(strip_html_tags("héllo <i>wörld</i>"), "héllo wörld");
    }

    #[test]
    fn sanitize_data_recursively_strips_tags() {
        let mut val = json!({
            "hint": "<b>my hint</b>",
            "nested": ["<a>x</a>", 42],
            "plain": "ok"
        });
        sanitize_data(&mut val);
        assert_eq!(val["hint"], "my hint");
        assert_eq!(val["nested"][0], "x");
        assert_eq!(val["nested"][1], 42);
        assert_eq!(val["plain"], "ok");
    }

    #[test]
    fn mime_builder_formats_headers_and_inline_images() {
        let raw = build_mime_message(&MimeMessage {
            from_name: "Vaultwarden — Test",
            from_address: "vault@example.com",
            to_address: "alice@example.com",
            subject: "Verify Your Email ✓",
            body_text: "Hello plain",
            body_html: "<img src=\"cid:logo-gray.png\">",
            embed_images: true,
        });

        assert!(raw.contains("From: =?UTF-8?B?"));
        assert!(raw.contains("<vault@example.com>\r\n"));
        assert!(raw.contains("To: <alice@example.com>\r\n"));
        assert!(raw.contains("Subject: =?UTF-8?B?"));
        assert!(raw.contains("Content-Type: multipart/alternative;"));
        assert!(raw.contains("Content-Type: multipart/related;"));
        assert!(raw.contains("Content-ID: <logo-gray.png>\r\n"));
        assert!(raw.contains("Content-ID: <mail-github.png>\r\n"));

        let no_embed = build_mime_message(&MimeMessage {
            from_name: "Vaultwarden",
            from_address: "vault@example.com",
            to_address: "alice@example.com",
            subject: "Welcome",
            body_text: "Plain",
            body_html: "<p>HTML</p>",
            embed_images: false,
        });
        assert!(no_embed.contains("From: Vaultwarden <vault@example.com>\r\n"));
        assert!(no_embed.contains("Subject: Welcome\r\n"));
        assert!(!no_embed.contains("multipart/related"));
    }

    #[test]
    fn dot_stuffing_escapes_leading_dots() {
        let stuffed = dot_stuff_smtp_data("line1\r\n.dotline\r\n..twodots\nnormal");
        assert_eq!(String::from_utf8(stuffed).unwrap(), "line1\r\n..dotline\r\n...twodots\r\nnormal\r\n.\r\n");

        // Bare CR is normalized to CRLF and dot-stuffed to prevent SMTP smuggling.
        let bare_cr = dot_stuff_smtp_data("hello\r.\rRCPT TO:<evil@example.com>");
        assert_eq!(String::from_utf8(bare_cr).unwrap(), "hello\r\n..\r\nRCPT TO:<evil@example.com>\r\n.\r\n");
    }

    #[test]
    fn smtp_rejects_unsafe_envelope_addresses() {
        let (stream, _state) = mock_stream(&["220 mail.example.com ESMTP\r\n"]);
        let cfg = SmtpConfig {
            host: "mail.example.com".to_owned(),
            port: 587,
            security: SmtpSecurity::Off,
            helo_name: "vault.example.com".to_owned(),
            username: None,
            password: None,
            auth_mechanisms: vec![SmtpAuthMechanism::Plain],
            timeout_secs: 15,
        };
        let err = pollster::block_on(send_smtp_over_stream(
            stream,
            &cfg,
            "vault@example.com",
            "Alice <alice@example.com>",
            "Subject: Hi\r\n\r\nBody",
        ))
        .unwrap_err();
        assert!(err.message().contains("invalid envelope address"));
    }

    #[test]
    fn smtp_starttls_with_auth_plain_succeeds() {
        let (stream, state) = mock_stream(&[
            "220 mail.example.com ESMTP\r\n",
            "250-mail.example.com\r\n250 STARTTLS\r\n",
            "220 Ready to start TLS\r\n",
            "250-mail.example.com\r\n250 AUTH PLAIN LOGIN\r\n",
            "235 Authentication successful\r\n",
            "250 OK\r\n",
            "250 OK\r\n",
            "354 End data with <CR><LF>.<CR><LF>\r\n",
            "250 Queued\r\n",
            "221 Bye\r\n",
        ]);
        let cfg = SmtpConfig {
            host: "mail.example.com".to_owned(),
            port: 587,
            security: SmtpSecurity::StartTls,
            helo_name: "vault.example.com".to_owned(),
            username: Some("smtpuser".to_owned()),
            password: Some("smtppass".to_owned()),
            auth_mechanisms: vec![SmtpAuthMechanism::Plain, SmtpAuthMechanism::Login],
            timeout_secs: 15,
        };

        pollster::block_on(send_smtp_over_stream(
            stream,
            &cfg,
            "vault@example.com",
            "alice@example.com",
            "Subject: Hi\r\n\r\n.Hello",
        ))
        .unwrap();

        let st = state.lock().unwrap();
        assert!(st.tls_upgraded);
        let wire = String::from_utf8(st.written.clone()).unwrap();
        let expected_auth = format!("AUTH PLAIN {}\r\n", BASE64.encode(b"\0smtpuser\0smtppass"));
        assert!(wire.contains("EHLO vault.example.com\r\n"));
        assert!(wire.contains("STARTTLS\r\n"));
        assert!(wire.contains(&expected_auth));
        assert!(wire.contains("MAIL FROM:<vault@example.com>\r\n"));
        assert!(wire.contains("RCPT TO:<alice@example.com>\r\n"));
        assert!(wire.contains("DATA\r\n"));
        assert!(wire.contains("\r\n..Hello\r\n.\r\n"));
        assert!(wire.contains("QUIT\r\n"));
    }

    #[test]
    fn smtp_auth_login_and_535_error_reporting() {
        let (stream, state) = mock_stream(&[
            "220 mail.example.com ESMTP\r\n",
            "250-mail.example.com\r\n250 AUTH=LOGIN\r\n",
            "334 VXNlcm5hbWU6\r\n",
            "334 UGFzc3dvcmQ6\r\n",
            "535 5.7.8 Authentication failed\r\n",
        ]);
        let cfg = SmtpConfig {
            host: "mail.example.com".to_owned(),
            port: 465,
            security: SmtpSecurity::ForceTls,
            helo_name: "vault.example.com".to_owned(),
            username: Some("u".to_owned()),
            password: Some("p".to_owned()),
            auth_mechanisms: vec![SmtpAuthMechanism::Plain, SmtpAuthMechanism::Login],
            timeout_secs: 15,
        };

        let err = pollster::block_on(send_smtp_over_stream(
            stream,
            &cfg,
            "vault@example.com",
            "alice@example.com",
            "Subject: Hi\r\n\r\nBody",
        ))
        .unwrap_err();
        assert!(err.message().contains("535"));
        assert!(err.message().contains("Authentication credentials invalid"));

        let wire = String::from_utf8(state.lock().unwrap().written.clone()).unwrap();
        assert!(wire.contains("AUTH LOGIN\r\n"));
    }

    #[test]
    fn smtp_rejects_starttls_response_injection() {
        let (stream, _state) = mock_stream(&[
            "220 mail.example.com ESMTP\r\n",
            "250-mail.example.com\r\n250 STARTTLS\r\n",
            "220 Ready\r\n250 Injected\r\n",
        ]);
        let cfg = SmtpConfig {
            host: "mail.example.com".to_owned(),
            port: 587,
            security: SmtpSecurity::StartTls,
            helo_name: "vault.example.com".to_owned(),
            username: None,
            password: None,
            auth_mechanisms: vec![SmtpAuthMechanism::Plain],
            timeout_secs: 15,
        };

        let err = pollster::block_on(send_smtp_over_stream(
            stream,
            &cfg,
            "vault@example.com",
            "alice@example.com",
            "Subject: Hi\r\n\r\nBody",
        ))
        .unwrap_err();
        assert!(err.message().contains("STARTTLS"));
    }

    #[test]
    fn all_registered_email_templates_render_with_subject_and_body() {
        let samples: &[(&str, serde_json::Value)] = &[
            ("email/welcome", json!({ "url": "https://vault.example.com", "img_src": "cid:" })),
            (
                "email/welcome_must_verify",
                json!({ "url": "https://vault.example.com", "img_src": "cid:", "user_id": "u1", "token": "t1" }),
            ),
            (
                "email/verify_email",
                json!({ "url": "https://vault.example.com", "img_src": "cid:", "user_id": "u1", "email": "a%40b.com", "token": "t1" }),
            ),
            (
                "email/register_verify_email",
                json!({ "url": "https://vault.example.com/#/finish-signup/?token=t1", "img_src": "cid:", "email": "a@b.com" }),
            ),
            (
                "email/delete_account",
                json!({ "url": "https://vault.example.com", "img_src": "cid:", "user_id": "u1", "email": "a%40b.com", "token": "t1" }),
            ),
            ("email/pw_hint_none", json!({ "url": "https://vault.example.com", "img_src": "cid:", "hint": null })),
            ("email/pw_hint_some", json!({ "url": "https://vault.example.com", "img_src": "cid:", "hint": "my hint" })),
            (
                "email/new_device_logged_in",
                json!({
                    "url": "https://vault.example.com",
                    "img_src": "cid:",
                    "ip": "127.0.0.1",
                    "device_name": "Firefox",
                    "device_type": "FirefoxBrowser",
                    "datetime": "Thursday, December 10, 2026 at 07:42:07 PM UTC"
                }),
            ),
            (
                "email/recover_twofactor",
                json!({
                    "url": "https://vault.example.com",
                    "img_src": "cid:",
                    "ip": "127.0.0.1",
                    "datetime": "Thursday, December 10, 2026 at 07:42:07 PM UTC"
                }),
            ),
            (
                "email/incomplete_2fa_login",
                json!({
                    "url": "https://vault.example.com",
                    "img_src": "cid:",
                    "ip": "127.0.0.1",
                    "device_name": "Chrome",
                    "device_type": "ChromeBrowser",
                    "datetime": "Thursday, December 10, 2026 at 07:42:07 PM UTC",
                    "time_limit": 3
                }),
            ),
            (
                "email/twofactor_email",
                json!({ "url": "https://vault.example.com", "img_src": "cid:", "token": "123456" }),
            ),
            (
                "email/protected_action",
                json!({ "url": "https://vault.example.com", "img_src": "cid:", "token": "654321" }),
            ),
            ("email/change_email", json!({ "url": "https://vault.example.com", "img_src": "cid:", "token": "123456" })),
            (
                "email/change_email_existing",
                json!({
                    "url": "https://vault.example.com",
                    "img_src": "cid:",
                    "existing_address": "a@example.com",
                    "acting_address": "b@example.com"
                }),
            ),
            (
                "email/change_email_invited",
                json!({
                    "url": "https://vault.example.com",
                    "img_src": "cid:",
                    "existing_address": "a@example.com",
                    "acting_address": "b@example.com"
                }),
            ),
            ("email/smtp_test", json!({ "url": "https://vault.example.com", "img_src": "cid:" })),
        ];

        for (name, data) in samples {
            let (subject, html, text) = get_text(name, data.clone()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert!(!subject.is_empty(), "{name} subject empty");
            assert!(!html.is_empty(), "{name} html empty");
            assert!(!text.is_empty(), "{name} text empty");
        }
    }
}
