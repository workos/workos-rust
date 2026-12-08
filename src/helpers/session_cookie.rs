// @oagen-ignore-file
//! Session cookie helpers: one sealed session in more than one cookie.
//!
//! A browser does not store a cookie that is larger than 4096 bytes. A sealed
//! session with a large access token (for example a token with many claims)
//! can be larger. The SDK does not read or write HTTP cookies. The application
//! puts the sealed session in a cookie. With these functions, the application
//! can keep one sealed session in more than one cookie.
//!
//! - [`split_session_cookie`] gives the cookies to write and the stale cookie
//!   names to delete.
//! - [`join_session_cookie`] reads the sealed session from the request
//!   cookies.
//! - [`session_cookie_names`] gives each cookie name of the session, for a
//!   logout.
//!
//! The functions do no I/O. They use no client and no API key. They do not
//! seal, unseal or verify a session.
//!
//! ```
//! use workos::helpers::{join_session_cookie, session_cookie_names, split_session_cookie};
//!
//! # fn main() -> Result<(), workos::Error> {
//! // A value of 9000 bytes is too large for one cookie.
//! let sealed = "a".repeat(9000);
//! let request_names = ["theme", "wos-session"];
//! let split = split_session_cookie("wos-session", &sealed, request_names, 12_000)?;
//! let names: Vec<&str> = split.cookies.iter().map(|(name, _)| name.as_str()).collect();
//! assert_eq!(
//!     names,
//!     ["wos-session_0", "wos-session_1", "wos-session_2", "wos-session"]
//! );
//! assert!(split.stale_names.is_empty());
//!
//! // The browser sends the cookies with the next request.
//! assert_eq!(join_session_cookie("wos-session", &split.cookies), Some(sealed));
//!
//! // A logout deletes each cookie of the session.
//! assert_eq!(session_cookie_names("wos-session", &names).len(), 4);
//! # Ok(()) }
//! ```
//!
//! # The cookies of one session
//!
//! The head cookie has the name `name`. If the sealed session fits in one
//! cookie, the head cookie has the sealed value. An application that does not
//! use these functions writes the same cookie.
//!
//! If the sealed session does not fit, the head cookie has the marker
//! `chunks-N-T`. The values of the chunk cookies `name_0` to `name_{N-1}`, in
//! this sequence, are the sealed value. `N` is the count of chunk cookies,
//! from 1 to 999. `T` is the tag: the first 16 hexadecimal characters of the
//! SHA-256 digest of the sealed value. [`join_session_cookie`] gives a value
//! from chunk cookies only if the tag of that value is equal to `T`. The tag
//! binds the chunk cookies to the head cookie.
//!
//! The tag is not a signature, and it does not authenticate the session. To
//! authenticate the session, give the result of [`join_session_cookie`] to
//! [`authenticate_session`](crate::helpers::session::authenticate_session).
//! That function unseals the value, and it verifies the signature and the
//! expiration of the access token.
//!
//! A session cookie name is `name`, or `name`, then `_`, then one or more
//! ASCII digits. Do not use these names for other cookies.
//!
//! # The size of a cookie
//!
//! The size of a cookie is the size of its name, plus 1 for the `=`, plus the
//! size of its value. An ASCII letter, an ASCII digit, `-`, `_` and `.` count
//! as 1 byte. Each other byte counts as 3 bytes, because a framework can
//! write it in the percent-encoded form. Thus the size is an upper limit. For
//! a sealed session of this SDK, the size is about 6 percent larger than the
//! count of the bytes. Do not increase `max_total_size` to compensate.
//!
//! No cookie in the result of [`split_session_cookie`] is larger than
//! [`DEFAULT_MAX_COOKIE_SIZE`].
//!
//! # What the functions do not do
//!
//! - They do not make the data smaller. The browser sends all cookies of the
//!   session with each request, in the `Cookie` header. The server sends them
//!   in `Set-Cookie` response headers. A server or a proxy has limits for the
//!   size of these headers. A request above the limit fails before the
//!   application runs, so the application cannot delete the cookies. Thus the
//!   application must give `max_total_size`.
//! - They do not delete cookies. The application must delete each name in
//!   `stale_names` in the same response that writes `cookies`. There are two
//!   reasons. The first reason is the size. The check of `max_total_size`
//!   counts only the cookies in `cookies`. If stale chunk cookies stay, the
//!   next `Cookie` header can be larger than the limit of the server. The
//!   second reason is an earlier session. Stale chunk cookies can be a full
//!   copy of the earlier sealed session. If the browser later has a head
//!   cookie with the marker of that earlier session, [`join_session_cookie`]
//!   gives the earlier session.
//! - They do not give a part of a session. When [`split_session_cookie`]
//!   gives an error, it gives no cookie. Write no session cookie then. The
//!   browser keeps the cookies of the earlier session, and
//!   [`join_session_cookie`] gives that earlier value on the next request.
//!   If the error occurs after a new sign-in, delete the session cookies
//!   ([`session_cookie_names`]). The earlier session can be the session of a
//!   different user. In each other condition, the application selects one of
//!   two actions. It deletes the session cookies and tells the user to sign
//!   in again, or it keeps the earlier session.
//! - They set no cookie attributes. Write each cookie of the session with the
//!   same attributes (`Path`, `Domain`, `Secure`, `HttpOnly`, `SameSite` and
//!   the lifetime). Delete a stale cookie with the same `Path` and `Domain`.
//!   For a name that starts with `__Host-` or `__Secure-`, also set `Secure`
//!   in the deletion. If not, the browser ignores the deletion. The
//!   attributes of one cookie must fit in 160 bytes. If they are larger,
//!   decrease `max_cookie_size` by the difference.
//! - They do not encode or decode a cookie. Write and read the cookies with
//!   the cookie functions of one framework. [`join_session_cookie`] must get
//!   the decoded values.
//! - They do not mix two sessions. Two responses to requests that the browser
//!   sent at the same time can leave cookies of two sessions.
//!   [`join_session_cookie`] then gives one full session or `None`. If the
//!   result is `None`, the user must sign in again.
//! - They do not know the `Path` or the `Domain` of a cookie. If the browser
//!   has two sets of session cookies with different `Path` or `Domain`
//!   attributes, the framework selects one cookie for each name. It does the
//!   same for a session in one cookie.
//! - They do not seal, unseal or verify. [`join_session_cookie`] does not
//!   check that its result is a sealed session. The unseal function does
//!   that check, but it does not verify the access token. Use
//!   [`authenticate_session`](crate::helpers::session::authenticate_session)
//!   to authenticate the session.
//!
//! # How to find `max_total_size`
//!
//! `max_total_size` is the largest size that all cookies of the session can
//! have together. The total is the sum of the cookie sizes, plus 2 bytes for
//! each `; ` between two cookies in the `Cookie` header. The SDK cannot know
//! the limits of your server. Use the smaller of these two numbers:
//!
//! - The request limit. Find the limit of your server and of each proxy for
//!   the request headers. Subtract the size of the other request headers and
//!   cookies. If the limit counts the full header line, also subtract 10
//!   bytes: the text `Cookie: ` and the line end. Subtract 2 bytes for the
//!   `; ` between the session cookies and the other cookies. In HTTP/2, a
//!   client can send each cookie as one header field with the name `cookie`.
//!   The limit of an HTTP/2 server can count each header field as its name,
//!   its value and 32 bytes. For such a limit, subtract 38 bytes more for
//!   each cookie of the session. The 38 bytes are the 6 bytes of the name
//!   `cookie` and the 32 bytes. The cookies of the session are the head
//!   cookie and each chunk cookie.
//! - The response limit. Find the limit of your server and of each proxy for
//!   the response headers. Subtract the size of the other response headers.
//!   Subtract 174 bytes for each cookie of the session: the text
//!   `Set-Cookie: `, the line end and 160 bytes of attributes. Each stale
//!   cookie that the application deletes adds one more `Set-Cookie` line.
//!   The cookies of the request give the count of the stale names.
//!
//! Take each limit from the documentation of the server version: the name of
//! the setting and its default. Do not take it from one quick test. A test
//! that sends the request in one write can give a number that is too large.
//!
//! Example: axum 0.8.9 with hyper 1.13.0 as its server. For an HTTP/1
//! request, hyper keeps the request line and all request headers in one
//! buffer. The setting is `hyper::server::conn::http1::Builder::max_buf_size`.
//! Its default is 417,792 bytes (the documentation of hyper tells "~400kb").
//! For an HTTP/2 request, the setting is
//! `hyper::server::conn::http2::Builder::max_header_list_size`. Its default
//! is 16,384 bytes, and the header list of one request must be smaller. Each
//! header field counts as its name, its value and 32 bytes. Thus the 38 bytes
//! for each cookie of the session are necessary for this limit. hyper has no
//! setting that limits the response headers. A proxy between the browser and
//! the application has its own limits.
//!
//! # Deploy sequence
//!
//! A version of the application that uses [`join_session_cookie`] also reads
//! the one cookie that an earlier version wrote. A version that does not use
//! [`join_session_cookie`] cannot read a session in chunks. It reads the
//! marker as the sealed value, and the unseal function gives an error. For an
//! application with more than one instance, use this sequence:
//!
//! 1. Deploy a version that reads with [`join_session_cookie`] and that
//!    writes one cookie only. A response of this version can write or delete
//!    the cookie `name`. Such a response must also delete each other name
//!    that [`session_cookie_names`] gives for the request. A logout is such a
//!    response.
//! 2. Make sure that each instance runs that version.
//! 3. Deploy the version that writes with [`split_session_cookie`].
//!
//! Rollback hazard: a version that does not delete the chunk cookies writes
//! the cookie `name` and leaves the chunk cookies in the browser. The `Cookie`
//! header can then be larger than the limit of the server. Roll back only to
//! the version of step 1.

use std::borrow::Borrow;
use std::collections::HashSet;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};

use crate::error::Error;

/// The default for the largest size of one cookie: 3936 bytes.
///
/// The number is 4096 minus 160. The 160 bytes are room for the attributes of
/// the cookie. [`split_session_cookie`] uses this number.
pub const DEFAULT_MAX_COOKIE_SIZE: usize = 3936;

/// The largest count of chunk cookies of one session.
const MAX_CHUNKS: usize = 999;
/// The start of the marker `chunks-N-T`.
const MARKER_PREFIX: &str = "chunks-";
/// The count of hexadecimal characters in the tag `T` of the marker.
const TAG_LENGTH: usize = 16;
/// The characters of a cookie name that are not ASCII letters or ASCII digits.
const NAME_PUNCTUATION: &[u8] = b"!#&'*+-.^_`|~";

/// The result of [`split_session_cookie`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitSessionCookieResult {
    /// The cookies to write, as (name, value) pairs. If the session is in
    /// chunks, the chunk cookies are first and the head cookie is last.
    pub cookies: Vec<(String, String)>,
    /// The cookie names to delete in the same response. Each one is a session
    /// cookie name from `existing_names` that is not in `cookies`.
    pub stale_names: Vec<String>,
}

/// Splits one sealed session into the cookies that the application writes.
///
/// No cookie in the result is larger than [`DEFAULT_MAX_COOKIE_SIZE`]. Use
/// [`split_session_cookie_with_max_cookie_size`] for a different limit.
///
/// - `name` is the cookie name of the session. It must not be empty. Each
///   character must be an ASCII letter, an ASCII digit or one of
///   ``! # & ' * + - . ^ _ ` | ~``.
/// - `value` is the sealed session that a seal function of the SDK gives,
///   for example [`seal_session`](crate::helpers::seal_session). It must not
///   be empty. Each character must be printable ASCII, but not a space, `"`,
///   `,`, `;` or `\`. It must not be a marker (`chunks-N-T`).
/// - `existing_names` gives the cookie names of the current request: a slice,
///   the keys of a map or an iterator.
/// - `max_total_size` is the largest size that all cookies of the session can
///   have together. Refer to
///   [How to find `max_total_size`](self#how-to-find-max_total_size).
///
/// If the session fits in one cookie, `cookies` has one cookie with the name
/// `name` and the sealed value. If not, `cookies` has the chunk cookies and
/// then the head cookie. Refer to
/// [The cookies of one session](self#the-cookies-of-one-session).
///
/// The application must delete each name in `stale_names` in the same
/// response that writes `cookies`. Refer to
/// [What the functions do not do](self#what-the-functions-do-not-do) and to
/// the [Deploy sequence](self#deploy-sequence).
///
/// # Errors
///
/// Returns [`Error::Builder`], and gives no cookie to write, if:
///
/// - `name` or `value` is not valid;
/// - the largest size of one cookie is too small for the head cookie, or for
///   a chunk cookie with one byte of the value;
/// - the value needs more than 999 chunk cookies;
/// - all cookies together are larger than `max_total_size`.
///
/// # Example
///
/// The write path with the `CookieJar` of axum-extra. The deletion of a stale
/// cookie has the `Path` and the `Secure` attribute of the write:
///
/// ```ignore
/// use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
/// use workos::helpers::split_session_cookie;
///
/// const COOKIE_NAME: &str = "wos-session";
/// // The number for your server and your proxies.
/// const MAX_TOTAL_SIZE: usize = 12_000;
///
/// fn write_session(jar: CookieJar, sealed: &str) -> Result<CookieJar, workos::Error> {
///     let request_names = jar.iter().map(|cookie| cookie.name());
///     // The error path: `?` gives the error to the caller, and this function
///     // writes no session cookie.
///     let split = split_session_cookie(COOKIE_NAME, sealed, request_names, MAX_TOTAL_SIZE)?;
///     let mut jar = jar;
///     for name in split.stale_names {
///         jar = jar.remove(Cookie::build(name).path("/").secure(true));
///     }
///     for cookie in split.cookies {
///         let cookie = Cookie::build(cookie)
///             .path("/")
///             .secure(true)
///             .http_only(true)
///             .same_site(SameSite::Lax);
///         jar = jar.add(cookie);
///     }
///     Ok(jar)
/// }
/// ```
///
/// If `write_session` gives an error after a new sign-in, delete the session
/// cookies. The example of [`session_cookie_names`] shows the deletion.
pub fn split_session_cookie<I>(
    name: &str,
    value: &str,
    existing_names: I,
    max_total_size: usize,
) -> Result<SplitSessionCookieResult, Error>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    split_session_cookie_with_max_cookie_size(
        name,
        value,
        existing_names,
        max_total_size,
        DEFAULT_MAX_COOKIE_SIZE,
    )
}

/// Splits one sealed session, with `max_cookie_size` as the largest size of
/// one cookie.
///
/// This function is the same as [`split_session_cookie`], but the application
/// gives the largest size of one cookie. Use it if the attributes of one
/// cookie are larger than 160 bytes: decrease [`DEFAULT_MAX_COOKIE_SIZE`] by
/// the difference.
///
/// The function uses `max_cookie_size` as given, also above 4096. A browser
/// does not store a cookie that is larger than 4096 bytes.
///
/// # Errors
///
/// Returns [`Error::Builder`] for the same conditions as
/// [`split_session_cookie`].
pub fn split_session_cookie_with_max_cookie_size<I>(
    name: &str,
    value: &str,
    existing_names: I,
    max_total_size: usize,
    max_cookie_size: usize,
) -> Result<SplitSessionCookieResult, Error>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let cookies = cookies_of_value(name, value, max_total_size, max_cookie_size)?;
    let written: HashSet<&str> = cookies
        .iter()
        .map(|(cookie_name, _)| cookie_name.as_str())
        .collect();
    let stale_names = session_names(name, existing_names, &written);
    Ok(SplitSessionCookieResult {
        cookies,
        stale_names,
    })
}

/// Reads the sealed session from the cookies of the current request.
///
/// `cookies` gives each (name, value) pair of the request, with the decoded
/// values: a slice of pairs, a map or an iterator of pairs. If a name occurs
/// two times, the first one counts.
///
/// If the head cookie `name` has a plain value, the result is that value. If
/// it has a marker, the result is the values of the chunk cookies that the
/// marker names, in sequence.
///
/// Returns `None` if:
///
/// - `name` is not valid (refer to [`split_session_cookie`]);
/// - the head cookie is absent or empty;
/// - the head cookie has a marker, and a chunk cookie that the marker names
///   is absent or empty;
/// - the head cookie has a marker, and the tag of the chunk values is not
///   equal to the tag of the marker.
///
/// The function gives no error for any cookie content. It does not check that
/// the result is a sealed session, and it does not authenticate the session.
/// Give the result to
/// [`authenticate_session`](crate::helpers::session::authenticate_session).
/// That function unseals the value, and it verifies the signature and the
/// expiration of the access token.
///
/// # Example
///
/// The read path with the `CookieJar` of axum-extra, which gives decoded
/// values:
///
/// ```ignore
/// use axum_extra::extract::cookie::CookieJar;
/// use workos::Client;
/// use workos::helpers::join_session_cookie;
/// use workos::helpers::session::{SessionState, authenticate_session};
///
/// const COOKIE_NAME: &str = "wos-session";
///
/// async fn read_session(client: &Client, jar: &CookieJar, password: &str) -> SessionState {
///     let request_cookies = jar.iter().map(|cookie| cookie.name_value());
///     // If join gives `None`, the value is empty and `authenticated` is `false`.
///     let sealed = join_session_cookie(COOKIE_NAME, request_cookies).unwrap_or_default();
///     authenticate_session(client, &sealed, password).await
/// }
/// ```
///
/// Use the session only if `authenticated` is `true` in the result.
pub fn join_session_cookie<I, K, V>(name: &str, cookies: I) -> Option<String>
where
    I: IntoIterator,
    I::Item: Borrow<(K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    if !is_valid_name(name) {
        return None;
    }
    let items: Vec<I::Item> = cookies.into_iter().collect();
    let pairs: Vec<(&str, &str)> = items
        .iter()
        .map(|item| {
            let pair: &(K, V) = item.borrow();
            (pair.0.as_ref(), pair.1.as_ref())
        })
        .collect();
    join_pairs(name, &pairs)
}

/// Gives each cookie name of the session, for a logout.
///
/// `existing_names` gives the cookie names of the current request: a slice,
/// the keys of a map or an iterator. The result has each element that is a
/// session cookie name of `name`: `name`, or `name`, then `_`, then one or
/// more ASCII digits. The names are in the sequence of `existing_names`, and
/// each name occurs one time.
///
/// Returns an empty `Vec` if `name` is not valid (refer to
/// [`split_session_cookie`]).
///
/// # Example
///
/// The logout with the `CookieJar` of axum-extra. Each deletion has the `Path`
/// and the `Secure` attribute of the write example of
/// [`split_session_cookie`]:
///
/// ```ignore
/// use axum_extra::extract::cookie::{Cookie, CookieJar};
/// use workos::helpers::session_cookie_names;
///
/// const COOKIE_NAME: &str = "wos-session";
///
/// fn delete_session(jar: CookieJar) -> CookieJar {
///     let names = session_cookie_names(COOKIE_NAME, jar.iter().map(|cookie| cookie.name()));
///     let mut jar = jar;
///     for name in names {
///         jar = jar.remove(Cookie::build(name).path("/").secure(true));
///     }
///     jar
/// }
/// ```
pub fn session_cookie_names<I>(name: &str, existing_names: I) -> Vec<String>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    if !is_valid_name(name) {
        return Vec::new();
    }
    session_names(name, existing_names, &HashSet::new())
}

fn invalid(message: &str) -> Error {
    Error::Builder(message.to_string())
}

/// The cookies of one session, after the check of each argument.
fn cookies_of_value(
    name: &str,
    value: &str,
    max_total_size: usize,
    max_cookie_size: usize,
) -> Result<Vec<(String, String)>, Error> {
    if !is_valid_name(name) {
        return Err(invalid(
            "session cookie name is empty or has a character that is not valid",
        ));
    }
    if value.is_empty() || !value.bytes().all(is_value_byte) {
        return Err(invalid(
            "session cookie value is empty or has a character that is not valid",
        ));
    }
    if parse_marker(value).is_some() {
        return Err(invalid("session cookie value must not be a marker"));
    }

    let name_weight = weight(name);
    let mut cookies = Vec::new();
    if cookie_size(name_weight, weight(value)) <= max_cookie_size {
        cookies.push((name.to_string(), value.to_string()));
    } else {
        let bytes = value.as_bytes();
        let mut position = 0;
        while position < bytes.len() {
            let index = cookies.len();
            if index >= MAX_CHUNKS {
                return Err(invalid(
                    "session cookie value needs more than 999 chunk cookies",
                ));
            }
            let chunk_name = format!("{name}_{index}");
            // The longest part of the value that fits after the name and `=`.
            let capacity = max_cookie_size.saturating_sub(cookie_size(weight(&chunk_name), 0));
            let mut used = 0usize;
            let mut end = position;
            while end < bytes.len() {
                let step = byte_weight(bytes[end]);
                if used + step > capacity {
                    break;
                }
                used += step;
                end += 1;
            }
            if end == position {
                return Err(invalid(
                    "max_cookie_size is too small for one byte of the value",
                ));
            }
            // The value is ASCII, so each byte position is a character boundary.
            cookies.push((chunk_name, value[position..end].to_string()));
            position = end;
        }
        let marker = format!("{MARKER_PREFIX}{}-{}", cookies.len(), tag_of(value));
        if cookie_size(name_weight, weight(&marker)) > max_cookie_size {
            return Err(invalid("max_cookie_size is too small for the head cookie"));
        }
        cookies.push((name.to_string(), marker));
    }

    // Each cookie after the first one adds 2 bytes: the `; ` in the header.
    let total = cookies
        .iter()
        .map(|(cookie_name, cookie_value)| cookie_size(weight(cookie_name), weight(cookie_value)))
        .fold(2 * (cookies.len() - 1), usize::saturating_add);
    if total > max_total_size {
        return Err(invalid(
            "session cookies together are larger than max_total_size",
        ));
    }
    Ok(cookies)
}

/// The value of the session in `pairs`. The first pair of a name counts.
fn join_pairs(name: &str, pairs: &[(&str, &str)]) -> Option<String> {
    let head = pairs
        .iter()
        .find(|(cookie_name, _)| *cookie_name == name)
        .map(|(_, cookie_value)| *cookie_value)
        .filter(|cookie_value| !cookie_value.is_empty())?;
    let Some((count, tag)) = parse_marker(head) else {
        return Some(head.to_string());
    };
    // One pass over the request cookies, for any count of cookies.
    let mut parts: Vec<Option<&str>> = vec![None; count];
    for (cookie_name, cookie_value) in pairs {
        if let Some(index) = chunk_index(name, cookie_name)
            && index < count
            && parts[index].is_none()
        {
            parts[index] = Some(*cookie_value);
        }
    }
    let mut value = String::new();
    for part in parts {
        let part = part.filter(|part| !part.is_empty())?;
        value.push_str(part);
    }
    // The time of this comparison does not show the first different character.
    verify_slices_are_equal(tag_of(&value).as_bytes(), tag.as_bytes()).ok()?;
    Some(value)
}

/// The session cookie names in `existing_names` that are not in `written`.
/// Each name occurs one time, in the sequence of its first occurrence.
fn session_names<I>(name: &str, existing_names: I, written: &HashSet<&str>) -> Vec<String>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut seen: HashSet<String> = HashSet::new();
    let mut names = Vec::new();
    for candidate in existing_names {
        let candidate = candidate.as_ref();
        if is_session_cookie_name(name, candidate)
            && !written.contains(candidate)
            && seen.insert(candidate.to_string())
        {
            names.push(candidate.to_string());
        }
    }
    names
}

/// A name is valid if it is not empty and each byte is an ASCII letter, an
/// ASCII digit or one of [`NAME_PUNCTUATION`].
fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || NAME_PUNCTUATION.contains(&byte))
}

/// The cookie-value bytes of RFC 6265: printable ASCII, but not a space, `"`,
/// `,`, `;` or `\`.
fn is_value_byte(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// True for `name`, and for `name`, then `_`, then one or more ASCII digits.
fn is_session_cookie_name(name: &str, candidate: &str) -> bool {
    candidate == name
        || candidate
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('_'))
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// The index of the chunk cookie `candidate`: `name`, then `_`, then 1 to 3
/// ASCII digits with no zero at the start. The digit `0` alone is an index.
fn chunk_index(name: &str, candidate: &str) -> Option<usize> {
    let digits = candidate.strip_prefix(name)?.strip_prefix('_')?;
    let canonical = (1..=3).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    if !canonical {
        return None;
    }
    digits.parse().ok()
}

/// The count and the tag of the marker `chunks-N-T`. `N` is 1 to 3 ASCII
/// digits with no zero at the start. `T` is exactly 16 characters of `0` to
/// `9` and `a` to `f`. Each other text is not a marker.
fn parse_marker(text: &str) -> Option<(usize, &str)> {
    let (digits, tag) = text.strip_prefix(MARKER_PREFIX)?.split_once('-')?;
    let count_is_valid = (1..=3).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && !digits.starts_with('0');
    let tag_is_valid = tag.len() == TAG_LENGTH
        && tag
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if !count_is_valid || !tag_is_valid {
        return None;
    }
    Some((digits.parse().ok()?, tag))
}

/// The first 16 hexadecimal characters of the SHA-256 digest of the text.
fn tag_of(text: &str) -> String {
    let mut tag = hex::encode(digest(&SHA256, text.as_bytes()));
    tag.truncate(TAG_LENGTH);
    tag
}

/// An ASCII letter, an ASCII digit, `-`, `_` and `.` have the weight 1. Each
/// other byte has the weight 3: the size of its percent-encoded form.
fn byte_weight(byte: u8) -> usize {
    if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
        1
    } else {
        3
    }
}

fn weight(text: &str) -> usize {
    text.bytes().map(byte_weight).fold(0, usize::saturating_add)
}

/// The size of a cookie: the name, the `=` and the value.
fn cookie_size(name_weight: usize, value_weight: usize) -> usize {
    name_weight.saturating_add(1).saturating_add(value_weight)
}

/// A container of a wrong kind gives a compile error, not an empty result.
/// The first example is the control: each call has a correct container, and
/// the example compiles.
///
/// ```
/// use workos::helpers::{join_session_cookie, session_cookie_names, split_session_cookie};
///
/// let cookies = std::collections::HashMap::from([("s", "v"), ("s_0", "old")]);
/// assert_eq!(session_cookie_names("s", cookies.keys()).len(), 2);
/// assert_eq!(join_session_cookie("s", &cookies), Some("v".to_string()));
/// let size: usize = 100;
/// assert!(split_session_cookie("s", "v", cookies.keys(), size).is_ok());
/// ```
///
/// A string is not a container of names:
///
/// ```compile_fail
/// use workos::helpers::session_cookie_names;
///
/// let names = session_cookie_names("s", "s_0");
/// ```
///
/// A map of cookies is not a container of names. Its keys are:
///
/// ```compile_fail
/// use workos::helpers::session_cookie_names;
///
/// let cookies = std::collections::HashMap::from([("s", "v"), ("s_0", "old")]);
/// let names = session_cookie_names("s", &cookies);
/// ```
///
/// A map of cookies is not a container of names for a split:
///
/// ```compile_fail
/// use workos::helpers::split_session_cookie;
///
/// let cookies = std::collections::HashMap::from([("s", "v"), ("s_0", "old")]);
/// let size: usize = 100;
/// let split = split_session_cookie("s", "v", &cookies, size);
/// ```
///
/// Names are not (name, value) pairs:
///
/// ```compile_fail
/// use workos::helpers::join_session_cookie;
///
/// let cookies = std::collections::HashMap::from([("s", "v"), ("s_0", "old")]);
/// let value = join_session_cookie("s", cookies.keys());
/// ```
///
/// A size is not a signed number:
///
/// ```compile_fail
/// use workos::helpers::split_session_cookie;
///
/// let cookies = std::collections::HashMap::from([("s", "v"), ("s_0", "old")]);
/// let size: i64 = 100;
/// let split = split_session_cookie("s", "v", cookies.keys(), size);
/// ```
#[cfg(doctest)]
struct WrongContainers;
