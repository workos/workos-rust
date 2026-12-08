// @oagen-ignore-file
//! Tests for the session cookie helpers: the case table in
//! `fixtures/session_cookie_cases.json`, the properties of the functions, and
//! more inputs. A generator with a fixed seed gives the inputs for P1 to P6
//! and for P10.
//! The tests make no network call. The cookie password is a test value.
//!
//! The properties. P1 to P6 are for the inputs for which split gives a result.
//!
//! - P1: join of the cookies that split gives is the value.
//! - P2: the application writes the cookies and does not delete the stale
//!   names. Then join gives the new value, for any cookies of the request.
//! - P3: the application deletes the stale names and writes the cookies. Then
//!   the session cookie names in the jar are exactly the written names. Each
//!   other cookie is the same as before.
//! - P4: no cookie is larger than `max_cookie_size`, and the total size is not
//!   larger than `max_total_size`.
//! - P5: a value that fits gives one cookie with the name and the full value.
//! - P6: after the deletion of the names that `session_cookie_names` gives,
//!   join gives `None`.
//! - P7: join gives no error and has no long run time for hostile cookies.
//! - P8: chunk cookies with no head cookie give `None`. A head cookie with a
//!   plain value and old chunk cookies give the plain value.
//! - P9: a character of a name that is special in a regular expression is
//!   plain text.
//! - P10: a head cookie with a marker and the chunk cookies of a different
//!   value give `None`.
// Test helpers intentionally panic on invalid setup.
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use serde_json::Value;
use workos::Error;
use workos::helpers::{
    DEFAULT_MAX_COOKIE_SIZE, SessionData, SplitSessionCookieResult, join_session_cookie,
    seal_session, session_cookie_names, split_session_cookie,
    split_session_cookie_with_max_cookie_size, unseal_session,
};

const PASSWORD: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NO_NAMES: [&str; 0] = [];
const NO_LIMIT: usize = 1_000_000;

// ---------------------------------------------------------------------------
// Helpers of the tests. They do not use the code of the SDK for the sizes,
// the tag and the name rules, so that they are a second calculation.
// ---------------------------------------------------------------------------

fn byte_weight(byte: u8) -> usize {
    match byte {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => 1,
        _ => 3,
    }
}

fn weight(text: &str) -> usize {
    text.bytes().map(byte_weight).sum()
}

fn cookie_size(name: &str, value: &str) -> usize {
    weight(name) + 1 + weight(value)
}

fn total_size(cookies: &[(String, String)]) -> usize {
    let sizes: usize = cookies
        .iter()
        .map(|(name, value)| cookie_size(name, value))
        .sum();
    sizes + 2 * (cookies.len() - 1)
}

fn tag(text: &str) -> String {
    hex::encode(digest(&SHA256, text.as_bytes()))[..16].to_string()
}

fn marker(count: usize, text: &str) -> String {
    format!("chunks-{count}-{}", tag(text))
}

fn is_session_name(name: &str, candidate: &str) -> bool {
    if candidate == name {
        return true;
    }
    let prefix = format!("{name}_");
    candidate.len() > prefix.len()
        && candidate.starts_with(&prefix)
        && candidate[prefix.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit())
}

fn is_invalid_argument<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Builder(_)))
}

fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

/// The request cookies of a browser: one cookie for each name.
#[derive(Clone, Debug, Default, PartialEq)]
struct Jar(Vec<(String, String)>);

impl Jar {
    fn set(&mut self, name: &str, value: &str) {
        match self.0.iter_mut().find(|(existing, _)| existing == name) {
            Some(entry) => entry.1 = value.to_string(),
            None => self.0.push((name.to_string(), value.to_string())),
        }
    }

    fn delete(&mut self, name: &str) {
        self.0.retain(|(existing, _)| existing != name);
    }

    fn names(&self) -> Vec<&str> {
        self.0.iter().map(|(name, _)| name.as_str()).collect()
    }

    fn map(&self) -> BTreeMap<String, String> {
        self.0.iter().cloned().collect()
    }

    /// Writes the result of a split. If `delete_stale` is true, deletes the
    /// stale names first.
    fn write(&mut self, split: &SplitSessionCookieResult, delete_stale: bool) {
        if delete_stale {
            for name in &split.stale_names {
                self.delete(name);
            }
        }
        for (name, value) in &split.cookies {
            self.set(name, value);
        }
    }

    fn join(&self, name: &str) -> Option<String> {
        join_session_cookie(name, &self.0)
    }

    fn logout(&mut self, name: &str) {
        for stale in session_cookie_names(name, self.names()) {
            self.delete(&stale);
        }
    }
}

// ---------------------------------------------------------------------------
// The case table.
// ---------------------------------------------------------------------------

fn cases(function: &str) -> Vec<Value> {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/session_cookie_cases.json")).unwrap();
    let cases: Vec<Value> = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["fn"] == function)
        .cloned()
        .collect();
    // The table tells how many cases each function has.
    assert_eq!(
        cases.len() as u64,
        fixture["counts"][function],
        "{function}"
    );
    cases
}

fn id(case: &Value) -> &str {
    case["id"].as_str().unwrap()
}

/// A text of the table: a string, or `{repeat, bytes}`.
fn text(spec: &Value) -> String {
    match spec {
        Value::String(text) => text.clone(),
        Value::Object(spec) => {
            let unit = spec["repeat"].as_str().unwrap().as_bytes();
            let bytes = usize::try_from(spec["bytes"].as_u64().unwrap()).unwrap();
            (0..bytes)
                .map(|i| char::from(unit[i % unit.len()]))
                .collect()
        }
        other => panic!("not a text: {other}"),
    }
}

fn texts(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap().to_string())
        .collect()
}

fn pairs(list: &Value) -> Vec<(String, String)> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|pair| (pair[0].as_str().unwrap().to_string(), text(&pair[1])))
        .collect()
}

fn cookie_map(object: &Value) -> BTreeMap<String, String> {
    object
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| (name.clone(), text(value)))
        .collect()
}

/// A size of the table. `None` if `usize` cannot hold it on this platform.
fn size(number: &Value) -> Option<usize> {
    usize::try_from(number.as_u64().unwrap()).ok()
}

/// Calls split with the arguments of a case. A case with no `max_cookie_size`
/// calls the function that uses the default. `None` if `usize` cannot hold a
/// size of the case.
fn split_case(input: &Value, existing: &[&str]) -> Option<Result<SplitSessionCookieResult, Error>> {
    let name = input["name"].as_str().unwrap();
    let value = text(&input["value"]);
    let max_total_size = size(&input["max_total_size"])?;
    Some(match input.get("max_cookie_size") {
        None => split_session_cookie(name, &value, existing, max_total_size),
        Some(max_cookie_size) => split_session_cookie_with_max_cookie_size(
            name,
            &value,
            existing,
            max_total_size,
            size(max_cookie_size)?,
        ),
    })
}

fn has_error(case: &Value) -> bool {
    match case.get("error") {
        None => false,
        Some(error) => {
            assert_eq!(error, "invalid_argument", "{}", id(case));
            assert!(case.get("expect").is_none(), "{}", id(case));
            true
        }
    }
}

#[test]
fn case_table_split() {
    let cases = cases("split");
    assert_eq!(cases.len(), 601);
    let (mut results, mut errors, mut skipped) = (0, 0, 0);
    for case in &cases {
        let id = id(case);
        let input = &case["in"];
        let existing = texts(&input["existing_names"]);
        let existing: Vec<&str> = existing.iter().map(String::as_str).collect();
        let Some(result) = split_case(input, &existing) else {
            skipped += 1;
            continue;
        };
        if has_error(case) {
            assert!(is_invalid_argument(&result), "{id}: {result:?}");
            errors += 1;
        } else {
            let result = result.unwrap_or_else(|error| panic!("{id}: {error}"));
            let expect = &case["expect"];
            assert_eq!(result.cookies, pairs(&expect["cookies"]), "{id}");
            assert_eq!(result.stale_names, texts(&expect["stale_names"]), "{id}");
            results += 1;
        }
    }
    if cfg!(target_pointer_width = "64") {
        assert_eq!((results, errors, skipped), (323, 278, 0));
    }
}

#[test]
fn case_table_join() {
    let cases = cases("join");
    assert_eq!(cases.len(), 489);
    let (mut values, mut absent, mut pair_cases) = (0, 0, 0);
    for case in &cases {
        let id = id(case);
        let input = &case["in"];
        let name = input["name"].as_str().unwrap();
        // For a name that is not valid, join gives `None`.
        let expect = if has_error(case) || case["expect"].is_null() {
            None
        } else {
            Some(text(&case["expect"]))
        };
        if let Some(cookies) = input.get("cookies") {
            // A map has no sequence: each sequence and each map type must agree.
            let cookies = cookie_map(cookies);
            let slice: Vec<(&str, &str)> = cookies
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let reversed: Vec<(&str, &str)> = slice.iter().rev().copied().collect();
            let hash_map: HashMap<String, String> = cookies.clone().into_iter().collect();
            assert_eq!(join_session_cookie(name, slice.as_slice()), expect, "{id}");
            assert_eq!(join_session_cookie(name, &reversed), expect, "{id}");
            assert_eq!(join_session_cookie(name, &cookies), expect, "{id}");
            assert_eq!(join_session_cookie(name, &hash_map), expect, "{id}");
        } else {
            // A sequence of pairs, where a name can occur two times.
            let pairs = pairs(&input["cookie_pairs"]);
            let slice: Vec<(&str, &str)> = pairs
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            assert_eq!(join_session_cookie(name, slice.as_slice()), expect, "{id}");
            assert_eq!(join_session_cookie(name, &pairs), expect, "{id}");
            assert_eq!(
                join_session_cookie(name, slice.iter().copied()),
                expect,
                "{id}"
            );
            pair_cases += 1;
        }
        match expect {
            Some(_) => values += 1,
            None => absent += 1,
        }
    }
    assert_eq!((values, absent, pair_cases), (324, 165, 13));
}

#[test]
fn case_table_names() {
    let cases = cases("names");
    assert_eq!(cases.len(), 116);
    let mut errors = 0;
    for case in &cases {
        let id = id(case);
        let input = &case["in"];
        let name = input["name"].as_str().unwrap();
        let existing = texts(&input["existing_names"]);
        // For a name that is not valid, the result is an empty `Vec`.
        let expect = if has_error(case) {
            errors += 1;
            Vec::new()
        } else {
            texts(&case["expect"])
        };
        assert_eq!(session_cookie_names(name, &existing), expect, "{id}");
        let slices: Vec<&str> = existing.iter().map(String::as_str).collect();
        assert_eq!(
            session_cookie_names(name, slices.as_slice()),
            expect,
            "{id}"
        );
        assert_eq!(session_cookie_names(name, existing.iter()), expect, "{id}");
    }
    assert_eq!(errors, 52);
}

#[test]
fn case_table_scenarios() {
    let cases = cases("scenario");
    assert_eq!(cases.len(), 42);
    for case in &cases {
        let id = id(case);
        let scenario = &case["scenario"];
        let expect = &case["expect"];
        let name = scenario["name"].as_str().unwrap();
        let start = Jar(pairs(&scenario["jar"]));
        let join_before = match &expect["join_before"] {
            Value::Null => None,
            spec => Some(text(spec)),
        };
        let new_value = Some(text(&expect["join"]));

        // 1. The read before the write.
        assert_eq!(start.join(name), join_before, "{id}");

        // 2. The write.
        let split = split_case(scenario, &start.names())
            .unwrap()
            .unwrap_or_else(|error| panic!("{id}: {error}"));
        assert_eq!(split.cookies, pairs(&expect["cookies"]), "{id}");
        assert_eq!(split.stale_names, texts(&expect["stale_names"]), "{id}");

        // 3. The stale names stay: the read gives the new value.
        let mut without_delete = start.clone();
        without_delete.write(&split, false);
        assert_eq!(
            without_delete.map(),
            cookie_map(&expect["jar_without_delete"]),
            "{id}"
        );
        assert_eq!(without_delete.join(name), new_value, "{id}");

        // 4. The application deletes the stale names.
        let mut with_delete = start.clone();
        with_delete.write(&split, true);
        assert_eq!(
            with_delete.map(),
            cookie_map(&expect["jar_with_delete"]),
            "{id}"
        );
        assert_eq!(with_delete.join(name), new_value, "{id}");

        // 5. The session cookie names are exactly the written names.
        let written: BTreeSet<&str> = split
            .cookies
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        let found = session_cookie_names(name, with_delete.names());
        assert_eq!(
            found.iter().map(String::as_str).collect::<BTreeSet<_>>(),
            written,
            "{id}"
        );
        assert_eq!(found.len(), written.len(), "{id}");

        // 6. The logout.
        for mut jar in [without_delete, with_delete] {
            jar.logout(name);
            assert_eq!(jar.map(), cookie_map(&expect["jar_after_logout"]), "{id}");
            assert_eq!(jar.join(name), None, "{id}");
        }
    }
}

// ---------------------------------------------------------------------------
// The properties. A generator with a fixed seed gives the inputs for P1 to P6
// and for P10.
// ---------------------------------------------------------------------------

/// SplitMix64: the same sequence on each run and on each platform.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number from 0 to `limit - 1`.
    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next_u64() % limit as u64).unwrap()
    }

    fn text(&mut self, alphabet: &[u8], length: usize) -> String {
        (0..length)
            .map(|_| char::from(alphabet[self.below(alphabet.len())]))
            .collect()
    }

    /// A valid cookie name. It can have each permitted special character.
    fn name(&mut self) -> String {
        const NAME_BYTES: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#&'*+-.^_`|~";
        let length = 1 + self.below(10);
        self.text(NAME_BYTES, length)
    }

    /// A valid cookie value of 1 to `limit` bytes, from one of four alphabets.
    fn value(&mut self, limit: usize) -> String {
        let length = 1 + self.below(limit);
        const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
        const LIGHT: &[u8] = b"abcXYZ019-_.";
        const HEAVY: &[u8] = b"+/=!~*()@:";
        let all: Vec<u8> = (0x21u8..=0x7E)
            .filter(|byte| !matches!(byte, b'"' | b',' | b';' | b'\\'))
            .collect();
        match self.below(4) {
            0 => self.text(BASE64, length),
            1 => self.text(LIGHT, length),
            2 => self.text(HEAVY, length),
            _ => self.text(&all, length),
        }
    }
}

/// The smallest `max_cookie_size` with which the head cookie always fits.
fn head_size(name: &str) -> usize {
    cookie_size(name, "chunks-999-0123456789abcdef")
}

/// Request cookies of all kinds. The jar has one cookie for each name. It can
/// have the cookies of an earlier session of a different size. It can have a
/// head cookie with the marker of a different session. It can have too few or
/// too many chunk cookies. It can have names with zeros at the start, and
/// cookies of other names.
fn start_jar(rng: &mut Rng, name: &str) -> Jar {
    let mut jar = Jar::default();
    for other in ["theme", "csrf-token"] {
        if rng.below(2) == 0 {
            let value = rng.value(20);
            jar.set(other, &value);
        }
    }
    // These names are not session cookie names of `name`.
    for suffix in [
        "x", "_x", "_", "_1_2", "_-1", ".0", "_1x", "_\u{661}", "_ 1",
    ] {
        if rng.below(3) == 0 {
            let value = rng.value(20);
            jar.set(&format!("{name}{suffix}"), &value);
        }
    }
    if rng.below(4) != 0 {
        // An earlier session, in one cookie or in chunks.
        let old = rng.value(300);
        let max_cookie_size = head_size(name) + rng.below(40);
        let split = split_session_cookie_with_max_cookie_size(
            name,
            &old,
            NO_NAMES,
            NO_LIMIT,
            max_cookie_size,
        );
        if let Ok(split) = split {
            jar.write(&split, false);
        }
    }
    if rng.below(3) == 0 {
        // A head cookie with the marker of a different session.
        let other = rng.value(50);
        jar.set(name, &marker(1 + rng.below(5), &other));
    }
    if rng.below(3) == 0 {
        // Too few chunk cookies.
        jar.delete(&format!("{name}_{}", rng.below(3)));
    }
    if rng.below(3) == 0 {
        // Too many chunk cookies.
        for _ in 0..rng.below(6) {
            let value = rng.value(30);
            jar.set(&format!("{name}_{}", rng.below(12)), &value);
        }
    }
    if rng.below(3) == 0 {
        // Session cookie names with zeros at the start.
        let value = rng.value(30);
        jar.set(&format!("{name}_0{}", rng.below(10)), &value);
        jar.set(&format!("{name}_00{}", rng.below(10)), &value);
    }
    jar
}

#[test]
fn properties_p1_to_p6_hold_for_generated_inputs() {
    let mut rng = Rng(0x5E55_10C0_0C1E_2026);
    let (mut results, mut chunked, mut errors) = (0, 0, 0);
    for round in 0..600 {
        let name = rng.name();
        let value = rng.value(500);
        let max_cookie_size = match rng.below(8) {
            // Too small for the head cookie, if the value does not fit.
            0 => rng.below(head_size(&name)),
            1 => DEFAULT_MAX_COOKIE_SIZE,
            _ => head_size(&name) + rng.below(80),
        };
        let start = start_jar(&mut rng, &name);
        let context =
            format!("round {round}: name {name:?}, value {value:?}, size {max_cookie_size}");

        let result = split_session_cookie_with_max_cookie_size(
            &name,
            &value,
            start.names(),
            NO_LIMIT,
            max_cookie_size,
        );
        let fits = cookie_size(&name, &value) <= max_cookie_size;
        let split = match result {
            Ok(split) => split,
            Err(error) => {
                // A value that fits in one cookie never gives an error here.
                assert!(matches!(error, Error::Builder(_)), "{context}");
                assert!(!fits, "{context}");
                errors += 1;
                continue;
            }
        };
        results += 1;
        let cookies = &split.cookies;
        let written: BTreeSet<&str> = cookies.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(written.len(), cookies.len(), "{context}");

        // P1: the round trip.
        assert_eq!(
            join_session_cookie(&name, cookies),
            Some(value.clone()),
            "{context}"
        );

        // P2: the stale names stay, and the read gives the new value.
        let mut without_delete = start.clone();
        without_delete.write(&split, false);
        assert_eq!(without_delete.join(&name), Some(value.clone()), "{context}");

        // P3: after the deletion, the session cookie names are exactly the
        // written names, and each other cookie is the same as before.
        let mut with_delete = start.clone();
        with_delete.write(&split, true);
        assert_eq!(with_delete.join(&name), Some(value.clone()), "{context}");
        let session_names: BTreeSet<&str> = with_delete
            .names()
            .into_iter()
            .filter(|candidate| is_session_name(&name, candidate))
            .collect();
        assert_eq!(session_names, written, "{context}");
        let others = |jar: &Jar| -> Vec<(String, String)> {
            jar.0
                .iter()
                .filter(|(candidate, _)| !is_session_name(&name, candidate))
                .cloned()
                .collect()
        };
        assert_eq!(others(&with_delete), others(&start), "{context}");
        for stale in &split.stale_names {
            assert!(is_session_name(&name, stale), "{context}");
            assert!(!written.contains(stale.as_str()), "{context}");
            assert!(start.names().contains(&stale.as_str()), "{context}");
        }

        // P4: the size of each cookie and the total size. The total size is
        // exact: one byte less gives the error.
        for (cookie_name, cookie_value) in cookies {
            assert!(
                cookie_size(cookie_name, cookie_value) <= max_cookie_size,
                "{context}"
            );
        }
        let total = total_size(cookies);
        let exact = split_session_cookie_with_max_cookie_size(
            &name,
            &value,
            start.names(),
            total,
            max_cookie_size,
        );
        assert_eq!(exact.ok().as_ref(), Some(&split), "{context}");
        let too_small = split_session_cookie_with_max_cookie_size(
            &name,
            &value,
            start.names(),
            total - 1,
            max_cookie_size,
        );
        assert!(is_invalid_argument(&too_small), "{context}");

        if fits {
            // P5: a value that fits gives one cookie with the full value.
            assert_eq!(cookies, &[(name.clone(), value.clone())], "{context}");
        } else {
            chunked += 1;
            // The chunk cookies in sequence, and then the head cookie.
            let (head, chunks) = cookies.split_last().unwrap();
            assert_eq!(
                head,
                &(name.clone(), marker(chunks.len(), &value)),
                "{context}"
            );
            let mut joined = String::new();
            for (index, (chunk_name, chunk_value)) in chunks.iter().enumerate() {
                assert_eq!(chunk_name, &format!("{name}_{index}"), "{context}");
                assert!(!chunk_value.is_empty(), "{context}");
                joined.push_str(chunk_value);
                // Each chunk is the longest part that fits.
                if let Some(next) = value.as_bytes().get(joined.len()) {
                    let size = cookie_size(chunk_name, chunk_value) + byte_weight(*next);
                    assert!(size > max_cookie_size, "{context}");
                }
            }
            assert_eq!(joined, value, "{context}");
        }

        // P6: after the logout, the read gives `None`.
        for mut jar in [without_delete, with_delete] {
            jar.logout(&name);
            assert_eq!(jar.join(&name), None, "{context}");
            assert_eq!(others(&jar), others(&start), "{context}");
            assert!(
                !jar.names()
                    .iter()
                    .any(|candidate| is_session_name(&name, candidate)),
                "{context}"
            );
        }
    }
    // The generator gives each kind of result many times.
    assert_eq!(results + errors, 600);
    assert!(results >= 400, "results: {results}");
    assert!(chunked >= 200, "chunked: {chunked}");
    assert!(errors >= 20, "errors: {errors}");
}

#[test]
fn p7_hostile_cookies_give_none_and_no_long_run_time() {
    let start = Instant::now();
    let value = "v".repeat(3000);

    // A marker with no chunk cookies, and with one chunk cookie of 999.
    let head = marker(999, &value);
    assert_eq!(join_session_cookie("s", [("s", head.as_str())]), None);
    let one_chunk = [("s", head.as_str()), ("s_0", value.as_str())];
    assert_eq!(join_session_cookie("s", one_chunk), None);

    // 10,000 chunk cookies with no head cookie.
    let names: Vec<String> = (0..10_000).map(|index| format!("s_{index}")).collect();
    let orphans: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "x")).collect();
    assert_eq!(join_session_cookie("s", &orphans), None);

    // 10,000 chunk cookies, and a head cookie whose tag is not their tag.
    let mut with_head = orphans.clone();
    with_head.push(("s", "chunks-999-0123456789abcdef"));
    assert_eq!(join_session_cookie("s", &with_head), None);

    // 10,000 cookies with the name of one chunk cookie.
    let mut repeated: Vec<(&str, &str)> = vec![("s_0", "x"); 10_000];
    repeated.push(("s", "chunks-2-0123456789abcdef"));
    assert_eq!(join_session_cookie("s", &repeated), None);

    // Names and values of 1,000,000 bytes.
    let long = "a".repeat(1_000_000);
    let long_chunk = format!("{long}_0");
    let long_head = marker(1, &long);
    let cookies = [
        (long.as_str(), long_head.as_str()),
        (long_chunk.as_str(), long.as_str()),
        ("s", long.as_str()),
    ];
    assert_eq!(join_session_cookie("s", cookies), Some(long.clone()));
    assert_eq!(join_session_cookie(&long, cookies), Some(long.clone()));
    assert_eq!(join_session_cookie("t", cookies), None);

    // 100,000 names for a logout, with each name two times.
    let many: Vec<String> = (0..100_000).map(|index| format!("s_{index}")).collect();
    let twice = many.iter().chain(many.iter());
    assert_eq!(session_cookie_names("s", twice), many);
    let split = split_session_cookie("s", "abc", &many, NO_LIMIT).unwrap();
    assert_eq!(split.stale_names, many);

    // A value that needs more than 999 chunk cookies gives the error.
    let result = split_session_cookie_with_max_cookie_size("s", &long, NO_NAMES, usize::MAX, 30);
    assert!(is_invalid_argument(&result));

    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn p8_join_ignores_chunk_cookies_with_no_head_cookie() {
    let value = "abcdefghijklmnopqrstuvwxyzABCD";
    let split = split_session_cookie_with_max_cookie_size("s", value, NO_NAMES, NO_LIMIT, 27);
    let cookies = split.unwrap().cookies;
    assert_eq!(cookies.len(), 3);
    assert_eq!(join_session_cookie("s", &cookies), Some(value.to_string()));

    // No head cookie: `None`.
    let (_, chunks) = cookies.split_last().unwrap();
    assert_eq!(join_session_cookie("s", chunks), None);

    // An empty head cookie: `None`.
    let mut jar = Jar(cookies.clone());
    jar.set("s", "");
    assert_eq!(jar.join("s"), None);

    // A head cookie with a plain value, and the old chunk cookies: the plain value.
    jar.set("s", "plain");
    assert_eq!(jar.join("s"), Some("plain".to_string()));

    // A plain value that is almost a marker stays a plain value.
    for plain in [
        "chunks-2",
        "chunks-0-0123456789abcdef",
        "chunks-02-0123456789abcdef",
        "chunks-1000-0123456789abcdef",
        "chunks-2-0123456789ABCDEF",
        "chunks-2-0123456789abcde",
        "chunks-2-0123456789abcdef0",
        "Chunks-2-0123456789abcdef",
        "chunks-2-0123456789abcdef ",
    ] {
        jar.set("s", plain);
        assert_eq!(jar.join("s"), Some(plain.to_string()), "{plain}");
    }
}

#[test]
fn p9_special_characters_in_a_name_are_plain_text() {
    // Each name has a twin: a name that a regular expression made from the
    // name matches, but that is a different name.
    for (name, twin) in [
        ("a.b", "aXb"),
        ("a*b", "aab"),
        ("a+b", "aab"),
        ("^ab", "ab"),
        ("a|b", "a"),
        ("a.*", "abc"),
        ("s^", "s"),
        ("a'b", "ab"),
        ("!#&'*+-.^_`|~", "x"),
    ] {
        let value = "0123456789abcdefghijABCDEFGHIJ+/==";
        let max_cookie_size = head_size(name) + 2;
        let existing = [
            name.to_string(),
            twin.to_string(),
            format!("{name}_0"),
            format!("{twin}_0"),
            format!("{name}_7"),
            format!("{twin}_7"),
        ];
        let split = split_session_cookie_with_max_cookie_size(
            name,
            value,
            &existing,
            NO_LIMIT,
            max_cookie_size,
        )
        .unwrap();
        assert!(split.cookies.len() > 2, "{name}");
        assert_eq!(split.stale_names, [format!("{name}_7")], "{name}");
        assert_eq!(
            session_cookie_names(name, &existing),
            [name.to_string(), format!("{name}_0"), format!("{name}_7")],
            "{name}"
        );

        // The cookies of the twin do not change the result.
        let mut jar = Jar(vec![
            (twin.to_string(), "twin".to_string()),
            (format!("{twin}_0"), "twin".to_string()),
            (format!("{twin}_1"), "twin".to_string()),
        ]);
        assert_eq!(jar.join(name), None, "{name}");
        jar.write(&split, true);
        assert_eq!(jar.join(name), Some(value.to_string()), "{name}");
        assert_eq!(jar.join(twin), Some("twin".to_string()), "{name}");
        jar.logout(name);
        assert_eq!(jar.join(name), None, "{name}");
        assert_eq!(jar.join(twin), Some("twin".to_string()), "{name}");
    }
}

#[test]
fn p10_chunk_cookies_bind_to_the_head_cookie() {
    let mut rng = Rng(0xB1ED_0000_0000_0010);
    for round in 0..200 {
        let name = rng.name();
        // The two values have the same size, so they have the same count of chunks.
        let length = 100 + rng.below(200);
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let new = rng.text(alphabet, length);
        let old = rng.text(alphabet, length);
        if new == old {
            continue;
        }
        let max_cookie_size = head_size(&name) + rng.below(20);
        let split = |value: &str| {
            split_session_cookie_with_max_cookie_size(
                &name,
                value,
                NO_NAMES,
                NO_LIMIT,
                max_cookie_size,
            )
            .unwrap()
            .cookies
        };
        let (new_cookies, old_cookies) = (split(&new), split(&old));
        let count = new_cookies.len() - 1;
        assert!(count >= 3, "round {round}");
        assert_eq!(old_cookies.len(), new_cookies.len(), "round {round}");
        let new_jar = Jar(new_cookies);
        let old_jar = Jar(old_cookies);
        assert_eq!(new_jar.join(&name), Some(new.clone()), "round {round}");

        // The head cookie of the new session, and the chunk cookies of the old one.
        let mut jar = old_jar.clone();
        jar.set(&name, &marker(count, &new));
        assert_eq!(jar.join(&name), None, "round {round}");

        // The chunk cookies of two sessions.
        let mut jar = new_jar.clone();
        let index = rng.below(count);
        let chunk = format!("{name}_{index}");
        let old_chunk = old_jar.map()[&chunk].clone();
        if old_chunk != new_jar.map()[&chunk] {
            jar.set(&chunk, &old_chunk);
            assert_eq!(jar.join(&name), None, "round {round}");
        }

        // One chunk cookie with one different character.
        let mut jar = new_jar.clone();
        let mut bytes = new_jar.map()[&chunk].clone().into_bytes();
        let position = rng.below(bytes.len());
        bytes[position] = if bytes[position] == b'#' { b'$' } else { b'#' };
        jar.set(&chunk, &String::from_utf8(bytes).unwrap());
        assert_eq!(jar.join(&name), None, "round {round}");

        // The correct count with a different tag.
        let mut jar = new_jar.clone();
        let mut wrong = marker(count, &new).into_bytes();
        let last = wrong.len() - 1 - rng.below(16);
        wrong[last] = if wrong[last] == b'0' { b'1' } else { b'0' };
        jar.set(&name, &String::from_utf8(wrong).unwrap());
        assert_eq!(jar.join(&name), None, "round {round}");

        // A count that is not the count of the chunk cookies.
        for other_count in [count - 1, count + 1] {
            let mut jar = new_jar.clone();
            jar.set(&name, &marker(other_count, &new));
            assert_eq!(jar.join(&name), None, "round {round}");
        }

        // Two chunk cookies in the sequence of the other one.
        let mut jar = new_jar.clone();
        let (first, second) = (format!("{name}_0"), format!("{name}_1"));
        let (first_value, second_value) = (
            new_jar.map()[&first].clone(),
            new_jar.map()[&second].clone(),
        );
        if first_value != second_value {
            jar.set(&first, &second_value);
            jar.set(&second, &first_value);
            assert_eq!(jar.join(&name), None, "round {round}");
        }
    }
}

// ---------------------------------------------------------------------------
// More inputs.
// ---------------------------------------------------------------------------

#[test]
fn default_size_of_one_cookie_is_3936() {
    assert_eq!(DEFAULT_MAX_COOKIE_SIZE, 3936);

    // The name `s` and the `=` use 2 bytes of the 3936.
    let fits = "a".repeat(3934);
    let split = split_session_cookie("s", &fits, NO_NAMES, NO_LIMIT).unwrap();
    assert_eq!(split.cookies, [("s".to_string(), fits)]);

    let too_large = "a".repeat(3935);
    let split = split_session_cookie("s", &too_large, NO_NAMES, NO_LIMIT).unwrap();
    let names: Vec<&str> = split
        .cookies
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(names, ["s_0", "s_1", "s"]);
    assert_eq!(split.cookies[0].1.len(), 3932);
    assert_eq!(split.cookies[2].1, marker(2, &too_large));

    // The two functions agree for the default.
    let with_size = split_session_cookie_with_max_cookie_size(
        "s",
        &too_large,
        NO_NAMES,
        NO_LIMIT,
        DEFAULT_MAX_COOKIE_SIZE,
    );
    assert_eq!(with_size.unwrap(), split);

    // The function uses a size above 4096 as given.
    let large =
        split_session_cookie_with_max_cookie_size("s", &too_large, NO_NAMES, NO_LIMIT, 5000);
    assert_eq!(large.unwrap().cookies, [("s".to_string(), too_large)]);
}

#[test]
fn a_byte_that_a_framework_can_encode_counts_as_3() {
    // 10 bytes with the weight 3: the size is 1 + 1 + 30.
    let value = "+/=+/=+/=+";
    let fits = split_session_cookie_with_max_cookie_size("s", value, NO_NAMES, NO_LIMIT, 32);
    assert_eq!(fits.unwrap().cookies.len(), 1);
    let result = split_session_cookie_with_max_cookie_size("s", value, NO_NAMES, NO_LIMIT, 31);
    let cookies = result.unwrap().cookies;
    // Each chunk cookie `s_0=` has 27 bytes for the value: 9 bytes of weight 3.
    assert_eq!(
        cookies,
        owned(&[
            ("s_0", "+/=+/=+/="),
            ("s_1", "+"),
            ("s", marker(2, value).as_str())
        ])
    );
    // A name with a special character also counts as 3 for each such byte.
    let fits = split_session_cookie_with_max_cookie_size("~", "abc", NO_NAMES, NO_LIMIT, 7);
    assert_eq!(fits.unwrap().cookies.len(), 1);
    let result = split_session_cookie_with_max_cookie_size("~", "abc", NO_NAMES, NO_LIMIT, 6);
    assert!(is_invalid_argument(&result));
}

#[test]
fn split_gives_the_error_for_each_argument_that_is_not_valid() {
    let split = |name: &str, value: &str, max_total_size: usize, max_cookie_size: usize| {
        split_session_cookie_with_max_cookie_size(
            name,
            value,
            ["s", "s_0"],
            max_total_size,
            max_cookie_size,
        )
    };
    assert!(split("s", "abc", NO_LIMIT, 100).is_ok());
    for name in [
        "",
        "a b",
        "a=b",
        "a;b",
        "$s",
        "s%",
        "a\"b",
        "caf\u{e9}",
        "s\n",
        "s\0",
    ] {
        assert!(
            is_invalid_argument(&split(name, "abc", NO_LIMIT, 100)),
            "{name:?}"
        );
        assert_eq!(join_session_cookie(name, [(name, "abc")]), None, "{name:?}");
        assert_eq!(session_cookie_names(name, [name]), NO_NAMES, "{name:?}");
    }
    for value in [
        "",
        "a b",
        "a\"b",
        "a,b",
        "a;b",
        "a\\b",
        "a\tb",
        "a\n",
        "caf\u{e9}",
        "\u{7f}",
    ] {
        assert!(
            is_invalid_argument(&split("s", value, NO_LIMIT, 100)),
            "{value:?}"
        );
    }
    // A value that is a marker.
    let result = split("s", "chunks-3-0123456789abcdef", NO_LIMIT, 100);
    assert!(is_invalid_argument(&result));
    // Sizes that are too small.
    let value = "abcdefghijklmnopqrstuvwxyz";
    assert!(is_invalid_argument(&split("s", value, NO_LIMIT, 0)));
    assert!(is_invalid_argument(&split("s", value, NO_LIMIT, 26)));
    assert!(split("s", value, NO_LIMIT, 27).is_ok());
    assert!(is_invalid_argument(&split("s", value, 0, 100)));
    assert!(is_invalid_argument(&split("s", value, 27, 100)));
    assert!(split("s", value, 28, 100).is_ok());
    // The message of the error does not have the value.
    let error = split("s", "secret value", NO_LIMIT, 100).unwrap_err();
    assert!(!error.to_string().contains("secret"));
}

#[cfg(target_pointer_width = "64")]
#[test]
fn split_uses_a_size_above_the_range_of_32_bits_as_given() {
    let small = split_session_cookie_with_max_cookie_size("s", "abc", ["s_0"], 1_000_000, 27);
    let large =
        split_session_cookie_with_max_cookie_size("s", "abc", ["s_0"], 1_000_000_000_000, 27);
    assert_eq!(small.unwrap(), large.unwrap());

    let value = "abcdefghijklmnopqrstuvwxyz".repeat(8);
    let small = split_session_cookie_with_max_cookie_size("s", &value, NO_NAMES, 1_000_000, 40);
    for size in [2_147_483_648, 1_000_000_000_000, usize::MAX] {
        let large = split_session_cookie_with_max_cookie_size("s", &value, NO_NAMES, size, 40);
        assert_eq!(small.as_ref().ok(), large.as_ref().ok(), "{size}");
        assert!(large.is_ok(), "{size}");
        let one = split_session_cookie_with_max_cookie_size("s", &value, NO_NAMES, size, size);
        assert_eq!(
            one.unwrap().cookies,
            [("s".to_string(), value.clone())],
            "{size}"
        );
    }
}

#[test]
fn text_that_is_not_ascii_gives_no_error() {
    // A plain head value is the result as it is.
    let plain = "caf\u{e9} \u{1f36a}";
    assert_eq!(
        join_session_cookie("s", [("s", plain)]),
        Some(plain.to_string())
    );

    // The tag is the tag of the UTF-8 bytes of the value.
    assert_eq!(tag("abc"), "ba7816bf8f01cfea");
    assert_eq!(tag("\u{1f600}"), "f0443a342c5ef547");
    let cookies = [("s", "chunks-1-f0443a342c5ef547"), ("s_0", "\u{1f600}")];
    assert_eq!(
        join_session_cookie("s", cookies),
        Some("\u{1f600}".to_string())
    );
    let value = "caf\u{e9}\u{1f600}\u{661}";
    let head = marker(2, value);
    let cookies = [
        ("s_1", "\u{1f600}\u{661}"),
        ("s", head.as_str()),
        ("s_0", "caf\u{e9}"),
    ];
    assert_eq!(join_session_cookie("s", cookies), Some(value.to_string()));
    // A different normalization form of the text has a different tag.
    let cookies = [
        ("s", head.as_str()),
        ("s_0", "cafe\u{301}"),
        ("s_1", "\u{1f600}\u{661}"),
    ];
    assert_eq!(join_session_cookie("s", cookies), None);

    // Cookie names that are not ASCII are not session cookie names.
    let names = [
        "s",
        "s_\u{661}",
        "s_\u{ff11}",
        "\u{ff53}",
        "s_1\u{e9}",
        "caf\u{e9}",
        "s_1",
    ];
    assert_eq!(session_cookie_names("s", names), ["s", "s_1"]);
    let split = split_session_cookie("s", "abc", names, NO_LIMIT).unwrap();
    assert_eq!(split.stale_names, ["s_1"]);
    let cookies = [
        ("s_\u{661}", "x"),
        ("caf\u{e9}", "x"),
        ("s", "abc"),
        ("\u{1f36a}", "x"),
    ];
    assert_eq!(join_session_cookie("s", cookies), Some("abc".to_string()));
    let cookies = [("s", "chunks-1-ca978112ca1bbdca"), ("s_\u{660}", "a")];
    assert_eq!(join_session_cookie("s", cookies), None);
}

#[test]
fn a_name_that_is_longer_than_255_bytes_is_a_valid_name() {
    let name = "n".repeat(300);
    let chunk = format!("{name}_12");
    let other = format!("{name}_x");
    let names = [name.as_str(), chunk.as_str(), other.as_str(), "n"];
    assert_eq!(
        session_cookie_names(&name, names),
        [name.as_str(), chunk.as_str()]
    );

    let value = "v".repeat(5000);
    let split = split_session_cookie(&name, &value, names, NO_LIMIT).unwrap();
    assert_eq!(split.cookies.len(), 3);
    assert_eq!(split.stale_names, [chunk.as_str()]);
    for (cookie_name, cookie_value) in &split.cookies {
        assert!(cookie_size(cookie_name, cookie_value) <= DEFAULT_MAX_COOKIE_SIZE);
    }
    assert_eq!(join_session_cookie(&name, &split.cookies), Some(value));

    // A name of 70,000 bytes, and a session cookie name with 70,000 digits.
    let long = "s".repeat(70_000);
    let long_chunk = format!("s_{}", "1".repeat(70_000));
    assert_eq!(
        session_cookie_names("s", [long.as_str(), long_chunk.as_str()]),
        [long_chunk.as_str()]
    );
}

#[test]
fn each_container_of_the_request_cookies_gives_the_same_result() {
    let value = "abcdefghijklmnopqrstuvwxyz";
    let head = marker(2, value);
    let pairs = [
        ("other", "x"),
        ("s_1", "nopqrstuvwxyz"),
        ("s", head.as_str()),
        ("s_0", "abcdefghijklm"),
    ];
    let expect = Some(value.to_string());

    // A slice of pairs, an array, a `Vec`, and an iterator of pairs.
    assert_eq!(join_session_cookie("s", &pairs[..]), expect);
    assert_eq!(join_session_cookie("s", pairs), expect);
    assert_eq!(join_session_cookie("s", pairs.to_vec()), expect);
    assert_eq!(join_session_cookie("s", pairs.iter()), expect);
    assert_eq!(
        join_session_cookie("s", pairs.iter().map(|(name, value)| (*name, *value))),
        expect
    );
    let strings = owned(&pairs);
    assert_eq!(join_session_cookie("s", &strings), expect);
    assert_eq!(join_session_cookie("s", strings.as_slice()), expect);
    assert_eq!(join_session_cookie("s", strings.clone()), expect);
    // A map.
    let hash_map: HashMap<&str, &str> = pairs.into_iter().collect();
    assert_eq!(join_session_cookie("s", &hash_map), expect);
    let tree_map: BTreeMap<String, String> = strings.iter().cloned().collect();
    assert_eq!(join_session_cookie("s", &tree_map), expect);
    assert_eq!(join_session_cookie("s", tree_map.clone()), expect);
    // No cookies.
    assert_eq!(join_session_cookie("s", &[] as &[(&str, &str)]), None);
    assert_eq!(
        join_session_cookie("s", &HashMap::<String, String>::new()),
        None
    );

    // The names: a slice, an array, a `Vec`, the keys of a map and an iterator.
    let names = ["other", "s_1", "s", "s_0", "s_1"];
    let expect = ["s_1", "s", "s_0"];
    assert_eq!(session_cookie_names("s", &names[..]), expect);
    assert_eq!(session_cookie_names("s", names), expect);
    assert_eq!(session_cookie_names("s", names.to_vec()), expect);
    let name_strings = names.map(String::from);
    assert_eq!(session_cookie_names("s", &name_strings), expect);
    assert_eq!(session_cookie_names("s", name_strings), expect);
    assert_eq!(
        session_cookie_names("s", pairs.iter().map(|(name, _)| name)),
        expect
    );
    assert_eq!(
        session_cookie_names("s", tree_map.keys()),
        ["s", "s_0", "s_1"]
    );
    assert_eq!(session_cookie_names("s", NO_NAMES), NO_NAMES);
    let split = split_session_cookie("s", "abc", tree_map.keys(), NO_LIMIT).unwrap();
    assert_eq!(split.stale_names, ["s_0", "s_1"]);
    let split = split_session_cookie("s", "abc", &names[..], NO_LIMIT).unwrap();
    assert_eq!(split.stale_names, ["s_1", "s_0"]);
}

#[test]
fn the_first_pair_of_a_name_counts() {
    let first = Some("first".to_string());
    assert_eq!(
        join_session_cookie("s", [("s", "first"), ("s", "second")]),
        first
    );
    // An empty first value counts too: the result is `None`.
    assert_eq!(join_session_cookie("s", [("s", ""), ("s", "second")]), None);

    // The chunk cookies, also when the head cookie comes after a chunk cookie.
    let value = "abcdef";
    let head = marker(2, value);
    let pairs = [
        ("s_0", "abc"),
        ("s", head.as_str()),
        ("s_1", "def"),
        ("s_0", "XYZ"),
        ("s_1", "XYZ"),
        ("s", "plain"),
    ];
    assert_eq!(join_session_cookie("s", pairs), Some(value.to_string()));
    let pairs = [
        ("s", head.as_str()),
        ("s_0", ""),
        ("s_0", "abc"),
        ("s_1", "def"),
    ];
    assert_eq!(join_session_cookie("s", pairs), None);
    let pairs = [
        ("s", head.as_str()),
        ("s_0", "abc"),
        ("s_1", "XYZ"),
        ("s_1", "def"),
    ];
    assert_eq!(join_session_cookie("s", pairs), None);

    // Each name of a logout and of a split occurs one time, at its first position.
    let names = ["s_1", "s", "s_1", "s_0", "s", "s_0"];
    assert_eq!(session_cookie_names("s", names), ["s_1", "s", "s_0"]);
    let split = split_session_cookie("s", "abc", names, NO_LIMIT).unwrap();
    assert_eq!(split.stale_names, ["s_1", "s_0"]);
}

#[test]
fn the_functions_have_three_public_paths() {
    let cookies = [("s", "abc")];
    let expect = Some("abc".to_string());
    assert_eq!(workos::join_session_cookie("s", cookies), expect);
    assert_eq!(workos::helpers::join_session_cookie("s", cookies), expect);
    assert_eq!(
        workos::helpers::session_cookie::join_session_cookie("s", cookies),
        expect
    );
    assert_eq!(workos::DEFAULT_MAX_COOKIE_SIZE, 3936);
    assert_eq!(workos::session_cookie_names("s", ["s"]), ["s"]);
    let split: workos::SplitSessionCookieResult =
        workos::split_session_cookie("s", "abc", ["s_0"], 5).unwrap();
    assert_eq!(split.cookies, owned(&cookies));
    assert_eq!(split.stale_names, ["s_0"]);
    let split = workos::split_session_cookie_with_max_cookie_size("s", "abc", ["s_0"], 5, 5);
    assert_eq!(split.unwrap().cookies, owned(&cookies));
}

/// A sealed session of about `target` bytes. The access token has the size
/// that gives this result.
fn sealed_session(target: usize) -> (String, String) {
    let token_length = target * 3 / 4 - 100;
    let access_token: String = (0..token_length)
        .map(|index| char::from(b"abcdefghijklmnopqrstuvwxyz0123456789-_."[index % 39]))
        .collect();
    let session = SessionData {
        access_token: access_token.clone().into(),
        refresh_token: "refresh-token".into(),
        user: None,
        impersonator: None,
    };
    (seal_session(&session, PASSWORD).unwrap(), access_token)
}

#[test]
fn a_sealed_session_of_the_sdk_goes_through_split_and_join() {
    for (target, cookie_count) in [(3000, 1), (5500, 3), (9900, 4)] {
        let (sealed, access_token) = sealed_session(target);
        assert!(sealed.len().abs_diff(target) < 100, "{}", sealed.len());

        let mut jar = Jar(owned(&[("theme", "dark"), ("wos-session_7", "stale")]));
        let split = split_session_cookie("wos-session", &sealed, jar.names(), 12_000).unwrap();
        assert_eq!(split.cookies.len(), cookie_count, "{target}");
        assert_eq!(split.stale_names, ["wos-session_7"], "{target}");
        jar.write(&split, true);

        let joined = jar.join("wos-session").unwrap();
        assert_eq!(joined, sealed, "{target}");
        let session = unseal_session(&joined, PASSWORD).unwrap();
        assert_eq!(session.access_token.expose(), access_token, "{target}");

        // The size is an upper limit: about 6 percent above the count of bytes.
        let ratio = weight(&sealed) as f64 / sealed.len() as f64;
        assert!((1.03..1.10).contains(&ratio), "{target}: {ratio}");

        // A version with no join reads the head cookie only. A marker does not unseal.
        if cookie_count > 1 {
            let head = jar.map()["wos-session"].clone();
            assert!(head.starts_with("chunks-"), "{target}");
            assert!(unseal_session(&head, PASSWORD).is_err(), "{target}");
        }

        jar.logout("wos-session");
        assert_eq!(
            jar.map(),
            cookie_map(&serde_json::json!({"theme": "dark"})),
            "{target}"
        );
    }

    // A session that is larger than `max_total_size` gives the error.
    let (sealed, _) = sealed_session(9900);
    let result = split_session_cookie("wos-session", &sealed, NO_NAMES, 8_000);
    assert!(is_invalid_argument(&result));
}

/// The full text of an error: the message and the two debug forms, for the
/// error and for each source of the error.
fn error_text(error: &Error) -> String {
    let mut text = format!("{error}\n{error:?}\n{error:#?}");
    let mut source = std::error::Error::source(error);
    while let Some(inner) = source {
        text.push_str(&format!("\n{inner}\n{inner:?}\n{inner:#?}"));
        source = inner.source();
    }
    text
}

/// True if `text` has 8 or more characters of `secret` in sequence.
fn has_part_of(text: &str, secret: &str) -> bool {
    let text = text.as_bytes();
    secret
        .as_bytes()
        .windows(8)
        .any(|part| text.windows(8).any(|window| window == part))
}

#[test]
fn the_text_of_an_error_has_no_part_of_an_argument() {
    // The secret texts: a sealed session of the SDK, and a valid cookie name.
    let (sealed, _) = sealed_session(3000);
    let secret_name = "c2VjcmV0LXNlc3Npb24tdGV4dA";
    let stale = format!("{secret_name}_7");

    // The control: the check finds 8 characters of a secret text.
    let control = format!("name {} is not valid", &sealed[100..108]);
    assert!(has_part_of(&control, &sealed));
    assert!(!has_part_of("name is not valid", &sealed));

    // This sealed session is not a valid name: it has `/` or `=`.
    assert!(sealed.contains(['/', '=']));
    let with_space = format!("{sealed} {sealed}");
    let marker_value = marker(3, &sealed);
    let long = sealed.repeat(2);
    // With this size, a chunk cookie has room for one byte of the value, and
    // the head cookie does not fit.
    let small = weight(secret_name) + 8;
    // Each case gives the error at a different check of split:
    // 0: the name. The name and the value are in the wrong sequence.
    // 1: the characters of the value.
    // 2: a value that is a marker.
    // 3: the count of chunk cookies.
    // 4: the room for one byte of the value.
    // 5: the room for the head cookie.
    // 6: the total size.
    let cases = [
        (
            sealed.as_str(),
            "wos-session",
            NO_LIMIT,
            DEFAULT_MAX_COOKIE_SIZE,
        ),
        (
            secret_name,
            with_space.as_str(),
            NO_LIMIT,
            DEFAULT_MAX_COOKIE_SIZE,
        ),
        (
            secret_name,
            marker_value.as_str(),
            NO_LIMIT,
            DEFAULT_MAX_COOKIE_SIZE,
        ),
        (secret_name, long.as_str(), NO_LIMIT, small),
        (secret_name, sealed.as_str(), NO_LIMIT, 0),
        (secret_name, &sealed[..64], NO_LIMIT, small),
        (secret_name, sealed.as_str(), 0, DEFAULT_MAX_COOKIE_SIZE),
    ];
    for (index, (name, value, max_total_size, max_cookie_size)) in cases.into_iter().enumerate() {
        // The text of the error must have no part of an argument.
        let arguments = [name, value, stale.as_str()];
        let result = split_session_cookie_with_max_cookie_size(
            name,
            value,
            arguments,
            max_total_size,
            max_cookie_size,
        );
        let text = error_text(&result.unwrap_err());
        for argument in arguments {
            assert!(!has_part_of(&text, argument), "case {index}: {text}");
        }
    }

    // The function with the default size gives the same error.
    let error = split_session_cookie(&sealed, "wos-session", [&sealed], NO_LIMIT).unwrap_err();
    assert!(!has_part_of(&error_text(&error), &sealed));

    // For a sealed session as the name, join and `session_cookie_names` give
    // no error. The results are `None` and an empty `Vec`.
    let cookies = [(sealed.as_str(), "abc")];
    assert_eq!(join_session_cookie(&sealed, cookies), None);
    assert_eq!(session_cookie_names(&sealed, [&sealed]), NO_NAMES);
}
