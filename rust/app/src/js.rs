//! JavaScript value semantics the Node server's output depends on: `JSON.parse` key order,
//! `JSON.stringify` (number format included), `String(v)`, truthiness and `String.prototype.trim`.

use serde_json::{Map, Value};

/// `JSON.parse`: `None` where it would throw. Keys come out in JS order.
///
/// shortcut: a lone UTF-16 surrogate escape (half an emoji, which `JSON.stringify` writes)
/// becomes U+FFFD, since a Rust string cannot hold it; JS keeps the half.
pub fn parse(text: &str) -> Option<Value> {
    serde_json::from_str(text)
        .ok()
        .or_else(|| serde_json::from_str(&replace_lone_surrogates(text)?).ok())
        .map(js_order)
}

/// `text` with each `\uD800`-`\uDFFF` escape that is not half of a pair replaced by
/// `�`; `None` when there is none.
fn replace_lone_surrogates(text: &str) -> Option<String> {
    let surrogate = |s: &str, low: bool| {
        s.strip_prefix("\\u")
            .and_then(|hex| u16::from_str_radix(hex.get(..4)?, 16).ok())
            .is_some_and(|u| (u & 0xFC00) == if low { 0xDC00 } else { 0xD800 })
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut replaced = false;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if surrogate(rest, false) && surrogate(&rest[6..], true) {
            out.push_str(&rest[..12]);
            rest = &rest[12..];
        } else if surrogate(rest, false) || surrogate(rest, true) {
            out.push_str("\\uFFFD");
            rest = &rest[6..];
            replaced = true;
        } else {
            // Any other escape, `\\` included: the backslash and the character after it.
            let len = rest[1..].chars().next().map_or(1, |c| 1 + c.len_utf8());
            out.push_str(&rest[..len]);
            rest = &rest[len..];
        }
    }
    out.push_str(rest);
    replaced.then_some(out)
}

/// JS objects list array-index keys first, ascending, then the others in insertion order.
pub fn js_order(v: Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(a.into_iter().map(js_order).collect()),
        Value::Object(m) => {
            let (mut index, rest): (Vec<_>, Vec<_>) =
                m.into_iter().partition(|(k, _)| array_index(k).is_some());
            index.sort_by_key(|(k, _)| array_index(k));
            Value::Object(
                index
                    .into_iter()
                    .chain(rest)
                    .map(|(k, v)| (k, js_order(v)))
                    .collect(),
            )
        }
        v => v,
    }
}

fn array_index(key: &str) -> Option<u32> {
    let n: u32 = key.parse().ok()?;
    (n != u32::MAX && n.to_string() == key).then_some(n)
}

/// `JSON.stringify(v)`, or `JSON.stringify(v, null, 2)` when `pretty`.
pub fn stringify(v: &Value, pretty: bool) -> String {
    let mut out = String::new();
    write(&mut out, v, pretty, 0);
    out
}

fn write(out: &mut String, v: &Value, pretty: bool, depth: usize) {
    let newline = |out: &mut String, depth: usize| {
        if pretty {
            out.push('\n');
            out.push_str(&"  ".repeat(depth));
        }
    };
    match v {
        Value::Array(a) if a.is_empty() => out.push_str("[]"),
        Value::Object(m) if m.is_empty() => out.push_str("{}"),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, depth + 1);
                write(out, item, pretty, depth + 1);
            }
            newline(out, depth);
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, item)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, depth + 1);
                out.push_str(&quote(k));
                out.push_str(if pretty { ": " } else { ":" });
                write(out, item, pretty, depth + 1);
            }
            newline(out, depth);
            out.push('}');
        }
        Value::Number(_) => out.push_str(&number(v)),
        Value::String(s) => out.push_str(&quote(s)),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Null => out.push_str("null"),
    }
}

/// A JSON string literal; serde_json escapes exactly the characters `JSON.stringify` does.
pub fn quote(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

/// `Number.prototype.toString` of a parsed number: JS holds every number as an f64.
fn number(v: &Value) -> String {
    let f = v.as_f64().unwrap_or(f64::NAN);
    if f.is_finite() {
        ryu_js::Buffer::new().format(f).to_owned()
    } else {
        "null".to_owned()
    }
}

/// `String(v)`, as a template literal shows it; `None` is `undefined`.
pub fn string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) => "null".to_owned(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(n @ Value::Number(_)) => number(n),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    string(Some(x))
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".to_owned(),
    }
}

pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// `a === b` for parsed values: objects are never identical to another parse.
pub fn strict_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) | (Some(Value::Null), Some(Value::Null)) => true,
        (Some(Value::Number(x)), Some(Value::Number(y))) => x.as_f64() == y.as_f64(),
        (Some(Value::String(x)), Some(Value::String(y))) => x == y,
        (Some(Value::Bool(x)), Some(Value::Bool(y))) => x == y,
        _ => false,
    }
}

/// `v.key`: reading a property of `null` throws; other primitives have none we read.
pub fn prop<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    match v {
        Value::Null => Err(format!("Cannot read properties of null (reading '{key}')")),
        Value::Object(m) => Ok(m.get(key)),
        _ => Ok(None),
    }
}

/// The name zod gives a received value's type.
pub fn type_name(v: Option<&Value>) -> &'static str {
    match v {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}

/// `String.prototype.trim`: Unicode White_Space without U+0085, plus the BOM.
pub fn trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

/// The UTF-16 length JS reports for a string.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `Math.round`: halves go up (`-2.5` → `-2`), unlike `f64::round`.
pub fn round(x: f64) -> f64 {
    let floor = x.floor();
    if x - floor >= 0.5 { floor + 1.0 } else { floor }
}

/// A JS number as `JSON.stringify` sends it: an integral value has no fraction.
pub fn num(f: f64) -> Value {
    if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0 {
        Value::from(f as i64)
    } else {
        Value::from(f)
    }
}

pub fn object(pairs: impl IntoIterator<Item = (&'static str, Option<Value>)>) -> Value {
    Value::Object(
        pairs
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k.to_owned(), v)))
            .collect::<Map<_, _>>(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numbers_print_as_js() {
        let v =
            parse(r#"[1.0, -0.0, -0, 12345678901234567890, 1e21, 1e-7, 1.5e300, 0.1, 123e-20]"#)
                .unwrap();
        assert_eq!(
            stringify(&v, false),
            "[1,0,0,12345678901234567000,1e+21,1e-7,1.5e+300,0.1,1.23e-18]"
        );
    }

    #[test]
    fn round_is_math_round() {
        let cases = [
            (2.5, 3.0),
            (-2.5, -2.0),
            (-0.5, 0.0),
            (0.49999999999999994, 0.0),
            (10.4, 10.0),
            (-10.6, -11.0),
            (4503599627370497.0, 4503599627370497.0),
        ];
        for (x, want) in cases {
            assert_eq!(round(x), want, "{x}");
        }
        assert_eq!(num(round(-0.4)).to_string(), "0");
        assert_eq!(num(192.0).to_string(), "192");
        assert_eq!(num(0.5).to_string(), "0.5");
    }

    #[test]
    fn keys_follow_js_order() {
        let v = parse(r#"{"b":1,"10":2,"2":3,"01":4,"-1":5,"4294967295":6,"4294967294":7,"+1":8,"0":9,"b":10}"#).unwrap();
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            [
                "0",
                "2",
                "10",
                "4294967294",
                "b",
                "01",
                "-1",
                "4294967295",
                "+1"
            ]
        );
        assert_eq!(v["b"], 10);
    }

    #[test]
    fn pretty_matches_json_stringify() {
        let v = json!({"a": [], "b": {}, "c": [1, {"d": "x\n\u{1}\u{2028}"}]});
        assert_eq!(
            stringify(&v, true),
            "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    1,\n    {\n      \"d\": \"x\\n\\u0001\u{2028}\"\n    }\n  ]\n}"
        );
    }

    #[test]
    fn string_and_truthiness() {
        assert_eq!(string(Some(&json!([1, null, "a", [2, 3]]))), "1,,a,2,3");
        assert_eq!(string(Some(&json!({"a": 1}))), "[object Object]");
        assert_eq!(string(Some(&json!(5.0))), "5");
        assert_eq!(string(None), "undefined");
        assert!(
            !truthy(Some(&json!(0.0))) && !truthy(Some(&json!(""))) && truthy(Some(&json!([])))
        );
        assert!(
            strict_eq(Some(&json!(42)), Some(&json!(42.0)))
                && !strict_eq(Some(&json!({})), Some(&json!({})))
        );
    }

    #[test]
    fn lone_surrogates_parse() {
        // JSON.stringify writes half an emoji as an escape; such a line must still parse.
        for text in [r#"{"t":"a\ud83d"}"#, r#"{"t":"\udc00b"}"#, r#""\ud800""#] {
            assert!(parse(text).is_some(), "{text}");
        }
        assert_eq!(parse(r#""a\ud83d""#).unwrap(), "a\u{fffd}");
        assert_eq!(parse(r#""😀\\ud83d""#).unwrap(), "😀\\ud83d");
        assert_eq!(parse(r#""\\\ud83d""#).unwrap(), "\\\u{fffd}");
    }

    #[test]
    fn trim_uses_js_whitespace() {
        assert_eq!(trim("\u{a0}\u{feff} a \u{3000}\t"), "a");
        assert_eq!(trim("\u{85}a"), "\u{85}a");
        assert_eq!(utf16_len("a😀"), 3);
    }
}
