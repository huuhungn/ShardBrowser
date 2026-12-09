//! Playwright's URL glob (`urlMatches` with a string and no `baseURL`, as a connectOverCDP
//! context has none): `resolveGlobBase` + `globToRegexPattern` from patchright-core 1.61.1's
//! `utils/isomorphic/urlMatch.ts` (Apache-2.0, Copyright Microsoft Corporation; see
//! vendor/playwright/NOTICE).

use regex_lite::Regex;

const ESCAPED: &[char] = &[
    '$', '^', '+', '.', '*', '(', ')', '|', '\\', '?', '{', '}', '[', ']',
];

/// `urlMatches(undefined, url, glob)`; a glob that is not valid throws as in Playwright.
pub fn url_matches(url: &str, glob: &str) -> Result<bool, String> {
    Ok(compile(glob)?.is_none_or(|re| re.is_match(url)))
}

/// The glob's regex, compiled once for a route; `None` (the empty glob) matches every URL.
pub fn compile(glob: &str) -> Result<Option<Regex>, String> {
    if glob.is_empty() {
        return Ok(None);
    }
    let pattern = glob_to_regex(&resolve_glob_base(glob))?;
    Regex::new(&pattern).map(Some).map_err(|e| e.to_string())
}

fn glob_to_regex(glob: &str) -> Result<String, String> {
    let chars: Vec<char> = glob.chars().collect();
    let mut tokens = String::from("^");
    let mut in_group = false;
    let push = |tokens: &mut String, c: char| {
        if ESCAPED.contains(&c) {
            tokens.push('\\');
        }
        tokens.push(c);
    };
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            i += 1;
            push(&mut tokens, chars[i]);
            i += 1;
            continue;
        }
        if c == '*' {
            let before = i.checked_sub(1).map(|j| chars[j]);
            let mut stars = 1;
            while chars.get(i + 1) == Some(&'*') {
                stars += 1;
                i += 1;
            }
            if stars > 1 {
                if chars.get(i + 1) == Some(&'/') {
                    tokens += if before == Some('/') {
                        "((.+/)|)"
                    } else {
                        "(.*/)"
                    };
                    i += 1;
                } else {
                    tokens += "(.*)";
                }
            } else {
                tokens += "([^/]*)";
            }
            i += 1;
            continue;
        }
        let quoted = || serde_json::to_string(glob).unwrap_or_default();
        match c {
            '{' if in_group => {
                return Err(format!(
                    "Invalid glob pattern {}: nested '{{' is not supported",
                    quoted()
                ));
            }
            '{' => {
                in_group = true;
                tokens.push('(');
            }
            '}' if !in_group => {
                return Err(format!("Invalid glob pattern {}: unmatched '}}'", quoted()));
            }
            '}' => {
                in_group = false;
                tokens.push(')');
            }
            ',' if in_group => tokens.push('|'),
            ',' => tokens += "\\,",
            c => push(&mut tokens, c),
        }
        i += 1;
    }
    if in_group {
        return Err(format!(
            "Invalid glob pattern {}: unmatched '{{'",
            serde_json::to_string(glob).unwrap_or_default()
        ));
    }
    tokens.push('$');
    Ok(tokens)
}

/// `resolveGlobBase(undefined, glob)`: an absolute glob is normalized by the URL parser, with
/// its glob characters kept out of the way of the parse.
fn resolve_glob_base(glob: &str) -> String {
    if glob.starts_with('*') {
        return glob.to_owned();
    }
    let glob = glob.replace("\\\\?", "?");
    if ["about:", "data:", "chrome:", "edge:", "file:"]
        .iter()
        .any(|p| glob.starts_with(p))
    {
        return glob;
    }
    let mut tokens: Vec<(String, String)> = Vec::new();
    let mut map = |original: &str, replacement: String| {
        if original.is_empty() {
            return String::new();
        }
        tokens.push((replacement.clone(), original.to_owned()));
        replacement
    };
    let relative: Vec<String> = glob
        .split('/')
        .enumerate()
        .map(|(index, token)| {
            if matches!(token, "." | ".." | "") {
                return token.to_owned();
            }
            if index == 0 && token.ends_with(':') {
                if token.contains('*') || token.contains('{') {
                    return map(token, "http:".to_owned());
                }
                return token.to_owned();
            }
            match token.find('?') {
                None => map(token, format!("$_{index}_$")),
                Some(q) => {
                    let prefix = map(&token[..q], format!("$_{index}_$"));
                    prefix + &map(&token[q..], format!("?$_{index}_$"))
                }
            }
        })
        .collect();
    let relative = relative.join("/");
    // Unparsable: the tokens go back into the glob as it was.
    let (mut resolved, origin) = match reqwest::Url::parse(&relative) {
        Ok(url) => (url.to_string(), url.origin().ascii_serialization()),
        Err(_) => (relative, String::new()),
    };
    // A JS Map keeps the first insertion's place when a key is set again.
    let mut seen: Vec<(String, String)> = Vec::new();
    for (token, original) in tokens {
        match seen.iter_mut().find(|(t, _)| *t == token) {
            Some(entry) => entry.1 = original,
            None => seen.push((token, original)),
        }
    }
    for (token, original) in seen {
        let original = if origin.contains(&token) {
            original.to_lowercase()
        } else {
            original
        };
        resolved = resolved.replacen(&token, &original, 1);
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_match_as_in_playwright() {
        let m = |url: &str, glob: &str| url_matches(url, glob).unwrap();
        assert!(m("http://127.0.0.1:5000/form.html", "**/form.html"));
        assert!(!m("http://127.0.0.1:5000/index.html", "**/never.html"));
        assert!(m(
            "http://127.0.0.1:5000/index.html",
            "http://127.0.0.1:5000/index.html"
        ));
        assert!(m("https://example.com/", "https://EXAMPLE.com"));
        assert!(m("https://a.com/x/y.js", "https://a.com/**/*.{js,css}"));
        assert!(!m("https://a.com/x/y.png", "https://a.com/**/*.{js,css}"));
        assert!(m("https://a.com/p?q=1", "https://a.com/p\\?q=1"));
        assert!(m("https://a.com/p?q=1", "**/p?q=1"));
        assert!(m("anything", ""));
        assert_eq!(glob_to_regex("**/a.html").unwrap(), r"^(.*/)a\.html$");
        assert_eq!(glob_to_regex("a/**/b").unwrap(), r"^a/((.+/)|)b$");
        assert_eq!(
            url_matches("x", "{a").unwrap_err(),
            "Invalid glob pattern \"{a\": unmatched '{'"
        );
    }
}
