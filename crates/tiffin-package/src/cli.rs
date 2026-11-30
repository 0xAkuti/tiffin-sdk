//! Declared commands: the computer side of an app (`[package.metadata.tiffin.cli]`,
//! `docs/app-commands.md` in the Tiffin repository). `cargo tiffin build` checks them here; the
//! tiffin CLI checks them again before it runs them (`tools/tiffin_cli/appcli.py`, the reference).

use std::collections::BTreeSet;

use serde_json::Value;

const ARG_TYPES: &[&str] = &["text", "int", "base32", "hex", "choice"];
const NUMBERS: &[&str] = &["u8", "u16", "u32", "u64", "i64"];
const ENCODINGS: &[&str] = &["u8", "u16", "u32", "u64", "i64", "str8", "bytes8", "bytes"];
/// Reply fields: as in requests, and `text` (the rest, as UTF-8); `bytes` and `text` come last.
const REPLY_ENCODINGS: &[&str] = &["u8", "u16", "u32", "u64", "i64", "str8", "bytes8", "bytes", "text"];
const NOW: &str = "@now";
const MAX_COMMANDS: usize = 32;
const MAX_ARGS: usize = 16;
const MAX_ITEMS: usize = 32;
const MAX_TEXT: usize = 300;

/// Standard host integrations the tiffin CLI sets up (`adapter = "..."`).
pub const ADAPTERS: &[&str] = &["age-plugin", "browser"];

fn name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 32 && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn field_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn text(v: Option<&Value>, what: &str) -> Result<(), String> {
    match v {
        None => Ok(()),
        Some(Value::String(s)) if s.chars().count() <= MAX_TEXT && !s.chars().any(|c| (c as u32) < 32) => Ok(()),
        _ => Err(format!("{what}: want a line of text (up to {MAX_TEXT} characters)")),
    }
}

/// (encoding, value, the other keys) of a table such as `{u8 = "name"}`.
fn item<'a>(v: &'a Value, what: &str, allowed: &[&str]) -> Result<(&'a str, &'a Value, Vec<&'a str>), String> {
    let o = v.as_object().ok_or_else(|| format!("{what}: want a table such as {{u8 = \"name\"}}"))?;
    let keys: Vec<&String> = o.keys().filter(|k| allowed.contains(&k.as_str())).collect();
    let [k] = keys.as_slice() else { return Err(format!("{what}: want exactly one of {}", allowed.join(", "))) };
    let extras = o.keys().filter(|x| x != k).map(String::as_str).collect();
    Ok((k.as_str(), &o[k.as_str()], extras))
}

/// `{field}`, `{field:24}`, `{field:>4}`, `{field:0digits}` with known fields.
fn template(v: Option<&Value>, fields: &BTreeSet<String>, what: &str) -> Result<(), String> {
    text(v, what)?;
    let Some(Value::String(t)) = v else { return Ok(()) };
    let mut rest = t.as_str();
    while let Some(open) = rest.find(['{', '}']) {
        if rest.as_bytes()[open] == b'}' {
            return Err(format!("{what}: a lone }}"));
        }
        let close = rest[open..].find('}').ok_or_else(|| format!("{what}: an unclosed {{"))? + open;
        let inner = &rest[open + 1..close];
        let (name, spec) = inner.split_once(':').unwrap_or((inner, ""));
        if !field_ok(name) || !fields.contains(name) {
            return Err(format!("{what}: {{{name}}} is not a field here"));
        }
        let spec = spec.trim_start_matches(['<', '>']).trim_start_matches('0');
        let width_ok = spec.is_empty() || (spec.len() <= 2 && spec.bytes().all(|c| c.is_ascii_digit())) || fields.contains(spec);
        if !width_ok {
            return Err(format!("{what}: {{{inner}}}: a width is a number or a field"));
        }
        rest = &rest[close + 1..];
    }
    Ok(())
}

/// Checks `[package.metadata.tiffin.cli]` (as JSON).
pub fn validate(cli: &Value) -> Result<(), String> {
    let o = cli.as_object().ok_or("cli: want a table")?;
    match o.get("name") {
        Some(Value::String(n)) if name_ok(n) => {}
        _ => return Err("cli.name: want a short lowercase name, such as \"totp\"".into()),
    }
    text(o.get("about"), "cli.about")?;
    if let Some(e) = o.get("errors") {
        let e = e.as_object().ok_or("cli.errors: want status numbers 1-255 to messages")?;
        for (k, v) in e {
            if !matches!(k.parse::<u32>(), Ok(1..=255)) {
                return Err("cli.errors: want status numbers 1-255 to messages".into());
            }
            text(Some(v), &format!("cli.errors.{k}"))?;
        }
    }
    let cmds = o.get("commands").and_then(Value::as_array).filter(|c| (1..=MAX_COMMANDS).contains(&c.len()));
    let cmds = cmds.ok_or_else(|| format!("cli.commands: want 1-{MAX_COMMANDS} commands"))?;
    let mut seen = BTreeSet::new();
    for c in cmds {
        let name = c.get("name").and_then(Value::as_str).filter(|n| name_ok(n));
        let name = name.ok_or("cli.commands: each needs a name such as \"add\"")?;
        let what = format!("command {name}");
        if !seen.insert(name) || name == "help" {
            return Err(format!("{what}: named twice (or \"help\")"));
        }
        text(c.get("help"), &format!("{what}.help"))?;
        if c.get("touch").is_some_and(|t| !t.is_boolean()) {
            return Err(format!("{what}.touch: want true or false"));
        }
        let args = match c.get("args") {
            None => Vec::new(),
            Some(Value::Array(a)) if a.len() <= MAX_ARGS => a.clone(),
            _ => return Err(format!("{what}.args: want up to {MAX_ARGS}")),
        };
        let mut names = BTreeSet::new();
        for (i, a) in args.iter().enumerate() {
            let an = a.get("name").and_then(Value::as_str).filter(|n| field_ok(n));
            let an = an.ok_or_else(|| format!("{what}.args: each needs a name such as \"account\""))?;
            let aw = format!("{what}, argument {an}");
            if !names.insert(an.to_string()) {
                return Err(format!("{aw}: named twice"));
            }
            let ty = a.get("type").and_then(Value::as_str).filter(|t| ARG_TYPES.contains(t));
            let ty = ty.ok_or_else(|| format!("{aw}: type is one of {}", ARG_TYPES.join(", ")))?;
            text(a.get("help"), &format!("{aw}.help"))?;
            for k in ["min", "max"] {
                if a.get(k).is_some_and(|v| v.as_u64().is_none()) {
                    return Err(format!("{aw}.{k}: want a number"));
                }
            }
            for k in ["option", "many", "secret"] {
                if a.get(k).is_some_and(|v| !v.is_boolean()) {
                    return Err(format!("{aw}.{k}: want true or false"));
                }
            }
            let flag = |k: &str| a.get(k).and_then(Value::as_bool).unwrap_or(false);
            if ty == "choice" {
                let ok = a.get("choices").and_then(Value::as_object).is_some_and(|ch| {
                    !ch.is_empty() && ch.iter().all(|(k, v)| name_ok(k) && v.as_u64().is_some())
                });
                if !ok {
                    return Err(format!("{aw}.choices: want names to numbers"));
                }
            }
            if flag("many") && (flag("option") || i != args.len() - 1 || ty != "text") {
                return Err(format!("{aw}: only the last argument, a text one, can take many values"));
            }
            if a.get("filter").is_some() && !flag("many") {
                return Err(format!("{aw}.filter: only an argument with many = true filters the reply"));
            }
        }
        let req = c.get("request").and_then(Value::as_array).filter(|r| (1..=MAX_ITEMS).contains(&r.len()));
        let req = req.ok_or_else(|| format!("{what}.request: want 1-{MAX_ITEMS} fields"))?;
        for (j, it) in req.iter().enumerate() {
            let (enc, val, _) = item(it, &format!("{what}.request"), ENCODINGS)?;
            match val {
                Value::Number(n) if n.as_u64().is_some() || n.as_i64().is_some() => {
                    if !NUMBERS.contains(&enc) {
                        return Err(format!("{what}.request: a number goes in u8, u16, u32, u64 or i64"));
                    }
                }
                Value::String(s) if s == NOW => {
                    if enc != "u64" && enc != "i64" {
                        return Err(format!("{what}.request: @now (the time) goes in u64 or i64"));
                    }
                }
                Value::String(s) if names.contains(s) => {}
                Value::String(s) => return Err(format!("{what}.request: {s:?} is not an argument")),
                _ => return Err(format!("{what}.request: a field is a number or an argument name")),
            }
            if enc == "bytes" && j != req.len() - 1 {
                return Err(format!("{what}.request: bytes (the rest) must be last"));
            }
        }
        let mut fields = BTreeSet::new();
        let mut each = false;
        if let Some(reply) = c.get("reply") {
            let r = reply.as_object().ok_or_else(|| format!("{what}.reply: want each = [...] or one = [...]"))?;
            each = r.contains_key("each");
            if each == r.contains_key("one") {
                return Err(format!("{what}.reply: want each = [...] or one = [...]"));
            }
            let items = r.get("each").or(r.get("one")).and_then(Value::as_array).filter(|i| (1..=MAX_ITEMS).contains(&i.len()));
            let items = items.ok_or_else(|| format!("{what}.reply: want 1-{MAX_ITEMS} fields"))?;
            for (k, it) in items.iter().enumerate() {
                let (enc, val, extras) = item(it, &format!("{what}.reply"), REPLY_ENCODINGS)?;
                if (enc == "bytes" || enc == "text") && (k != items.len() - 1 || each) {
                    return Err(format!("{what}.reply: bytes and text (the rest) come last, in one = [...]"));
                }
                let f = val.as_str().filter(|f| field_ok(f) && !fields.contains(*f));
                let f = f.ok_or_else(|| format!("{what}.reply: each field needs its own name"))?;
                if extras.iter().any(|e| *e != "names") {
                    return Err(format!("{what}.reply: unknown keys {extras:?}"));
                }
                if let Some(n) = it.get("names") {
                    let ok = NUMBERS.contains(&enc)
                        && n.as_object().is_some_and(|m| m.iter().all(|(k, v)| k.parse::<u64>().is_ok() && v.as_str().is_some_and(|s| s.len() <= 32)));
                    if !ok {
                        return Err(format!("{what}.reply: names map numbers to words, on a number field"));
                    }
                }
                fields.insert(f.to_string());
            }
            template(r.get("show"), &fields, &format!("{what}.reply.show"))?;
            text(r.get("empty"), &format!("{what}.reply.empty"))?;
        }
        for a in &args {
            if let Some(f) = a.get("filter") {
                if !each || !f.as_str().is_some_and(|f| fields.contains(f)) {
                    return Err(format!("{what}: filter {f} is not a field of the reply"));
                }
            }
        }
        template(c.get("done"), &names, &format!("{what}.done"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn notes() -> Value {
        json!({"name": "notes", "errors": {"6": "exists"}, "commands": [
            {"name": "add", "request": [{"u8": 1}, {"str8": "name"}, {"bytes": "text"}],
             "args": [{"name": "name", "type": "text", "max": 16}, {"name": "text", "type": "text"}], "done": "added {name}"},
            {"name": "list", "request": [{"u8": 2}], "args": [{"name": "names", "type": "text", "many": true, "filter": "name"}],
             "reply": {"each": [{"str8": "name"}, {"u16": "size"}, {"u8": "kind", "names": {"2": "text"}}], "show": "{name:8}|{size:>4}|{kind}"}},
            {"name": "code", "touch": true, "request": [{"u8": 8}, {"u64": "@now"}],
             "reply": {"each": [{"str8": "name"}, {"u32": "code"}, {"u8": "digits"}], "show": "{name:24} {code:0digits}"}}
        ]})
    }

    #[test]
    fn a_good_one() { validate(&notes()).unwrap(); }

    #[test]
    fn mistakes() {
        let bad = |path: &[&str], v: Value| {
            let mut n = notes();
            let mut at = &mut n;
            for p in &path[..path.len() - 1] {
                at = if let Ok(i) = p.parse::<usize>() { &mut at[i] } else { &mut at[*p] };
            }
            at[path[path.len() - 1]] = v;
            validate(&n).unwrap_err()
        };
        assert!(bad(&["name"], json!("Notes")).contains("cli.name"));
        assert!(bad(&["commands", "0", "request"], json!([{"u8": "nope"}])).contains("not an argument"));
        assert!(bad(&["commands", "0", "request"], json!([{"bytes": "text"}, {"u8": 1}])).contains("must be last"));
        assert!(bad(&["commands", "0", "request"], json!([{"str8": 3}])).contains("a number goes in"));
        assert!(bad(&["commands", "0", "done"], json!("added {nope}")).contains("not a field"));
        assert!(bad(&["commands", "1", "reply", "show"], json!("{name.__class__}")).contains("not a field"));
        assert!(bad(&["commands", "1", "reply", "show"], json!("{name:abc}")).contains("width"));
        assert!(bad(&["commands", "2", "request"], json!([{"u8": "@now"}])).contains("@now"));
        assert!(bad(&["commands", "1", "args", "0", "filter"], json!("nope")).contains("filter"));
        assert!(bad(&["errors"], json!({"0": "x"})).contains("cli.errors"));
        assert!(bad(&["commands", "1", "reply", "each"], json!([{"text": "name"}])).contains("come last"));
    }
}
