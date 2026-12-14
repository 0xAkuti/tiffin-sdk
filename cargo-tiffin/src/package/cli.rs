//! The computer side of an app (`host.json` in a package, `docs/app-commands.md` in the Tiffin
//! repository): its name for people, the commands it answers and the screen the tiffin TUI draws
//! from them. `cargo tiffin build` checks them here; the tiffin CLI checks them again before it
//! uses them (`tools/tiffin_cli/appcli.py`, the reference).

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

fn text(v: Option<&Value>, what: &str) -> Result<(), String> { short(v, what, MAX_TEXT) }

fn short(v: Option<&Value>, what: &str, max: usize) -> Result<(), String> {
    match v {
        None => Ok(()),
        Some(Value::String(s)) if s.chars().count() <= max && !s.chars().any(|c| (c as u32) < 32) => Ok(()),
        _ => Err(format!("{what}: want a line of text (up to {max} characters)")),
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
        short(c.get("label"), &format!("{what}.label"), 24)?;
        if c.get("touch").is_some_and(|t| !t.is_boolean()) {
            return Err(format!("{what}.touch: want true or false"));
        }
        let args = match c.get("args") {
            None => Vec::new(),
            Some(Value::Array(a)) if a.len() <= MAX_ARGS => a.clone(),
            _ => return Err(format!("{what}.args: want up to {MAX_ARGS}")),
        };
        let mut names = BTreeSet::new();
        let mut many = None;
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
            short(a.get("label"), &format!("{aw}.label"), 32)?;
            short(a.get("placeholder"), &format!("{aw}.placeholder"), 60)?;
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
            if flag("many") {
                many = Some(an.to_string());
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
                Value::String(s) if many.as_ref() == Some(s) => {
                    return Err(format!("{what}.request: {s:?} takes many values, which only filter the reply"))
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

/// The command `name` of a checked `cli`.
fn command<'a>(cli: &'a Value, name: &str) -> Option<&'a Value> {
    cli["commands"].as_array()?.iter().find(|c| c["name"] == name)
}

/// The field names of a command's reply records, if it replies with `each`.
fn each_fields(c: &Value) -> Option<BTreeSet<String>> {
    let items = c.get("reply")?.get("each")?.as_array()?;
    Some(items.iter().filter_map(|i| i.as_object()?.iter().find(|(k, _)| *k != "names")?.1.as_str().map(String::from)).collect())
}

/// Arguments a command needs (no default, not optional many).
fn required_args(c: &Value) -> Vec<String> {
    c.get("args").and_then(Value::as_array).into_iter().flatten()
        .filter(|a| a.get("default").is_none() && !a.get("many").and_then(Value::as_bool).unwrap_or(false))
        .filter_map(|a| a["name"].as_str().map(String::from))
        .collect()
}

/// Checks an app screen against its commands: a list of rows (`list`, a command replying with
/// `each`, keyed by `key`), its `columns`, an optional `refresh` command whose records are
/// merged into the rows by key (its fields can be columns; a `countdown` column counts down
/// seconds and clears the refresh's fields at 0), an optional `add` command (its form adds a row),
/// and `actions` on a row (a command whose `arg` is filled from the row's key).
pub fn validate_screen(screen: &Value, cli: &Value) -> Result<(), String> {
    let o = screen.as_object().ok_or("screen: want a table")?;
    let cmd = |k: &str| -> Result<&Value, String> {
        let name = o.get(k).and_then(|v| if v.is_object() { v.get("command") } else { Some(v) }).and_then(Value::as_str);
        let name = name.ok_or_else(|| format!("screen.{k}: want a command name"))?;
        command(cli, name).ok_or_else(|| format!("screen.{k}: no command {name:?}"))
    };
    let list = cmd("list")?;
    let mut fields = each_fields(list).ok_or("screen.list: its command must reply with each = [...]")?;
    if !required_args(list).is_empty() {
        return Err("screen.list: its command can't need arguments".into());
    }
    let key = o.get("key").and_then(Value::as_str).filter(|k| fields.contains(*k));
    let key = key.ok_or("screen.key: want a field of the list's records")?;
    if o.contains_key("refresh") {
        let r = cmd("refresh")?;
        let rf = each_fields(r).ok_or("screen.refresh: its command must reply with each = [...]")?;
        if !rf.contains(key) || !required_args(r).is_empty() {
            return Err("screen.refresh: its records need the key field, and it can't need arguments".into());
        }
        short(o["refresh"].get("label"), "screen.refresh.label", 24)?;
        fields.extend(rf);
    }
    let cols = o.get("columns").and_then(Value::as_array).filter(|c| (1..=8).contains(&c.len()));
    for c in cols.ok_or("screen.columns: want 1-8 columns")? {
        let f = c.get("field").and_then(Value::as_str).filter(|f| fields.contains(*f));
        f.ok_or_else(|| format!("screen.columns: {} is not a field of the rows", c["field"]))?;
        short(c.get("label"), "screen.columns.label", 24)?;
        if c.get("countdown").is_some_and(|v| !v.is_boolean()) {
            return Err("screen.columns.countdown: want true or false".into());
        }
    }
    if o.contains_key("add") {
        cmd("add")?;
    }
    for a in o.get("actions").and_then(Value::as_array).into_iter().flatten() {
        let name = a.get("command").and_then(Value::as_str).ok_or("screen.actions: each needs a command")?;
        let c = command(cli, name).ok_or_else(|| format!("screen.actions: no command {name:?}"))?;
        let arg = a.get("arg").and_then(Value::as_str).ok_or("screen.actions: each needs the arg the key fills")?;
        if required_args(c).iter().any(|r| r != arg) || !c["args"].as_array().is_some_and(|x| x.iter().any(|y| y["name"] == arg)) {
            return Err(format!("screen.actions: {name} must take {arg} and need nothing else"));
        }
        short(a.get("label"), "screen.actions.label", 24)?;
        template(a.get("confirm"), &fields, "screen.actions.confirm")?;
    }
    text(o.get("empty"), "screen.empty")
}

/// Checks `host.json`: the app's name for people, what it does, and its computer side.
pub fn validate_host(host: &Value) -> Result<(), String> {
    let o = host.as_object().ok_or("host: want a table")?;
    let title = o.get("title").and_then(Value::as_str).filter(|t| !t.trim().is_empty());
    title.ok_or("title: the app's name for people, such as \"Authenticator\"")?;
    short(o.get("title"), "title", 32)?;
    short(o.get("about"), "about", 160)?;
    if let Some(d) = o.get("developer") {
        if !d.as_str().is_some_and(|d| !d.trim().is_empty()) {
            return Err("developer: your name for people, such as \"Jane Doe\"".into());
        }
        short(Some(d), "developer", 48)?;
    }
    if let Some(i) = o.get("icon") {
        super::icon::check(i.as_str().ok_or("icon: want the SVG's text")?)?;
    }
    if let Some(c) = o.get("color") {
        super::icon::check_color(c.as_str().unwrap_or(""))?;
    }
    if let Some(a) = o.get("adapter") {
        if !a.as_str().is_some_and(|a| ADAPTERS.contains(&a)) {
            return Err(format!("adapter: one of {}", ADAPTERS.join(", ")));
        }
    }
    if let Some(h) = o.get("host_tool") {
        if !h.get("name").and_then(Value::as_str).is_some_and(|n| !n.is_empty()) {
            return Err("host_tool: want a table with a name".into());
        }
        for k in ["name", "install", "url"] {
            text(h.get(k), &format!("host_tool.{k}"))?;
        }
    }
    if let Some(page) = o.get("page") {
        let hash_ok = page.get("sha512").and_then(Value::as_str).is_some_and(|h| h.len() == 128 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let len_ok = page.get("bytes").and_then(Value::as_u64).is_some_and(|n| n >= 1 && n <= super::MAX_PAGE as u64);
        let url_ok = page.get("url").is_none_or(|u| u.as_str().is_some_and(super::page_url_ok));
        let known = page.as_object().is_some_and(|o| o.keys().all(|k| ["sha512", "bytes", "url"].contains(&k.as_str())));
        if !hash_ok || !len_ok || !url_ok || !known {
            return Err("page: want {sha512 = \"…\", bytes = N, url = \"https://… or ipfs://…\"}, as cargo tiffin writes it".into());
        }
    }
    if let Some(cli) = o.get("cli") {
        validate(cli)?;
    }
    if let Some(screen) = o.get("screen") {
        validate_screen(screen, o.get("cli").ok_or("screen: needs cli commands")?)?;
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
    fn many_values_are_not_sent() {
        let mut cli = notes();
        cli["commands"][1]["request"] = json!([{"u8": 2}, {"bytes": "names"}]);
        assert!(validate(&cli).unwrap_err().contains("only filter the reply"));
    }

    #[test]
    fn screens() {
        let cli = notes();
        let good = json!({"list": "list", "key": "name", "columns": [{"field": "name", "label": "Note"}, {"field": "code"}],
                          "refresh": {"command": "code", "label": "Show codes"}, "add": "add",
                          "actions": [{"command": "add", "arg": "name", "label": "Copy", "confirm": "Copy {name}?"}]});
        // `add` needs `text` too, so it can't be a row action filled by the key alone
        assert!(validate_screen(&good, &cli).unwrap_err().contains("need nothing else"));
        let mut ok = good.clone();
        ok["actions"] = json!([]);
        validate_screen(&ok, &cli).unwrap();
        let mut bad = ok.clone();
        bad["key"] = json!("nope");
        assert!(validate_screen(&bad, &cli).is_err());
        let mut bad = ok.clone();
        bad["columns"] = json!([{"field": "other"}]);
        assert!(validate_screen(&bad, &cli).is_err());
        let host = json!({"title": "Notes", "about": "notes on the device", "cli": cli, "screen": ok});
        validate_host(&host).unwrap();
        assert!(validate_host(&json!({"title": ""})).is_err());
        assert!(validate_host(&json!({"title": "X", "adapter": "ssh"})).is_err());
        validate_host(&json!({"title": "X", "developer": "Jane Doe"})).unwrap();
        assert!(validate_host(&json!({"title": "X", "developer": " "})).is_err());
        assert!(validate_host(&json!({"title": "X", "developer": "x".repeat(49)})).is_err());
    }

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
