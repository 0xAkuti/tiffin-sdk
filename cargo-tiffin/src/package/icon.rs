//! An app's icon (`host.json` `icon` and `color`): a small SVG drawing on the app's tin, the
//! rounded square apps show as. The web app shows it as an image, so nothing in it runs; these
//! rules keep it a plain drawing all clients can trust to look alike: the same rules as the web
//! app's `icon.ts`.
//!
//! - At most `MAX_ICON` bytes.
//! - One `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">` holding shapes only:
//!   `ELEMENTS`, with `ATTRIBUTES`, values in double quotes.
//! - Values: letters, digits, space, `#.,-+%`, and parentheses in `transform`. So no links, no
//!   `url(…)`, no styles, no text, no comments, no entities.
//!
//! `color` is the tin's paint, `#rrggbb`.

/// Largest icon, in bytes.
pub const MAX_ICON: usize = 1024;

const ELEMENTS: [&str; 9] = ["svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon"];
const ATTRIBUTES: [&str; 30] = [
    "d", "x", "y", "width", "height", "rx", "ry", "cx", "cy", "r", "x1", "y1", "x2", "y2", "points", "fill",
    "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset",
    "stroke-miterlimit", "opacity", "fill-opacity", "stroke-opacity", "fill-rule", "clip-rule", "transform",
    "viewBox",
];
const XMLNS: &str = "http://www.w3.org/2000/svg";

fn value_ok(name: &str, v: &str) -> bool {
    v.bytes().all(|b| b.is_ascii_alphanumeric() || b" #.,-+%".contains(&b) || (name == "transform" && (b == b'(' || b == b')')))
}

/// Checks an icon; the error says what to change.
pub fn check(svg: &str) -> Result<(), String> {
    if svg.len() > MAX_ICON {
        return Err(format!("icon: {} bytes, at most {MAX_ICON} (an SVG optimizer such as svgo makes it smaller)", svg.len()));
    }
    let b = svg.as_bytes();
    let mut i = 0;
    let ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    let name = |i: &mut usize| {
        let s = *i;
        while *i < b.len() && (b[*i].is_ascii_alphanumeric() || b[*i] == b'-') {
            *i += 1;
        }
        &svg[s..*i]
    };
    let mut open: Vec<&str> = Vec::new();
    let mut root_done = false;
    loop {
        ws(&mut i);
        if i == b.len() {
            break;
        }
        if root_done || b[i] != b'<' {
            return Err("icon: only shapes, one <svg> holding them (no text, comments or <?xml …?>)".into());
        }
        i += 1;
        if b.get(i) == Some(&b'/') {
            i += 1;
            let n = name(&mut i);
            ws(&mut i);
            if b.get(i) != Some(&b'>') || open.pop() != Some(n) {
                return Err(format!("icon: </{n}> doesn't close the open element"));
            }
            i += 1;
            root_done = open.is_empty();
            continue;
        }
        let el = name(&mut i);
        if el.is_empty() {
            return Err("icon: only shapes, one <svg> holding them (no text, comments or <?xml …?>)".into());
        }
        if !ELEMENTS.contains(&el) || (el == "svg") != open.is_empty() {
            return Err(format!("icon: <{el}> isn't allowed there (one <svg>, then {})", ELEMENTS[1..].join(", ")));
        }
        let (mut xmlns, mut view) = (false, false);
        loop {
            let before = i;
            ws(&mut i);
            match b.get(i) {
                Some(b'/') if b.get(i + 1) == Some(&b'>') => {
                    i += 2;
                    root_done = open.is_empty();
                    break;
                }
                Some(b'>') => {
                    i += 1;
                    open.push(el);
                    break;
                }
                _ if i == before => return Err(format!("icon: <{el}>: want a space between attributes")),
                _ => {}
            }
            let a = name(&mut i);
            if b.get(i) != Some(&b'=') || b.get(i + 1) != Some(&b'"') {
                return Err(format!("icon: <{el}> {a}: want name=\"value\""));
            }
            i += 2;
            let s = i;
            while i < b.len() && b[i] != b'"' {
                i += 1;
            }
            if i == b.len() {
                return Err(format!("icon: <{el}> {a}: the value doesn't end"));
            }
            let v = &svg[s..i];
            i += 1;
            match (el, a) {
                ("svg", "xmlns") if v == XMLNS => xmlns = true,
                ("svg", "viewBox") if v == "0 0 64 64" => view = true,
                ("svg", "xmlns" | "viewBox") => return Err(format!("icon: want <svg xmlns=\"{XMLNS}\" viewBox=\"0 0 64 64\">")),
                (_, "xmlns" | "viewBox") => return Err(format!("icon: {a} only on <svg>")),
                _ if !ATTRIBUTES.contains(&a) => return Err(format!("icon: <{el}> {a}: not an attribute icons have")),
                _ if !value_ok(a, v) => return Err(format!("icon: <{el}> {a}: only numbers, colours and plain words")),
                _ => {}
            }
        }
        if el == "svg" && !(xmlns && view) {
            return Err(format!("icon: want <svg xmlns=\"{XMLNS}\" viewBox=\"0 0 64 64\">"));
        }
    }
    if !root_done {
        return Err("icon: want one <svg> … </svg>".into());
    }
    Ok(())
}

/// Checks a tin colour: `#rrggbb`.
pub fn check_color(c: &str) -> Result<(), String> {
    if c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("color: want the tin's paint as #rrggbb".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <circle cx="32" cy="32" r="20" fill="#fff"/>
  <g transform="rotate(45 32 32)"><path d="M20 32h24" stroke="#123" stroke-width="4"/></g>
</svg>"##;

    #[test]
    fn a_plain_drawing() {
        check(OK).unwrap();
        check_color("#00946e").unwrap();
    }

    #[test]
    fn refused() {
        let bad = [
            ("<?xml version=\"1.0\"?>", "only shapes"),
            ("<!-- hi -->", "only shapes"),
            ("<script>alert(1)</script>", "isn't allowed"),
            ("<text x=\"1\">hi</text>", "isn't allowed"),
            ("<image href=\"https://x\"/>", "isn't allowed"),
            ("<path d=\"M0 0\" onload=\"x()\"/>", "not an attribute"),
            ("<path d=\"M0 0\" style=\"fill:red\"/>", "not an attribute"),
            ("<path d=\"M0 0\" fill=\"url(#g)\"/>", "only numbers"),
            ("<path d=\"M0 0\" fill=\"&amp;\"/>", "only numbers"),
            ("<path d='M0 0'/>", "name=\"value\""),
            ("<path d=\"M0 0\">", "want one <svg>"),
        ];
        for (inner, why) in bad {
            let svg = OK.replace("</svg>", &format!("{inner}</svg>"));
            let e = check(&svg).unwrap_err();
            assert!(e.contains(why) || (why == "want one <svg>" && e.contains("doesn't close")), "{inner}: {e}");
        }
        assert!(check(&OK.replace("0 0 64 64", "0 0 24 24")).unwrap_err().contains("viewBox"));
        assert!(check(&OK.replace(" xmlns=\"http://www.w3.org/2000/svg\"", "")).unwrap_err().contains("xmlns"));
        assert!(check(&format!("{OK}{OK}")).unwrap_err().contains("only shapes"));
        assert!(check(&OK.replace("</svg>", &format!("{}</svg>", " ".repeat(MAX_ICON)))).unwrap_err().contains("at most"));
        assert!(check_color("red").is_err() && check_color("#12345g").is_err());
    }
}
