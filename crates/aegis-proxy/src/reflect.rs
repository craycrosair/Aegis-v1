// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Where a probe's marker came back in an HTML page, and which of the
//! characters sent after it (`"'<>`, a space and a backslash) came back able
//! to do harm there.
//!
//! Which character matters depends on the place: `<` starts a tag in text and
//! does nothing inside a quoted attribute, where only that attribute's quote
//! ends the value. A value in a script outside any string needs none of them:
//! it runs as it is. So the page is read once, in the way a browser's
//! tokenizer reads it, and each reflection is judged for the place it is in
//! (E-5, RX-1).

/// What the probe sends right after its marker, in this order. The space ends
/// an attribute value without quotes. The backslash shows whether a quote
/// that comes back as `\"` is really held: sent `\"` itself, a site that
/// leaves the backslash alone answers `\\"`, and the string ends there.
const BREAKOUT: &str = "\"'<> \\";

/// The part of [`BREAKOUT`] no page writes itself.
const RUN: &str = "\"'<>";

/// What it sends after those. It shows where the value ends, so a page's own
/// quote or `<` after a value whose characters were removed is not taken for
/// one that came back.
const END: &str = "zqx";

/// Longest text between the marker and [`END`]: every character encoded in
/// the longest way seen (`&quot;`), with room to spare.
const MAX_BETWEEN: usize = 64;

/// The value a probe sends to see what comes back.
pub(crate) fn payload(marker: &str) -> String {
    format!("{marker}{BREAKOUT}{END}")
}

/// Reflections looked at on one page.
const MAX_REFLECTIONS: usize = 200;

/// What an attribute's value does, beyond being a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Use {
    Plain,
    /// `onclick` and the like, or `srcdoc`: the browser decodes the value and
    /// then runs it, so encoding for HTML does not hold it.
    Code,
    /// The start of an address a person or the page follows, where
    /// `javascript:` runs.
    Address,
    /// `style`.
    Style,
}

/// Where in the page a reflection stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    Text,
    Comment,
    /// A tag, outside any value: the name of the tag or of an attribute.
    Tag,
    /// An attribute's value without quotes.
    Unquoted(Use),
    /// An attribute's value in this quote.
    Attribute(u8, Use),
    /// A script, outside any string.
    Script,
    /// A script's string in this quote.
    ScriptString(u8),
    /// A script's pattern, `/like this/`.
    ScriptPattern,
    /// A style sheet.
    Style,
}

/// How one character came back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Raw,
    /// With a backslash in front: harmless in a script string, and no
    /// protection at all in HTML.
    Backslash,
    /// Encoded, or left out.
    Gone,
    /// The value was cut short before it.
    Unknown,
}

/// What a reflection means, mildest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Risk {
    /// The probe shows that the value is held where it stands.
    Held,
    /// The probe does not show it either way.
    Unclear,
    /// The place itself is a dangerous one, and nothing shows that the value
    /// is held there.
    Likely,
    /// A value can leave the place, or runs where it is.
    BreaksOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reflection {
    /// Where the marker starts.
    pub(crate) at: usize,
    pub(crate) place: Place,
    fates: [Fate; BREAKOUT.len()],
}

impl Reflection {
    fn fate(&self, c: u8) -> Fate {
        BREAKOUT
            .bytes()
            .position(|b| b == c)
            .map_or(Fate::Unknown, |i| self.fates[i])
    }

    pub(crate) fn risk(&self) -> Risk {
        // In HTML a character does its work with or without a backslash.
        let any = |chars: &[u8]| {
            let fates = || chars.iter().map(|c| self.fate(*c));
            if fates().any(|f| matches!(f, Fate::Raw | Fate::Backslash)) {
                Risk::BreaksOut
            } else if fates().any(|f| f == Fate::Unknown) {
                Risk::Unclear
            } else {
                Risk::Held
            }
        };
        let used = |held: Risk, what: Use| match what {
            Use::Plain => held,
            Use::Style => held.max(Risk::Unclear),
            Use::Code | Use::Address => held.max(Risk::Likely),
        };
        match self.place {
            Place::Text => any(b"<"),
            Place::Comment => any(b">"),
            Place::Tag => any(b"> ").max(Risk::Likely),
            Place::Unquoted(what) => match any(b"> ") {
                Risk::Unclear => Risk::Likely,
                known => used(known, what),
            },
            Place::Attribute(quote, what) => used(any(&[quote]), what),
            Place::Script => Risk::BreaksOut,
            // `</script>` ends the script wherever it stands.
            Place::ScriptString(quote) => any(b"<").max(self.string_risk(quote)),
            Place::ScriptPattern | Place::Style => any(b"<").max(Risk::Unclear),
        }
    }

    /// Whether a value could end the script string it stands in.
    fn string_risk(&self, quote: u8) -> Risk {
        if quote == b'`' {
            // `${...}` in a template runs, and needs nothing that is encoded.
            return Risk::Likely;
        }
        match (self.fate(quote), self.fate(b'\\')) {
            (Fate::Raw, _) | (Fate::Backslash, Fate::Raw) => Risk::BreaksOut,
            (Fate::Backslash | Fate::Gone, Fate::Backslash) | (Fate::Gone, Fate::Gone) => {
                Risk::Held
            }
            // A lone backslash would swallow the string's own closing quote.
            _ => Risk::Unclear,
        }
    }

    /// The characters that came back as sent, named for a person; empty when
    /// none did.
    pub(crate) fn unchanged(&self) -> String {
        const NAMES: [&str; BREAKOUT.len()] = [
            "the double quote",
            "the single quote",
            "`<`",
            "`>`",
            "the space",
            "the backslash",
        ];
        let script = matches!(
            self.place,
            Place::Script | Place::ScriptString(_) | Place::ScriptPattern
        );
        // A space or a backslash means something only where it can end a value.
        let shown = |i| match i {
            4 => matches!(self.place, Place::Tag | Place::Unquoted(_)),
            5 => script,
            _ => true,
        };
        let raw: Vec<_> = NAMES
            .iter()
            .zip(self.fates)
            .enumerate()
            .filter(|(i, (_, fate))| {
                shown(*i) && (*fate == Fate::Raw || (*fate == Fate::Backslash && !script))
            })
            .map(|(_, (name, _))| *name)
            .collect();
        match raw.split_last() {
            None => String::new(),
            Some((last, [])) => (*last).to_owned(),
            Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        }
    }

    pub(crate) const fn place_name(&self) -> &'static str {
        match self.place {
            Place::Text => "the page's text",
            Place::Comment => "an HTML comment",
            Place::Tag => "a tag, outside any quotes",
            Place::Unquoted(Use::Code) | Place::Attribute(_, Use::Code) => {
                "an attribute that holds code"
            }
            Place::Unquoted(Use::Address) | Place::Attribute(_, Use::Address) => {
                "the start of a link or an address"
            }
            Place::Unquoted(Use::Style) | Place::Attribute(_, Use::Style) => "a style attribute",
            Place::Unquoted(Use::Plain) => "an attribute without quotes",
            Place::Attribute(_, Use::Plain) => "a quoted attribute",
            Place::Script => "a script, outside any string",
            Place::ScriptString(b'`') => "a template string in a script",
            Place::ScriptString(_) => "a string in a script",
            Place::ScriptPattern => "a pattern in a script",
            Place::Style => "a style sheet",
        }
    }

    /// Why the place is dangerous even with those characters encoded.
    pub(crate) const fn concern(&self) -> &'static str {
        match self.place {
            Place::Unquoted(Use::Code) | Place::Attribute(_, Use::Code) => {
                "The browser decodes that value and then runs it, so encoding for HTML does not \
                 protect it"
            }
            Place::Unquoted(Use::Address) | Place::Attribute(_, Use::Address) => {
                "Unless the site checks the address, one that starts with `javascript:` runs script"
            }
            Place::ScriptString(_) => {
                "`${...}` in a template string runs as code and needs none of the characters that \
                 are usually encoded"
            }
            Place::Tag => "A value there can name an attribute that runs script",
            _ => "Nothing in the answer shows that a space is encoded there, and a space ends it",
        }
    }
}

/// How the characters after `marker` came back.
fn fates(after: &[u8], marker: &str) -> [Fate; BREAKOUT.len()] {
    let window = &after[..after.len().min(MAX_BETWEEN + END.len())];
    let find = |what: &str| {
        let mut places = window.windows(what.len());
        places.position(|w| w == what.as_bytes())
    };
    // An end marker past the next reflection is that one's.
    let next = find(marker).unwrap_or(window.len());
    let Some(end) = find(END).filter(|&end| end < next) else {
        // Cut short: what is there may be the page's own, except for the run
        // no page writes.
        let mut fates = [Fate::Unknown; BREAKOUT.len()];
        if after.starts_with(RUN.as_bytes()) {
            fates[..RUN.len()].fill(Fate::Raw);
        }
        return fates;
    };
    // Up to the end marker everything is the value, however it was rewritten.
    let value = &window[..end];
    let slashes_before = |at: usize| {
        let run = value[..at].iter().rev().take_while(|&&b| b == b'\\');
        run.count()
    };
    let mut fates = [Fate::Gone; BREAKOUT.len()];
    for (fate, c) in fates.iter_mut().zip(BREAKOUT.bytes()) {
        if c == b'\\' {
            // Last of all, so it stands right before the end marker: one is
            // as sent, two are one that was escaped.
            *fate = match slashes_before(end) {
                0 => Fate::Gone,
                n if n % 2 == 1 => Fate::Raw,
                _ => Fate::Backslash,
            };
            continue;
        }
        for at in (0..end).filter(|&at| value[at] == c) {
            if slashes_before(at) % 2 == 0 {
                *fate = Fate::Raw;
                break;
            }
            *fate = Fate::Backslash;
        }
    }
    fates
}

/// The page's reflection that matters most: the first of the worst kind.
pub(crate) fn worst(body: &str, marker: &str) -> Option<(Reflection, Risk)> {
    if marker.is_empty() {
        return None;
    }
    let mut reader = Reader::default();
    let mut worst: Option<(Reflection, Risk)> = None;
    for (n, (at, _)) in body.match_indices(marker).enumerate() {
        let after = &body.as_bytes()[at + marker.len()..];
        // Another probe's marker that starts with the same digits.
        if after.first().is_some_and(u8::is_ascii_digit) {
            continue;
        }
        if n >= MAX_REFLECTIONS {
            // The rest was not looked at, so nothing is shown to be held.
            if let Some((_, risk)) = &mut worst {
                *risk = (*risk).max(Risk::Unclear);
            }
            break;
        }
        reader.read_to(body.as_bytes(), at);
        let found = Reflection {
            at,
            place: reader.place(body.as_bytes()),
            fates: fates(after, marker),
        };
        let risk = found.risk();
        if worst.as_ref().is_none_or(|(_, seen)| risk > *seen) {
            worst = Some((found, risk));
        }
        if risk == Risk::BreaksOut {
            break;
        }
    }
    worst
}

/// Whether `value` stands in the page's text and nowhere else, so that nothing
/// in the page can act on it.
pub(crate) fn only_in_text(body: &str, value: &str) -> bool {
    let mut reader = Reader::default();
    let mut found = false;
    for (at, _) in body.match_indices(value) {
        reader.read_to(body.as_bytes(), at);
        if reader.place(body.as_bytes()) != Place::Text {
            return false;
        }
        found = true;
    }
    found
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum State {
    #[default]
    Text,
    Comment,
    Tag,
    /// After `=` in a tag, before the value.
    Value,
    Unquoted,
    Attribute(u8),
    Style,
    Script,
    ScriptString(u8),
    ScriptPattern,
    ScriptLine,
    ScriptBlock,
}

/// Reads a page up to a position, keeping enough state to say what stands
/// there. Lenient, as browsers are.
#[derive(Debug, Default)]
struct Reader {
    at: usize,
    state: State,
    /// Where the open tag started.
    tag: usize,
    /// Where the last `=` in it stands, and where the value after it starts.
    equals: usize,
    value: usize,
}

/// Elements whose `src` runs what it names.
const RUNS_SRC: [&str; 4] = ["<script", "<iframe", "<frame", "<embed"];

fn starts(body: &[u8], at: usize, what: &str) -> bool {
    body.get(at..at + what.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(what.as_bytes()))
}

impl Reader {
    fn place(&self, body: &[u8]) -> Place {
        match self.state {
            State::Text => Place::Text,
            State::Comment => Place::Comment,
            State::Tag => Place::Tag,
            State::Value => Place::Unquoted(self.used(body, self.at)),
            State::Unquoted => Place::Unquoted(self.used(body, self.value)),
            State::Attribute(quote) => Place::Attribute(quote, self.used(body, self.value)),
            State::Style => Place::Style,
            State::Script | State::ScriptLine | State::ScriptBlock => Place::Script,
            State::ScriptString(quote) => Place::ScriptString(quote),
            State::ScriptPattern => Place::ScriptPattern,
        }
    }

    /// What the open attribute's value, which starts at `value`, is used for.
    fn used(&self, body: &[u8], value: usize) -> Use {
        let name = body[self.tag..self.equals].trim_ascii_end();
        let from = name
            .iter()
            .rposition(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'/'))
            .map_or(0, |i| i + 1);
        let name = name[from..].to_ascii_lowercase();
        // Blank space at the start of an address is dropped.
        let first = body[value..self.at].trim_ascii().is_empty();
        match name.as_slice() {
            b"srcdoc" => Use::Code,
            [b'o', b'n', _, ..] => Use::Code,
            b"style" => Use::Style,
            b"href" | b"xlink:href" | b"action" | b"formaction" | b"data" if first => Use::Address,
            b"src" if first && RUNS_SRC.iter().any(|t| starts(body, self.tag, t)) => Use::Address,
            _ => Use::Plain,
        }
    }

    fn read_to(&mut self, body: &[u8], end: usize) {
        while self.at < end {
            self.step(body);
        }
    }

    fn step(&mut self, body: &[u8]) {
        let at = self.at;
        let byte = body[at];
        self.at += 1;
        let in_script = matches!(
            self.state,
            State::Script
                | State::ScriptString(_)
                | State::ScriptPattern
                | State::ScriptLine
                | State::ScriptBlock
        );
        if in_script && byte == b'<' && starts(body, at, "</script") {
            self.state = State::Tag;
            self.tag = at;
            return;
        }
        match self.state {
            State::Text => {
                if byte != b'<' {
                } else if starts(body, at, "<!--") {
                    self.state = State::Comment;
                    self.at = at + 4;
                } else if body
                    .get(at + 1)
                    .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'/' | b'!' | b'?'))
                {
                    self.state = State::Tag;
                    self.tag = at;
                }
            }
            State::Comment => {
                if byte == b'>' && body[..at].ends_with(b"--") {
                    self.state = State::Text;
                }
            }
            State::Tag => match byte {
                b'>' => self.state = self.after_tag(body, at),
                b'=' => {
                    self.state = State::Value;
                    self.equals = at;
                }
                _ => {}
            },
            State::Value => match byte {
                b'"' | b'\'' => {
                    self.state = State::Attribute(byte);
                    self.value = at + 1;
                }
                b'>' => self.state = self.after_tag(body, at),
                b if b.is_ascii_whitespace() => {}
                _ => {
                    self.state = State::Unquoted;
                    self.value = at;
                }
            },
            State::Unquoted => match byte {
                b'>' => self.state = self.after_tag(body, at),
                b if b.is_ascii_whitespace() => self.state = State::Tag,
                _ => {}
            },
            State::Style => {
                if byte == b'<' && starts(body, at, "</style") {
                    self.state = State::Tag;
                    self.tag = at;
                }
            }
            State::Attribute(quote) => {
                if byte == quote {
                    self.state = State::Tag;
                }
            }
            State::Script => match byte {
                b'"' | b'\'' | b'`' => self.state = State::ScriptString(byte),
                b'/' if body.get(at + 1) == Some(&b'/') => self.state = State::ScriptLine,
                b'/' if body.get(at + 1) == Some(&b'*') => self.state = State::ScriptBlock,
                b'/' if pattern_can_start(body, at) => self.state = State::ScriptPattern,
                _ => {}
            },
            State::ScriptPattern => match byte {
                b'\\' => self.at += 1,
                b'/' | b'\n' => self.state = State::Script,
                // A `/` in a set does not end the pattern.
                b'[' => {
                    let set = body[self.at..].iter().take_while(|b| !b"]\n".contains(b));
                    self.at += set.count();
                }
                _ => {}
            },
            State::ScriptString(quote) => match byte {
                b'\\' => self.at += 1,
                // A quoted string ends with its line; a template goes on.
                b'\n' if quote != b'`' => self.state = State::Script,
                b if b == quote => self.state = State::Script,
                _ => {}
            },
            State::ScriptLine => {
                if byte == b'\n' {
                    self.state = State::Script;
                }
            }
            State::ScriptBlock => {
                if byte == b'/' && body[..at].ends_with(b"*") {
                    self.state = State::Script;
                }
            }
        }
    }

    /// What follows the tag that ends at `end`. A script block of data, such
    /// as JSON, runs nothing: only `</script>` matters in it, as in text.
    fn after_tag(&self, body: &[u8], end: usize) -> State {
        let tag = &body[self.tag..end];
        let opens = |name: &str| {
            starts(tag, 0, name)
                && tag
                    .get(name.len())
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'/')
        };
        if opens("<script") && script_runs(tag) {
            State::Script
        } else if opens("<style") {
            State::Style
        } else {
            State::Text
        }
    }
}

/// Whether a script tag's `type` is one that runs, or it has none.
fn script_runs(tag: &[u8]) -> bool {
    let tag = String::from_utf8_lossy(tag).to_ascii_lowercase();
    let value = tag.match_indices("type").find_map(|(at, _)| {
        let own = tag[..at].ends_with(|c: char| c.is_ascii_whitespace() || "\"'/".contains(c));
        let value = tag[at + 4..].trim_start().strip_prefix('=')?;
        own.then(|| value.trim_start().trim_start_matches(['"', '\'']))
    });
    let Some(value) = value else { return true };
    let end = value.find(|c: char| c.is_ascii_whitespace() || "\"'".contains(c));
    let kind = &value[..end.unwrap_or(value.len())];
    kind.is_empty()
        || ["javascript", "ecmascript", "jscript", "module", "babel"]
            .iter()
            .any(|k| kind.contains(k))
}

/// Whether a `/` in a script starts a pattern and not a division: a pattern
/// follows an operator, an opening bracket or a keyword, never a value.
fn pattern_can_start(body: &[u8], at: usize) -> bool {
    let before = body[..at].trim_ascii_end();
    before
        .last()
        .is_none_or(|b| b"(,=:[!&|?{};+-*%~^<>".contains(b))
        || [&b"return"[..], b"typeof", b"case"]
            .iter()
            .any(|word| before.ends_with(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(page: &str) -> (Place, Risk, String) {
        // `|` stands for the end marker.
        let page = page.replace('|', END);
        let (found, risk) = worst(&page, "MARK").unwrap();
        (found.place, risk, found.unchanged())
    }

    #[test]
    fn each_place_has_its_own_way_out() {
        use Risk::{BreaksOut, Held, Likely, Unclear};
        let dq = Place::Attribute(b'"', Use::Plain);
        let script = |q| Place::ScriptString(q);
        for (page, place, risk) in [
            // Text: only `<` starts anything.
            ("<p>MARK\"'<> \\|</p>", Place::Text, BreaksOut),
            ("<p>MARK&quot;&#39;<>|</p>", Place::Text, BreaksOut),
            ("<p>MARK\\\"\\'<>|</p>", Place::Text, BreaksOut),
            ("<p>MARK\"'&lt;&gt; \\|</p>", Place::Text, Held),
            ("<p>MARK&#34;&#x27;&lt;&gt; \\|</p>", Place::Text, Held),
            ("<p>MARK|</p>", Place::Text, Held),
            // A character that is swapped for another does not hide the next.
            ("<p>MARK__<>|</p>", Place::Text, BreaksOut),
            // Cut short, and the page's own markup follows.
            ("<p>MARK</p>", Place::Text, Unclear),
            ("<p>MARK\"'<></p>", Place::Text, BreaksOut),
            ("<p>MARK</p><p>MARK&lt;|</p>", Place::Text, Unclear),
            ("<input value=\"MARK\">", dq, Unclear),
            ("<input value=\"MARK&quot;|\">", dq, Held),
            // A quoted attribute: only its own quote, backslash or not.
            ("<input value=\"MARK\"'&lt;&gt;|\">", dq, BreaksOut),
            ("<input value=\"MARK\\\"\\'&lt;&gt;|\">", dq, BreaksOut),
            ("<input value=\"MARK&quot;'<> \\|\">", dq, Held),
            (
                "<a title='MARK&quot;'&lt;&gt;|'>",
                Place::Attribute(b'\'', Use::Plain),
                BreaksOut,
            ),
            ("<!-- MARK\"'<>| -->", Place::Comment, BreaksOut),
            ("<!-- MARK\"'&lt;&gt;| -->", Place::Comment, Held),
            // A script string: its quote unless escaped, or `</script>`.
            (
                "<script>var a='MARK\"'\\x3c\\x3e|';</script>",
                script(b'\''),
                BreaksOut,
            ),
            (
                "<script>var a='MARK\\\"\\'\\u003c\\u003e \\\\|';</script>",
                script(b'\''),
                Held,
            ),
            (
                "<script>var a='MARK\\u0022\\u0027\\u003c\\u003e \\u005c|';</script>",
                script(b'\''),
                Held,
            ),
            // The quote is escaped and the backslash is not: `\'` gets out.
            (
                "<script>var a='MARK\\\"\\'\\u003c\\u003e \\|';</script>",
                script(b'\''),
                BreaksOut,
            ),
            (
                "<script>var a='MARK&quot;&#39;&lt;&gt; \\|';</script>",
                script(b'\''),
                Unclear,
            ),
            (
                "<script>var a=\"MARK\\\"'<>|\";</script>",
                script(b'"'),
                BreaksOut,
            ),
            // Quotes in comments, patterns and earlier strings do not mislead it.
            (
                "<script>// don't\nvar b='x\\'y';/* it's */var a=\"MARK%22'&lt;&gt;|\";</script>",
                script(b'"'),
                Held,
            ),
            (
                "<script>s=s.replace(/['/]/g,'').split(/\\/\"/);n=4/2;var a=\"MARK&quot;|\";</script>",
                script(b'"'),
                Held,
            ),
            // `${...}` runs in a template.
            (
                "<script>var a=`MARK&quot;&#39;&lt;&gt;|`;</script>",
                script(b'`'),
                Likely,
            ),
            // Data in a script tag runs nothing.
            (
                "<script type=\"application/json\">{\"a\":\"MARK\"'&lt;|\"}</script>",
                Place::Text,
                Held,
            ),
            (
                "<script id=t type='text/template'>MARK\"'&lt;|</script>",
                Place::Text,
                Held,
            ),
            // After a script, text again; a lone `<` is text.
            ("<script>a<b</script>1 < 2 MARK\"'&lt;|", Place::Text, Held),
            ("<style>a{}MARK&lt;|</style>", Place::Style, Unclear),
            ("<style>a{}</style>MARK&lt;|", Place::Text, Held),
        ] {
            let (at, found, _) = judged(page);
            assert_eq!((at, found), (place, risk), "{page}");
        }
    }

    /// RX-1: what stands in a script outside a string is code, whatever
    /// happens to the characters after it.
    #[test]
    fn a_value_in_a_script_outside_a_string_always_breaks_out() {
        for value in [
            "MARK&quot;&#39;&lt;&gt; \\|",
            "MARK\\\"\\'\\u003c\\u003e \\\\|",
            "MARK|",
            "MARK",
        ] {
            for script in ["", " type=module", " type='text/javascript'"] {
                let page = format!("<script{script}>var q = {value};</script>");
                let (place, risk, _) = judged(&page);
                assert_eq!((place, risk), (Place::Script, Risk::BreaksOut), "{page}");
            }
        }
    }

    /// RX-1: a space ends an attribute value without quotes.
    #[test]
    fn an_unquoted_attribute_is_held_only_when_a_space_is() {
        use Risk::{BreaksOut, Held, Likely};
        let plain = Place::Unquoted(Use::Plain);
        for (page, place, risk) in [
            ("<a title=MARK&quot;&#39;&lt;&gt; \\|>", plain, BreaksOut),
            ("<a title=x-MARK&quot;&#39;&lt;&gt; |>", plain, BreaksOut),
            ("<input value=MARK&quot;&#39;&lt;>|>", plain, BreaksOut),
            ("<a title=MARK%22%27%3C%3E%20%5C|>", plain, Held),
            ("<a title=MARK|>", plain, Held),
            // Cut short, so nothing shows what a space does.
            ("<a title=MARK>", plain, Likely),
            ("<a MARK|>", Place::Tag, Likely),
            ("<a MARK |>", Place::Tag, BreaksOut),
        ] {
            let (at, found, _) = judged(page);
            assert_eq!((at, found), (place, risk), "{page}");
        }
    }

    /// Encoding for HTML does not hold a value the browser decodes and runs.
    #[test]
    fn an_attribute_that_runs_its_value_is_never_held() {
        let encoded = "MARK&quot;&#39;&lt;&gt; \\|";
        for (page, what) in [
            (format!("<a onclick=\"go('{encoded}')\">"), Use::Code),
            (format!("<iframe srcdoc=\"{encoded}\">"), Use::Code),
            (format!("<a class=\"b\" href=\"{encoded}\">"), Use::Address),
            (format!("<iframe src=\" {encoded}\">"), Use::Address),
        ] {
            let (place, risk, _) = judged(&page);
            assert_eq!(place, Place::Attribute(b'"', what), "{page}");
            assert_eq!(risk, Risk::Likely, "{page}");
        }
        // Further on in an address, or in a picture's, it is only a value.
        for page in [
            format!("<a href=\"/search?q={encoded}\">"),
            format!("<img src=\"{encoded}\">"),
            format!("<a title=\"{encoded}\" onclick=\"go()\">"),
        ] {
            let (place, risk, _) = judged(&page);
            assert_eq!(place, Place::Attribute(b'"', Use::Plain), "{page}");
            assert_eq!(risk, Risk::Held, "{page}");
        }
    }

    #[test]
    fn the_worst_of_several_reflections_is_reported() {
        let page = "<title>MARK&quot;&#39;&lt;&gt;zqx</title><h1>MARK\"'<></h1>";
        let (found, risk) = worst(page, "MARK").unwrap();
        assert_eq!(risk, Risk::BreaksOut);
        assert_eq!(&page[found.at - 4..found.at], "<h1>");
        assert!(worst("<p>nothing</p>", "MARK").is_none());
        // Another probe's marker is not this one's.
        assert!(worst("<p>MARK1\"'<></p>", "MARK").is_none());
        // What was not looked at is not shown to be held.
        let many = "<p>MARK&lt;zqx</p>".repeat(MAX_REFLECTIONS + 1);
        assert_eq!(worst(&many, "MARK").unwrap().1, Risk::Unclear);
    }

    #[test]
    fn the_characters_that_came_back_are_named() {
        assert_eq!(judged("<p>MARK&quot;&#39;<> |").2, "`<` and `>`");
        assert_eq!(
            judged("<p>MARK\"'&lt;&gt;|").2,
            "the double quote and the single quote"
        );
        assert_eq!(judged("<p>MARK&quot;'|").2, "the single quote");
        assert_eq!(judged("<p>MARK&quot;|").2, "");
        assert_eq!(judged("<a title=MARK&quot; |").2, "the space");
    }
}
