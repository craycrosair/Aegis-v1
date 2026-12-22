// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Where a probe's marker came back in an HTML page, and which of the
//! characters sent after it (`"'<>`) came back able to do harm there.
//!
//! Which character matters depends on the place: `<` starts a tag in text and
//! does nothing inside a quoted attribute, where only that attribute's quote
//! ends the value. So the page is read once, in the way a browser's tokenizer
//! reads it, and each reflection is judged for the place it is in (E-5).

/// What the probe sends right after its marker, in this order.
const BREAKOUT: &str = "\"'<>";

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

/// Where in the page a reflection stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    Text,
    Comment,
    /// A tag, outside any quoted value: a name, or a value without quotes.
    Tag,
    /// A value in this quote.
    Attribute(u8),
    /// A script, outside any string.
    Script,
    /// A script's string in this quote.
    ScriptString(u8),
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reflection {
    /// Where the marker starts.
    pub(crate) at: usize,
    pub(crate) place: Place,
    fates: [Fate; 4],
}

impl Reflection {
    fn fate(&self, c: u8) -> Fate {
        BREAKOUT
            .bytes()
            .position(|b| b == c)
            .map_or(Fate::Gone, |i| self.fates[i])
    }

    /// Whether a value could leave this place and add markup or script.
    pub(crate) fn breaks_out(&self) -> bool {
        // A backslash does nothing in HTML.
        let html = |c| self.fate(c) != Fate::Gone;
        match self.place {
            Place::Text => html(b'<'),
            Place::Comment | Place::Tag => html(b'>'),
            Place::Attribute(quote) => html(quote),
            // `</script>` ends the script wherever it stands.
            Place::Script => html(b'<'),
            Place::ScriptString(quote) => html(b'<') || self.fate(quote) == Fate::Raw,
        }
    }

    /// The characters that came back as sent, named for a person; empty when
    /// none did.
    pub(crate) fn unchanged(&self) -> String {
        const NAMES: [&str; 4] = ["the double quote", "the single quote", "`<`", "`>`"];
        let script = matches!(self.place, Place::Script | Place::ScriptString(_));
        let raw: Vec<_> = NAMES
            .iter()
            .zip(self.fates)
            .filter(|(_, fate)| *fate == Fate::Raw || (*fate == Fate::Backslash && !script))
            .map(|(name, _)| *name)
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
            Place::Attribute(_) => "a quoted attribute",
            Place::Script => "a script",
            Place::ScriptString(_) => "a string in a script",
        }
    }
}

/// How the four characters after a marker came back.
fn fates(after: &[u8]) -> [Fate; 4] {
    let mut fates = [Fate::Gone; 4];
    let window = &after[..after.len().min(MAX_BETWEEN + END.len())];
    let Some(end) = window.windows(END.len()).position(|w| w == END.as_bytes()) else {
        // Cut short: only the whole run, which no page writes itself, counts.
        if after.starts_with(BREAKOUT.as_bytes()) {
            fates = [Fate::Raw; 4];
        }
        return fates;
    };
    let mut rest = &window[..end];
    for (fate, c) in fates.iter_mut().zip(BREAKOUT.bytes()) {
        let taken = match rest {
            [first, ..] if *first == c => {
                *fate = Fate::Raw;
                1
            }
            [b'\\', second, ..] if *second == c => {
                *fate = Fate::Backslash;
                2
            }
            // An entity, or a script or URL escape of one character.
            [b'&', ..] => rest
                .iter()
                .take(10)
                .position(|&b| b == b';')
                .map_or(0, |at| at + 1),
            [b'\\', b'u', ..] => 6,
            [b'\\', b'x', ..] => 4,
            [b'%', b'2' | b'3', ..] => 3,
            _ => 0,
        };
        rest = rest.get(taken..).unwrap_or_default();
    }
    fates
}

/// The page's reflection that matters most: the first that could break out,
/// or otherwise the first.
pub(crate) fn worst(body: &str, marker: &str) -> Option<Reflection> {
    if marker.is_empty() {
        return None;
    }
    let mut reader = Reader::default();
    let mut first = None;
    for (at, _) in body.match_indices(marker).take(MAX_REFLECTIONS) {
        reader.read_to(body.as_bytes(), at);
        let found = Reflection {
            at,
            place: reader.place(),
            fates: fates(&body.as_bytes()[at + marker.len()..]),
        };
        if found.breaks_out() {
            return Some(found);
        }
        first.get_or_insert(found);
    }
    first
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum State {
    #[default]
    Text,
    Comment,
    Tag,
    /// After `=` in a tag, before the value.
    Value,
    Attribute(u8),
    Script,
    ScriptString(u8),
    ScriptLine,
    ScriptBlock,
}

/// Reads a page up to a position, keeping enough state to say what stands
/// there. Lenient, as browsers are.
#[derive(Debug, Default)]
struct Reader {
    at: usize,
    state: State,
    /// Where the open tag started, and whether it opens a script.
    tag: usize,
}

fn starts(body: &[u8], at: usize, what: &str) -> bool {
    body.get(at..at + what.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(what.as_bytes()))
}

impl Reader {
    fn place(&self) -> Place {
        match self.state {
            State::Text => Place::Text,
            State::Comment => Place::Comment,
            State::Tag | State::Value => Place::Tag,
            State::Attribute(quote) => Place::Attribute(quote),
            State::Script | State::ScriptLine | State::ScriptBlock => Place::Script,
            State::ScriptString(quote) => Place::ScriptString(quote),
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
            State::Script | State::ScriptString(_) | State::ScriptLine | State::ScriptBlock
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
                b'=' => self.state = State::Value,
                _ => {}
            },
            State::Value => match byte {
                b'"' | b'\'' => self.state = State::Attribute(byte),
                b'>' => self.state = self.after_tag(body, at),
                b if b.is_ascii_whitespace() => {}
                _ => self.state = State::Tag,
            },
            State::Attribute(quote) => {
                if byte == quote {
                    self.state = State::Tag;
                }
            }
            State::Script => match byte {
                b'"' | b'\'' | b'`' => self.state = State::ScriptString(byte),
                b'/' if body.get(at + 1) == Some(&b'/') => self.state = State::ScriptLine,
                b'/' if body.get(at + 1) == Some(&b'*') => self.state = State::ScriptBlock,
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
        let opens = starts(tag, 0, "<script")
            && tag
                .get(7)
                .is_none_or(|b| b.is_ascii_whitespace() || *b == b'/');
        let data = tag.windows(4).any(|w| w.eq_ignore_ascii_case(b"json"));
        if opens && !data {
            State::Script
        } else {
            State::Text
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(page: &str) -> (Place, bool, String) {
        // `|` stands for the end marker.
        let page = page.replace('|', END);
        let found = worst(&page, "MARK").unwrap();
        (found.place, found.breaks_out(), found.unchanged())
    }

    #[test]
    fn each_place_has_its_own_way_out() {
        let dq = Place::Attribute(b'"');
        let script = |q| Place::ScriptString(q);
        for (page, place, breaks_out) in [
            // Text: only `<` starts anything.
            ("<p>MARK\"'<>|</p>", Place::Text, true),
            ("<p>MARK&quot;&#39;<>|</p>", Place::Text, true),
            ("<p>MARK\\\"\\'<>|</p>", Place::Text, true),
            ("<p>MARK\"'&lt;&gt;|</p>", Place::Text, false),
            ("<p>MARK&#34;&#x27;&lt;&gt;|</p>", Place::Text, false),
            ("<p>MARK|</p>", Place::Text, false),
            // Cut short, and the page's own markup follows.
            ("<p>MARK</p>", Place::Text, false),
            ("<p>MARK\"'<></p>", Place::Text, true),
            ("<input value=\"MARK\">", dq, false),
            ("<input value=\"MARK&quot;|\">", dq, false),
            // A quoted attribute: only its own quote, backslash or not.
            ("<input value=\"MARK\"'&lt;&gt;|\">", dq, true),
            ("<input value=\"MARK\\\"\\'&lt;&gt;|\">", dq, true),
            ("<input value=\"MARK&quot;'<>|\">", dq, false),
            (
                "<a title='MARK&quot;'&lt;&gt;|'>",
                Place::Attribute(b'\''),
                true,
            ),
            ("<input value=MARK&quot;&#39;&lt;>|>", Place::Tag, true),
            ("<!-- MARK\"'<>| -->", Place::Comment, true),
            // A script string: its quote unless escaped, or `</script>`.
            (
                "<script>var a='MARK\"'\\x3c\\x3e|';</script>",
                script(b'\''),
                true,
            ),
            (
                "<script>var a='MARK\\\"\\'\\u003c\\u003e|';</script>",
                script(b'\''),
                false,
            ),
            (
                "<script>var a=\"MARK\\\"'<>|\";</script>",
                script(b'"'),
                true,
            ),
            // Quotes in comments and earlier strings do not mislead it.
            (
                "<script>// don't\nvar b='x\\'y';/* it's */var a=\"MARK%22'&lt;&gt;|\";</script>",
                script(b'"'),
                false,
            ),
            // Data in a script tag runs nothing.
            (
                "<script type=\"application/json\">{\"a\":\"MARK\"'&lt;|\"}</script>",
                Place::Text,
                false,
            ),
            // After a script, text again; a lone `<` is text.
            ("<script>a<b</script>1 < 2 MARK\"'&lt;|", Place::Text, false),
        ] {
            let (at, out, _) = judged(page);
            assert_eq!((at, out), (place, breaks_out), "{page}");
        }
    }

    #[test]
    fn the_worst_of_several_reflections_is_reported() {
        let page = "<title>MARK&quot;&#39;&lt;&gt;</title><h1>MARK\"'<></h1>";
        let found = worst(page, "MARK").unwrap();
        assert!(found.breaks_out());
        assert_eq!(&page[found.at - 4..found.at], "<h1>");
        assert!(worst("<p>nothing</p>", "MARK").is_none());
    }

    #[test]
    fn the_characters_that_came_back_are_named() {
        assert_eq!(judged("<p>MARK&quot;&#39;<>|").2, "`<` and `>`");
        assert_eq!(
            judged("<p>MARK\"'&lt;&gt;|").2,
            "the double quote and the single quote"
        );
        assert_eq!(judged("<p>MARK&quot;'|").2, "the single quote");
        assert_eq!(judged("<p>MARK&quot;|").2, "");
    }
}
