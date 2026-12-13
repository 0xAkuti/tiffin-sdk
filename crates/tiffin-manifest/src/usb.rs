//! USB declarations: the interfaces an app asks the device for, signed in its manifest
//! (format 4). The router stays interface 0 and is not declared. The device builds its USB
//! configuration from the declarations of its verified stored apps.
//!
//! The area holds up to [`MAX_ENTRIES`] entries: a count byte, 3 zero bytes, then for each entry
//! its kind, its class, its body length (u16le) and its body; zero padding after the last.
//!
//! | Kind | Body |
//! | --- | --- |
//! | [`Kind::Hid`] | a HID report descriptor, at most [`MAX_REPORT_DESCRIPTOR`] bytes |
//! | [`Kind::SmartCard`] | an applet's AID, [`MIN_AID`] to [`MAX_AID`] bytes |
//! | [`Kind::Ledger`] | nothing |
//!
//! A HID entry's class is what its report descriptor is ([`hid_info`]). It is stored so host
//! tools can name it without parsing HID, and checked against the descriptor on parse.

/// Bytes of the USB area.
pub const AREA: usize = 512;
/// Most entries an app declares.
pub const MAX_ENTRIES: usize = 4;
/// Longest report descriptor.
pub const MAX_REPORT_DESCRIPTOR: usize = 400;
/// Longest report, report ID included: one packet of the interface's endpoints.
pub const MAX_REPORT: usize = 64;
/// Shortest and longest applet AID (ISO 7816-5: a 5-byte RID, then up to 11 bytes).
pub const MIN_AID: usize = 5;
pub const MAX_AID: usize = 16;
/// Usage page of the Tiffin router's interface, which no app may declare.
pub const ROUTER_PAGE: u16 = 0xFF42;
/// Usage page of the Ledger channel, which only [`Kind::Ledger`] gives.
pub const LEDGER_PAGE: u16 = 0xFFA0;

const HEAD: usize = 4;
const ENTRY_HEAD: usize = 4;

/// What an entry asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A HID interface of its own, described by its report descriptor.
    Hid = 1,
    /// An applet on the device's smart card reader, selected by its AID.
    SmartCard = 2,
    /// The Ledger-compatible channel: the device takes Ledger's USB IDs and the router's
    /// interface carries Ledger's APDU framing too.
    Ledger = 3,
}

impl Kind {
    pub fn from_u8(b: u8) -> Option<Kind> {
        [Kind::Hid, Kind::SmartCard, Kind::Ledger].into_iter().find(|k| *k as u8 == b)
    }
}

/// What a HID interface is, by its report descriptor's top-level collections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Class {
    /// FIDO (usage page 0xF1D0, usage 1): browsers and the OS use it for passkeys.
    SecurityKey = 1,
    /// Vendor-defined pages: only programs that look for it use it.
    Vendor = 2,
    /// Consumer Control: volume, media and launch keys.
    MediaKeys = 3,
    /// Generic Desktop mouse or pointer.
    Mouse = 4,
    /// Generic Desktop keyboard or keypad: it can type on the computer.
    Keyboard = 5,
}

impl Class {
    pub const ALL: [Class; 5] = [Class::SecurityKey, Class::Vendor, Class::MediaKeys, Class::Mouse, Class::Keyboard];

    pub fn from_u8(b: u8) -> Option<Class> { Self::ALL.into_iter().find(|c| *c as u8 == b) }

    /// The name tools and people use.
    pub fn name(self) -> &'static str {
        match self {
            Class::SecurityKey => "security-key",
            Class::Vendor => "vendor-hid",
            Class::MediaKeys => "media-keys",
            Class::Mouse => "mouse",
            Class::Keyboard => "keyboard",
        }
    }

    /// It acts on the computer as the person would (types, clicks, presses keys): an install
    /// needs a hold, and tools show it as sensitive.
    pub fn sensitive(self) -> bool { matches!(self, Class::Keyboard | Class::Mouse | Class::MediaKeys) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbError {
    /// More than [`MAX_ENTRIES`], or the entries don't fit the area.
    TooMany,
    /// A report descriptor longer than [`MAX_REPORT_DESCRIPTOR`], or empty.
    TooLong,
    /// A report descriptor that doesn't parse: the byte offset.
    Descriptor(usize),
    /// A top-level collection no app may declare: its usage page and usage.
    Usage(u16, u16),
    /// A report longer than [`MAX_REPORT`] bytes.
    Report,
    /// A security key with anything else in its descriptor, report IDs, or reports that aren't
    /// 64 bytes each way.
    SecurityKey,
    /// An AID that is too short or too long.
    Aid,
    /// The same thing twice: two Ledger entries, an AID twice (or one a prefix of another), or two
    /// security keys.
    Duplicate,
    /// Bytes that aren't the one encoding of the entries: unknown kind, a class that isn't the
    /// descriptor's, a body on a Ledger entry, nonzero padding.
    Encoding,
}

/// One entry of a USB area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub kind: Kind,
    /// For [`Kind::Hid`], what the descriptor is; `None` for the others.
    pub class: Option<Class>,
    /// The report descriptor or the AID.
    pub body: &'a [u8],
}

/// What the device needs to know about a report descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidInfo {
    pub class: Class,
    /// Longest input and output report in bytes, report ID included (0: none).
    pub input: usize,
    pub output: usize,
    /// Whether reports start with a report ID.
    pub report_ids: bool,
}

/// An app's USB declarations.
#[derive(Clone, PartialEq, Eq)]
pub struct Usb {
    area: [u8; AREA],
    count: usize,
    used: usize,
}

impl core::fmt::Debug for Usb {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.debug_list().entries(self.entries()).finish() }
}

impl Default for Usb {
    fn default() -> Self { Usb { area: [0; AREA], count: 0, used: HEAD } }
}

impl Usb {
    pub fn is_empty(&self) -> bool { self.count == 0 }

    /// The entries in order.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'_>> + Clone {
        let mut at = HEAD;
        let area = &self.area;
        (0..self.count).map(move |_| {
            let kind = Kind::from_u8(area[at]).unwrap();
            let class = Class::from_u8(area[at + 1]);
            let len = u16::from_le_bytes([area[at + 2], area[at + 3]]) as usize;
            let body = &area[at + ENTRY_HEAD..at + ENTRY_HEAD + len];
            at += ENTRY_HEAD + len;
            Entry { kind, class, body }
        })
    }

    /// Entry `i`.
    pub fn entry(&self, i: usize) -> Option<Entry<'_>> { self.entries().nth(i) }

    /// The most sensitive class of its HID interfaces, if any is sensitive.
    pub fn sensitive(&self) -> Option<Class> {
        self.entries().filter_map(|e| e.class).filter(|c| c.sensitive()).max()
    }

    fn push(&mut self, kind: Kind, class: u8, body: &[u8]) -> Result<(), UsbError> {
        if self.count == MAX_ENTRIES || self.used + ENTRY_HEAD + body.len() > AREA {
            return Err(UsbError::TooMany);
        }
        let at = self.used;
        self.area[at] = kind as u8;
        self.area[at + 1] = class;
        self.area[at + 2..at + 4].copy_from_slice(&(body.len() as u16).to_le_bytes());
        self.area[at + ENTRY_HEAD..at + ENTRY_HEAD + body.len()].copy_from_slice(body);
        self.used += ENTRY_HEAD + body.len();
        self.count += 1;
        self.area[0] = self.count as u8;
        Ok(())
    }

    /// Adds a HID interface. Returns its class.
    pub fn push_hid(&mut self, report_descriptor: &[u8]) -> Result<Class, UsbError> {
        let info = hid_info(report_descriptor)?;
        if info.class == Class::SecurityKey && self.entries().any(|e| e.class == Some(Class::SecurityKey)) {
            return Err(UsbError::Duplicate);
        }
        self.push(Kind::Hid, info.class as u8, report_descriptor)?;
        Ok(info.class)
    }

    /// Adds an applet on the smart card reader.
    pub fn push_smart_card(&mut self, aid: &[u8]) -> Result<(), UsbError> {
        if !(MIN_AID..=MAX_AID).contains(&aid.len()) {
            return Err(UsbError::Aid);
        }
        if self.aids().any(|a| aids_overlap(a, aid)) {
            return Err(UsbError::Duplicate);
        }
        self.push(Kind::SmartCard, 0, aid)
    }

    /// Adds the Ledger channel.
    pub fn push_ledger(&mut self) -> Result<(), UsbError> {
        if self.ledger() {
            return Err(UsbError::Duplicate);
        }
        self.push(Kind::Ledger, 0, &[])
    }

    /// The AIDs of its applets.
    pub fn aids(&self) -> impl Iterator<Item = &[u8]> + Clone {
        self.entries().filter(|e| e.kind == Kind::SmartCard).map(|e| e.body)
    }

    /// Whether it asks for the Ledger channel.
    pub fn ledger(&self) -> bool { self.entries().any(|e| e.kind == Kind::Ledger) }

    /// The area's bytes.
    pub fn to_bytes(&self) -> [u8; AREA] { self.area }

    /// Parses and checks an area: every entry valid, nothing twice, padding zero.
    pub fn parse(b: &[u8]) -> Result<Usb, UsbError> {
        let b: &[u8; AREA] = b.try_into().map_err(|_| UsbError::Encoding)?;
        let n = b[0] as usize;
        if n > MAX_ENTRIES || b[1..HEAD].iter().any(|&x| x != 0) {
            return Err(UsbError::Encoding);
        }
        let mut u = Usb::default();
        let mut at = HEAD;
        for _ in 0..n {
            if at + ENTRY_HEAD > AREA {
                return Err(UsbError::Encoding);
            }
            let len = u16::from_le_bytes([b[at + 2], b[at + 3]]) as usize;
            let body = b.get(at + ENTRY_HEAD..at + ENTRY_HEAD + len).ok_or(UsbError::Encoding)?;
            match Kind::from_u8(b[at]).ok_or(UsbError::Encoding)? {
                Kind::Hid => {
                    if u.push_hid(body)? as u8 != b[at + 1] {
                        return Err(UsbError::Encoding);
                    }
                }
                Kind::SmartCard if b[at + 1] == 0 => u.push_smart_card(body)?,
                Kind::Ledger if b[at + 1] == 0 && len == 0 => u.push_ledger()?,
                _ => return Err(UsbError::Encoding),
            }
            at += ENTRY_HEAD + len;
        }
        if b[at..].iter().any(|&x| x != 0) {
            return Err(UsbError::Encoding);
        }
        Ok(u)
    }
}

/// Whether two AIDs would select the same applet: one is the other or starts it.
pub fn aids_overlap(a: &[u8], b: &[u8]) -> bool {
    let n = a.len().min(b.len());
    a[..n] == b[..n]
}

/// Parses a report descriptor and says what it is. Refuses long items, unbalanced collections,
/// main items outside a collection, reports longer than [`MAX_REPORT`], and top-level
/// collections other than [`Class`]'s.
pub fn hid_info(d: &[u8]) -> Result<HidInfo, UsbError> {
    if d.is_empty() || d.len() > MAX_REPORT_DESCRIPTOR {
        return Err(UsbError::TooLong);
    }
    // global state, and the global stack (Push, Pop)
    #[derive(Clone, Copy, Default)]
    struct Globals {
        page: u16,
        size: u32,
        count: u32,
        id: u8,
    }
    let mut g = Globals::default();
    let mut stack = [Globals::default(); 4];
    let mut sp = 0;
    // the first usage of the current main item: (page, usage), page from an extended usage
    let mut usage: Option<(u16, u16)> = None;
    let mut depth = 0usize;
    let mut class: Option<Class> = None;
    let mut collections = 0;
    let mut ids = false;
    let mut items = false;
    // bits per report ID (index 0: no report IDs), inputs and outputs
    let mut input = [0u32; 256];
    let mut output = [0u32; 256];
    let mut feature = [0u32; 256];
    let mut i = 0;
    while i < d.len() {
        let prefix = d[i];
        if prefix == 0xFE {
            return Err(UsbError::Descriptor(i));
        }
        let size = [0, 1, 2, 4][(prefix & 3) as usize];
        let data = d.get(i + 1..i + 1 + size).ok_or(UsbError::Descriptor(i))?;
        let mut v = 0u32;
        for (k, b) in data.iter().enumerate() {
            v |= (*b as u32) << (8 * k);
        }
        let (kind, tag) = ((prefix >> 2) & 3, prefix >> 4);
        match (kind, tag) {
            // main: Input, Output, Feature
            (0, 0x8) | (0, 0x9) | (0, 0xB) => {
                if depth == 0 || (ids && g.id == 0) {
                    return Err(UsbError::Descriptor(i));
                }
                items = true;
                let bits = g.size.checked_mul(g.count).ok_or(UsbError::Report)?;
                let t = match tag {
                    0x8 => &mut input,
                    0x9 => &mut output,
                    _ => &mut feature,
                };
                let slot = &mut t[g.id as usize];
                *slot = slot.checked_add(bits).ok_or(UsbError::Report)?;
                if *slot > (MAX_REPORT as u32) * 8 {
                    return Err(UsbError::Report);
                }
                usage = None;
            }
            // main: Collection
            (0, 0xA) => {
                if depth == 0 {
                    // a top-level collection must be an Application collection with a usage
                    let (page, u) = usage.ok_or(UsbError::Descriptor(i))?;
                    if v != 1 {
                        return Err(UsbError::Descriptor(i));
                    }
                    let c = collection_class(page, u)?;
                    if (c == Class::SecurityKey || class == Some(Class::SecurityKey)) && collections > 0 {
                        return Err(UsbError::SecurityKey);
                    }
                    class = Some(class.map_or(c, |old| old.max(c)));
                    collections += 1;
                }
                depth += 1;
                if depth > 8 {
                    return Err(UsbError::Descriptor(i));
                }
                usage = None;
            }
            // main: End Collection
            (0, 0xC) => {
                depth = depth.checked_sub(1).ok_or(UsbError::Descriptor(i))?;
                usage = None;
            }
            (0, _) => return Err(UsbError::Descriptor(i)),
            // global: Usage Page
            (1, 0x0) => {
                if v > 0xFFFF {
                    return Err(UsbError::Descriptor(i));
                }
                g.page = v as u16;
            }
            // global: Report Size, Report ID, Report Count
            (1, 0x7) => g.size = v,
            (1, 0x8) => {
                if v == 0 || v > 255 || (!ids && items) {
                    return Err(UsbError::Descriptor(i));
                }
                ids = true;
                g.id = v as u8;
            }
            (1, 0x9) => g.count = v,
            // global: Push, Pop
            (1, 0xA) => {
                if sp == stack.len() {
                    return Err(UsbError::Descriptor(i));
                }
                stack[sp] = g;
                sp += 1;
            }
            (1, 0xB) => {
                sp = sp.checked_sub(1).ok_or(UsbError::Descriptor(i))?;
                g = stack[sp];
            }
            // global: logical and physical extents, unit exponent, unit
            (1, 0x1..=0x6) => {}
            (1, _) => return Err(UsbError::Descriptor(i)),
            // local: Usage, Usage Minimum (a usage for a collection); the rest are accepted
            (2, 0x0) | (2, 0x1) => {
                if usage.is_none() {
                    usage = Some(if size == 4 { ((v >> 16) as u16, v as u16) } else { (g.page, v as u16) });
                }
            }
            (2, _) => {}
            _ => return Err(UsbError::Descriptor(i)),
        }
        i += 1 + size;
    }
    let class = class.ok_or(UsbError::Descriptor(d.len()))?;
    if depth != 0 || sp != 0 {
        return Err(UsbError::Descriptor(d.len()));
    }
    let bytes = |t: &[u32; 256]| {
        t.iter().enumerate().filter(|(_, b)| **b > 0).map(|(id, b)| b.div_ceil(8) as usize + (id != 0) as usize).max().unwrap_or(0)
    };
    let (input, output) = (bytes(&input), bytes(&output));
    if input > MAX_REPORT || output > MAX_REPORT || bytes(&feature) > MAX_REPORT {
        return Err(UsbError::Report);
    }
    if input == 0 {
        return Err(UsbError::Descriptor(d.len()));
    }
    if class == Class::SecurityKey && (ids || input != MAX_REPORT || output != MAX_REPORT) {
        return Err(UsbError::SecurityKey);
    }
    Ok(HidInfo { class, input, output, report_ids: ids })
}

fn collection_class(page: u16, usage: u16) -> Result<Class, UsbError> {
    Ok(match (page, usage) {
        (0xF1D0, 0x01) => Class::SecurityKey,
        (0x01, 0x06) | (0x01, 0x07) => Class::Keyboard,
        (0x01, 0x01) | (0x01, 0x02) => Class::Mouse,
        (0x0C, 0x01) => Class::MediaKeys,
        (p, _) if p >= 0xFF00 && p != ROUTER_PAGE && p != LEDGER_PAGE => Class::Vendor,
        _ => return Err(UsbError::Usage(page, usage)),
    })
}

/// Report descriptors apps use by name (`hid = "fido"` in the app's Cargo.toml).
pub mod preset {
    /// CTAPHID: 64-byte input and output reports, no report IDs (the FIDO specification's).
    #[rustfmt::skip]
    pub const SECURITY_KEY: &[u8] = &[
        0x06, 0xD0, 0xF1, // Usage Page (FIDO)
        0x09, 0x01,       // Usage (CTAPHID)
        0xA1, 0x01,       // Collection (Application)
        0x09, 0x20,       //   Usage (Data In)
        0x15, 0x00,       //   Logical Minimum (0)
        0x26, 0xFF, 0x00, //   Logical Maximum (255)
        0x75, 0x08,       //   Report Size (8)
        0x95, 0x40,       //   Report Count (64)
        0x81, 0x02,       //   Input (Data, Variable, Absolute)
        0x09, 0x21,       //   Usage (Data Out)
        0x15, 0x00,       //   Logical Minimum (0)
        0x26, 0xFF, 0x00, //   Logical Maximum (255)
        0x75, 0x08,       //   Report Size (8)
        0x95, 0x40,       //   Report Count (64)
        0x91, 0x02,       //   Output (Data, Variable, Absolute)
        0xC0,             // End Collection
    ];

    /// The boot keyboard's report (HID 1.11 appendix B.1): modifiers, a reserved byte, six key
    /// codes in; the five LEDs out.
    #[rustfmt::skip]
    pub const KEYBOARD: &[u8] = &[
        0x05, 0x01,       // Usage Page (Generic Desktop)
        0x09, 0x06,       // Usage (Keyboard)
        0xA1, 0x01,       // Collection (Application)
        0x05, 0x07,       //   Usage Page (Keyboard)
        0x19, 0xE0,       //   Usage Minimum (Left Control)
        0x29, 0xE7,       //   Usage Maximum (Right GUI)
        0x15, 0x00,       //   Logical Minimum (0)
        0x25, 0x01,       //   Logical Maximum (1)
        0x75, 0x01,       //   Report Size (1)
        0x95, 0x08,       //   Report Count (8)
        0x81, 0x02,       //   Input (Data, Variable, Absolute): modifiers
        0x95, 0x01,       //   Report Count (1)
        0x75, 0x08,       //   Report Size (8)
        0x81, 0x01,       //   Input (Constant): reserved
        0x95, 0x05,       //   Report Count (5)
        0x75, 0x01,       //   Report Size (1)
        0x05, 0x08,       //   Usage Page (LEDs)
        0x19, 0x01,       //   Usage Minimum (Num Lock)
        0x29, 0x05,       //   Usage Maximum (Kana)
        0x91, 0x02,       //   Output (Data, Variable, Absolute): LEDs
        0x95, 0x01,       //   Report Count (1)
        0x75, 0x03,       //   Report Size (3)
        0x91, 0x01,       //   Output (Constant): padding
        0x95, 0x06,       //   Report Count (6)
        0x75, 0x08,       //   Report Size (8)
        0x15, 0x00,       //   Logical Minimum (0)
        0x25, 0x65,       //   Logical Maximum (101)
        0x05, 0x07,       //   Usage Page (Keyboard)
        0x19, 0x00,       //   Usage Minimum (0)
        0x29, 0x65,       //   Usage Maximum (101)
        0x81, 0x00,       //   Input (Data, Array): key codes
        0xC0,             // End Collection
    ];

    /// A mouse: three buttons, then X, Y and the wheel, each a signed byte.
    #[rustfmt::skip]
    pub const MOUSE: &[u8] = &[
        0x05, 0x01,       // Usage Page (Generic Desktop)
        0x09, 0x02,       // Usage (Mouse)
        0xA1, 0x01,       // Collection (Application)
        0x09, 0x01,       //   Usage (Pointer)
        0xA1, 0x00,       //   Collection (Physical)
        0x05, 0x09,       //     Usage Page (Button)
        0x19, 0x01,       //     Usage Minimum (1)
        0x29, 0x03,       //     Usage Maximum (3)
        0x15, 0x00,       //     Logical Minimum (0)
        0x25, 0x01,       //     Logical Maximum (1)
        0x95, 0x03,       //     Report Count (3)
        0x75, 0x01,       //     Report Size (1)
        0x81, 0x02,       //     Input (Data, Variable, Absolute): buttons
        0x95, 0x01,       //     Report Count (1)
        0x75, 0x05,       //     Report Size (5)
        0x81, 0x01,       //     Input (Constant): padding
        0x05, 0x01,       //     Usage Page (Generic Desktop)
        0x09, 0x30,       //     Usage (X)
        0x09, 0x31,       //     Usage (Y)
        0x09, 0x38,       //     Usage (Wheel)
        0x15, 0x81,       //     Logical Minimum (-127)
        0x25, 0x7F,       //     Logical Maximum (127)
        0x75, 0x08,       //     Report Size (8)
        0x95, 0x03,       //     Report Count (3)
        0x81, 0x06,       //     Input (Data, Variable, Relative)
        0xC0,             //   End Collection
        0xC0,             // End Collection
    ];

    /// Media keys: one 16-bit Consumer Control usage at a time (0: none).
    #[rustfmt::skip]
    pub const MEDIA_KEYS: &[u8] = &[
        0x05, 0x0C,       // Usage Page (Consumer)
        0x09, 0x01,       // Usage (Consumer Control)
        0xA1, 0x01,       // Collection (Application)
        0x15, 0x00,       //   Logical Minimum (0)
        0x26, 0xFF, 0x03, //   Logical Maximum (1023)
        0x19, 0x00,       //   Usage Minimum (0)
        0x2A, 0xFF, 0x03, //   Usage Maximum (1023)
        0x75, 0x10,       //   Report Size (16)
        0x95, 0x01,       //   Report Count (1)
        0x81, 0x00,       //   Input (Data, Array)
        0xC0,             // End Collection
    ];

    /// The descriptor of a preset name: `security-key` (also `fido`), `keyboard`, `mouse`,
    /// `media-keys`.
    pub fn by_name(name: &str) -> Option<&'static [u8]> {
        Some(match name {
            "security-key" | "fido" => SECURITY_KEY,
            "keyboard" => KEYBOARD,
            "mouse" => MOUSE,
            "media-keys" => MEDIA_KEYS,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    /// A vendor descriptor like the router's, on another page.
    #[rustfmt::skip]
    fn vendor(page: u16) -> [u8; 32] {
        [
            0x06, page as u8, (page >> 8) as u8, 0x09, 0x01, 0xA1, 0x01,
            0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
            0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
        ]
    }

    fn vendor_full(page: u16) -> [u8; 34] {
        let mut d = [0u8; 34];
        d[..32].copy_from_slice(&vendor(page));
        d[32] = 0x02;
        d[33] = 0xC0;
        d
    }

    #[test]
    fn presets() {
        let fido = hid_info(preset::SECURITY_KEY).unwrap();
        assert_eq!(fido, HidInfo { class: Class::SecurityKey, input: 64, output: 64, report_ids: false });
        let kbd = hid_info(preset::KEYBOARD).unwrap();
        assert_eq!(kbd, HidInfo { class: Class::Keyboard, input: 8, output: 1, report_ids: false });
        let mouse = hid_info(preset::MOUSE).unwrap();
        assert_eq!(mouse, HidInfo { class: Class::Mouse, input: 4, output: 0, report_ids: false });
        let media = hid_info(preset::MEDIA_KEYS).unwrap();
        assert_eq!(media, HidInfo { class: Class::MediaKeys, input: 2, output: 0, report_ids: false });
        assert_eq!(hid_info(&vendor_full(0xFF00)).unwrap().class, Class::Vendor);
        assert!(Class::Keyboard.sensitive() && Class::Mouse.sensitive() && Class::MediaKeys.sensitive());
        assert!(!Class::SecurityKey.sensitive() && !Class::Vendor.sensitive());
    }

    #[test]
    fn refusals() {
        // the router's and Ledger's pages, and pages no app may declare
        assert_eq!(hid_info(&vendor_full(ROUTER_PAGE)), Err(UsbError::Usage(ROUTER_PAGE, 1)));
        assert_eq!(hid_info(&vendor_full(LEDGER_PAGE)), Err(UsbError::Usage(LEDGER_PAGE, 1)));
        assert_eq!(hid_info(&vendor_full(0x0001)).unwrap().class, Class::Mouse);
        assert_eq!(hid_info(&vendor_full(0x0002)), Err(UsbError::Usage(2, 1)));
        assert_eq!(hid_info(&vendor_full(0x000D)), Err(UsbError::Usage(0x0D, 1)));
        // unbalanced, truncated, long items, too long
        assert!(matches!(hid_info(&vendor(0xFF00)), Err(UsbError::Descriptor(_))));
        let mut open = vendor_full(0xFF00);
        open[33] = 0xA1;
        assert!(hid_info(&open).is_err());
        assert!(matches!(hid_info(&[0xFE, 0x00, 0x00]), Err(UsbError::Descriptor(0))));
        assert_eq!(hid_info(&[0; 401]), Err(UsbError::TooLong));
        assert_eq!(hid_info(&[]), Err(UsbError::TooLong));
        // a report over 64 bytes
        let mut big = vendor_full(0xFF00);
        big[17] = 0x41;
        assert_eq!(hid_info(&big), Err(UsbError::Report));
        // a main item outside a collection
        assert!(hid_info(&[0x05, 0x01, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02]).is_err());
        // a security key with report IDs, or next to a keyboard
        let mut ids = [0u8; 36];
        ids[..7].copy_from_slice(&preset::SECURITY_KEY[..7]);
        ids[7..9].copy_from_slice(&[0x85, 0x01]);
        ids[9..].copy_from_slice(&preset::SECURITY_KEY[7..]);
        assert_eq!(hid_info(&ids), Err(UsbError::Report));
        // 63 bytes and the ID: the right length, still refused
        assert_eq!((ids[19], ids[32]), (0x40, 0x40));
        (ids[19], ids[32]) = (0x3F, 0x3F);
        assert_eq!(hid_info(&ids), Err(UsbError::SecurityKey));
        let mut two = [0u8; 200];
        let (a, b) = (preset::SECURITY_KEY.len(), preset::KEYBOARD.len());
        two[..a].copy_from_slice(preset::SECURITY_KEY);
        two[a..a + b].copy_from_slice(preset::KEYBOARD);
        assert_eq!(hid_info(&two[..a + b]), Err(UsbError::SecurityKey));
        two[..b].copy_from_slice(preset::KEYBOARD);
        two[b..a + b].copy_from_slice(preset::SECURITY_KEY);
        assert_eq!(hid_info(&two[..a + b]), Err(UsbError::SecurityKey));
    }

    #[test]
    fn combined_collections_take_the_most_sensitive_class() {
        // a keyboard and media keys behind report IDs 1 and 2
        let mut d = [0u8; 200];
        let mut n = 0;
        let mut put = |s: &[u8]| {
            d[n..n + s.len()].copy_from_slice(s);
            n += s.len();
        };
        put(&preset::KEYBOARD[..6]);
        put(&[0x85, 0x01]);
        put(&preset::KEYBOARD[6..]);
        put(&preset::MEDIA_KEYS[..6]);
        put(&[0x85, 0x02]);
        put(&preset::MEDIA_KEYS[6..]);
        let info = hid_info(&d[..n]).unwrap();
        assert_eq!(info, HidInfo { class: Class::Keyboard, input: 9, output: 2, report_ids: true });
        // a report ID after reports without one
        #[rustfmt::skip]
        let late = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
            0x85, 0x01, 0x81, 0x02, 0xC0,
        ];
        assert!(matches!(hid_info(&late), Err(UsbError::Descriptor(12))));
        // without the late ID it is fine
        assert!(hid_info(&[late[..12].as_ref(), &[0xC0]].concat()).is_ok());
    }

    #[test]
    fn area_round_trip() {
        let mut u = Usb::default();
        assert_eq!(u.push_hid(preset::SECURITY_KEY), Ok(Class::SecurityKey));
        assert_eq!(u.push_hid(preset::SECURITY_KEY), Err(UsbError::Duplicate));
        u.push_smart_card(&[0xA0, 0, 0, 3, 8]).unwrap();
        assert_eq!(u.push_smart_card(&[0xA0, 0, 0, 3, 8, 0, 0, 0x10]), Err(UsbError::Duplicate));
        assert_eq!(u.push_smart_card(&[0xA0, 0, 0, 3]), Err(UsbError::Aid));
        u.push_ledger().unwrap();
        assert_eq!(u.push_ledger(), Err(UsbError::Duplicate));
        u.push_hid(preset::KEYBOARD).unwrap();
        assert_eq!(u.push_hid(preset::MOUSE), Err(UsbError::TooMany));
        let back = Usb::parse(&u.to_bytes()).unwrap();
        assert_eq!(back, u);
        assert_eq!(back.sensitive(), Some(Class::Keyboard));
        assert!(back.ledger());
        assert_eq!(back.aids().count(), 1);
        let kinds: [Kind; 4] = core::array::from_fn(|i| back.entry(i).unwrap().kind);
        assert_eq!(kinds, [Kind::Hid, Kind::SmartCard, Kind::Ledger, Kind::Hid]);
        assert_eq!(Usb::parse(&[0; AREA]).unwrap(), Usb::default());
    }

    #[test]
    fn area_encoding_is_unique() {
        let mut u = Usb::default();
        u.push_hid(preset::KEYBOARD).unwrap();
        let good = u.to_bytes();
        // a class that isn't the descriptor's
        let mut b = good;
        b[5] = Class::Vendor as u8;
        assert_eq!(Usb::parse(&b), Err(UsbError::Encoding));
        // padding, header bytes, unknown kinds, a count past the entries
        let mut b = good;
        b[AREA - 1] = 1;
        assert_eq!(Usb::parse(&b), Err(UsbError::Encoding));
        let mut b = good;
        b[2] = 1;
        assert_eq!(Usb::parse(&b), Err(UsbError::Encoding));
        let mut b = good;
        b[4] = 9;
        assert_eq!(Usb::parse(&b), Err(UsbError::Encoding));
        let mut b = good;
        b[0] = 5;
        assert_eq!(Usb::parse(&b), Err(UsbError::Encoding));
        // a Ledger entry with a body or a class
        let mut l = Usb::default();
        l.push_ledger().unwrap();
        let mut b = l.to_bytes();
        b[6] = 1;
        assert_eq!(Usb::parse(&b), Err(UsbError::Encoding));
        let mut b = l.to_bytes();
        b[5] = 1;
        assert_eq!(Usb::parse(&b), Err(UsbError::Encoding));
    }

    #[test]
    fn aid_prefixes_overlap() {
        assert!(aids_overlap(&[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5, 6]));
        assert!(!aids_overlap(&[1, 2, 3, 4, 5], &[1, 2, 3, 4, 6]));
    }
}
