//! Options another host binary passes on the kernel command line. With none
//! of these keys, the guest boots as Kiri's own daemon expects.
//!
//! - `kiri.nodata=1`: no data disk; images and containers live in a tmpfs.
//! - `kiri.erofs=NAME@DEV@OFFSET[,...]`: mount `/dev/DEV` as erofs,
//!   read-only, from byte `OFFSET`, as the layer `layer_digest(NAME)`.

#[derive(Debug, PartialEq, Eq)]
pub struct ErofsLayer {
    pub name: String,
    pub device: String,
    pub offset: u64,
}

/// The value of the last `key=value` on the command line.
fn value<'a>(cmdline: &'a str, key: &str) -> Option<&'a str> {
    cmdline.split_whitespace().filter_map(|w| w.strip_prefix(key)?.strip_prefix('=')).next_back()
}

pub fn no_data(cmdline: &str) -> bool {
    value(cmdline, "kiri.nodata") == Some("1")
}

/// Every `kiri.erofs` entry: the ones that parse, and the ones that don't.
pub fn erofs_layers(cmdline: &str) -> Vec<Result<ErofsLayer, String>> {
    let Some(list) = value(cmdline, "kiri.erofs") else { return Vec::new() };
    list.split(',').filter(|e| !e.is_empty()).map(erofs_entry).collect()
}

fn erofs_entry(entry: &str) -> Result<ErofsLayer, String> {
    let bad = |why: &str| format!("bad kiri.erofs entry {entry:?}: {why}");
    let mut parts = entry.split('@');
    let (Some(name), Some(device), Some(offset), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(bad("want NAME@DEV@OFFSET"));
    };
    if name.is_empty() || name.len() > 32 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        return Err(bad("NAME is 1-32 of A-Z a-z 0-9 . _ -"));
    }
    if device.is_empty() || !device.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return Err(bad("DEV is a device name such as vda"));
    }
    let offset = offset.parse().map_err(|_| bad("OFFSET is a byte count"))?;
    Ok(ErofsLayer { name: name.to_owned(), device: device.to_owned(), offset })
}

/// The layer digest a name stands for: its bytes in hex, zero-padded on the
/// left to 64 digits, so `root` is `sha256:000…0726f6f74`.
pub fn layer_digest(name: &str) -> String {
    let hex: String = name.bytes().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex:0>64}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodata_only_when_one() {
        assert!(no_data("console=hvc0 kiri.nodata=1 quiet"));
        assert!(!no_data("console=hvc0 quiet"));
        assert!(!no_data("kiri.nodata=0"));
        assert!(!no_data("kiri.nodata"));
        assert!(!no_data("kiri.nodatax=1"));
        assert!(no_data("kiri.nodata=0 kiri.nodata=1"));
    }

    #[test]
    fn erofs_entries_parse() {
        let got = erofs_layers("rdinit=/init kiri.erofs=root@vda@4096,rt@vda@1073745920 quiet");
        assert_eq!(
            got,
            vec![
                Ok(ErofsLayer { name: "root".into(), device: "vda".into(), offset: 4096 }),
                Ok(ErofsLayer { name: "rt".into(), device: "vda".into(), offset: 1_073_745_920 }),
            ]
        );
        assert!(erofs_layers("console=hvc0").is_empty());
        assert!(erofs_layers("kiri.erofs=").is_empty());
    }

    #[test]
    fn bad_erofs_entries_are_reported_and_others_kept() {
        let got = erofs_layers("kiri.erofs=root@vda@4096,x@vda,y@vda@-1,z@../vda@0,@vda@0,w@vdb@1@2,a/b@vda@0");
        assert_eq!(got[0], Ok(ErofsLayer { name: "root".into(), device: "vda".into(), offset: 4096 }));
        assert_eq!(got.len(), 7);
        assert!(got[1..].iter().all(Result::is_err), "{got:?}");
        let long = "n".repeat(33);
        assert!(erofs_layers(&format!("kiri.erofs={long}@vda@0"))[0].is_err());
    }

    #[test]
    fn digest_is_valid_and_distinct() {
        let d = layer_digest("root");
        assert_eq!(d, format!("sha256:{}726f6f74", "0".repeat(56)));
        let h = d.strip_prefix("sha256:").unwrap();
        assert!(h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(layer_digest(&"z".repeat(32)).len(), 71);
        assert_ne!(layer_digest("rt"), layer_digest("root"));
    }
}
