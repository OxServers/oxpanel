//! A tiny "WordPress-like" release, built in memory: what the dry-run
//! daemon's emulated download delivers, and what the unit tests install
//! (and corrupt). The real offline fixture that php-cli runs on the
//! acceptance VM is `tests-integration/fixtures/apps-wordpress/`.

use std::io::Write as _;

use sha1::{Digest, Sha1};

/// The version the fixture reports.
pub const VERSION: &str = "6.9-fixture";

/// Something hostile to add to a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hostile {
    /// `wordpress/../../escape.php`
    Traversal,
    /// `/etc/oxpanel-absolute`
    Absolute,
    /// `wordpress/out -> /etc`
    SymlinkOut,
    /// `wordpress/hard` hard-linked to `/etc/passwd`
    HardLinkOut,
    /// A second top-level folder.
    SecondTop,
    /// No `wp-load.php`.
    MissingFile,
    /// Its own `wordpress/wp-config.php`.
    OwnConfig,
}

fn files() -> Vec<(&'static str, String)> {
    vec![
        ("wordpress/index.php", "<?php echo 'fixture';\n".to_owned()),
        ("wordpress/wp-load.php", "<?php\n".to_owned()),
        ("wordpress/wp-settings.php", "<?php\n".to_owned()),
        ("wordpress/wp-login.php", "<?php\n".to_owned()),
        (
            "wordpress/wp-includes/version.php",
            format!("<?php\n$wp_version = '{VERSION}';\n"),
        ),
        (
            "wordpress/wp-admin/includes/upgrade.php",
            "<?php\n".to_owned(),
        ),
        ("wordpress/wp-content/index.php", "<?php\n".to_owned()),
    ]
}

fn header(path: &str, kind: tar::EntryType, size: u64, mode: u32) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_size(size);
    h.set_mode(mode);
    h.set_mtime(1_700_000_000);
    // Names (also hostile ones) are written raw, as an attacker would.
    let name = h.as_old_mut();
    let bytes = path.as_bytes();
    let n = bytes.len().min(name.name.len());
    name.name.iter_mut().for_each(|b| *b = 0);
    if let (Some(dst), Some(src)) = (name.name.get_mut(..n), bytes.get(..n)) {
        dst.copy_from_slice(src);
    }
    h.set_cksum();
    h
}

/// The release as `.tar.gz` bytes, with `hostile` additions.
pub fn release(hostile: &[Hostile]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    let mut append = |h: &tar::Header, data: &[u8]| {
        let _ = b.append(h, data);
    };
    for dir in [
        "wordpress/",
        "wordpress/wp-includes/",
        "wordpress/wp-admin/",
        "wordpress/wp-admin/includes/",
        "wordpress/wp-content/",
    ] {
        append(&header(dir, tar::EntryType::Directory, 0, 0o755), &[]);
    }
    for (path, content) in files() {
        if hostile.contains(&Hostile::MissingFile) && path == "wordpress/wp-load.php" {
            continue;
        }
        append(
            &header(path, tar::EntryType::Regular, content.len() as u64, 0o644),
            content.as_bytes(),
        );
    }
    for h in hostile {
        match h {
            Hostile::Traversal => {
                append(
                    &header(
                        "wordpress/../../escape.php",
                        tar::EntryType::Regular,
                        2,
                        0o644,
                    ),
                    b"x\n",
                );
            }
            Hostile::Absolute => {
                append(
                    &header("/etc/oxpanel-absolute", tar::EntryType::Regular, 2, 0o644),
                    b"x\n",
                );
            }
            Hostile::SymlinkOut => {
                let mut hd = header("wordpress/out", tar::EntryType::Symlink, 0, 0o777);
                let _ = hd.set_link_name("/etc");
                hd.set_cksum();
                append(&hd, &[]);
            }
            Hostile::HardLinkOut => {
                let mut hd = header("wordpress/hard", tar::EntryType::Link, 0, 0o644);
                let _ = hd.set_link_name("/etc/passwd");
                hd.set_cksum();
                append(&hd, &[]);
            }
            Hostile::SecondTop => {
                append(&header("other/", tar::EntryType::Directory, 0, 0o755), &[]);
            }
            Hostile::OwnConfig => {
                append(
                    &header("wordpress/wp-config.php", tar::EntryType::Regular, 6, 0o644),
                    b"<?php\n",
                );
            }
            Hostile::MissingFile => {}
        }
    }
    let gz = b
        .into_inner()
        .unwrap_or_else(|_| flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
    gz.finish().unwrap_or_default()
}

/// Lower-case hexadecimal SHA-1.
pub fn sha1_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    hex(&h.finalize())
}

/// Lower-case hexadecimal of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Write the release and its `.sha1` next to it (for a `file://` source).
pub fn write_to(path: &std::path::Path, hostile: &[Hostile]) -> std::io::Result<String> {
    let data = release(hostile);
    let sum = sha1_hex(&data);
    std::fs::write(path, &data)?;
    let mut f = std::fs::File::create(format!("{}.sha1", path.display()))?;
    f.write_all(sum.as_bytes())?;
    Ok(sum)
}
