//! The stylesheet, script, fonts and images the pages use, built into the
//! program. Each is served at /assets/<name> and linked with its content hash
//! in the query, so browsers may cache it for a year: a new build changes the
//! link. The stylesheet links the fonts by names that include their version,
//! and noVNC's modules import each other by paths under a folder named for
//! its version.

use data_encoding::BASE64;
use sha2::{Digest, Sha256, Sha384};

/// One embedded file.
pub struct Asset {
    pub name: &'static str,
    pub content_type: &'static str,
    pub bytes: &'static [u8],
    /// The first 12 hex digits of the SHA-256 of `bytes`.
    pub hash: String,
    /// The SHA-384 of `bytes` as a page's integrity attribute takes it:
    /// `sha384-` and the digest in base64.
    pub integrity: String,
}

/// A link to an embedded file, with what a script or stylesheet tag checks
/// it against.
pub struct Linked {
    pub url: String,
    pub integrity: String,
}

/// Every embedded file.
pub struct Assets {
    files: Vec<Asset>,
    /// The VNC page's import map, as the page includes it.
    import_map: String,
    /// The import map's SHA-256 as a Content-Security-Policy source.
    import_map_source: String,
}

/// The folder noVNC's files are served under, below /assets/.
const NOVNC_DIR: &str = "novnc-1.7.0/";

/// The name the VNC page's script imports noVNC's RFB client by, which the
/// import map points at the served module.
pub const NOVNC_ENTRY: &str = "novnc";

const FILES: [(&str, &str, &[u8]); 22] = [
    (
        "app.css",
        "text/css; charset=utf-8",
        include_bytes!("../assets/app.css"),
    ),
    (
        "app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/app.js"),
    ),
    (
        "host-sign-in.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/host-sign-in.js"),
    ),
    (
        "terminal.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/terminal.js"),
    ),
    (
        "files.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/files.js"),
    ),
    (
        "vnc.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/vnc.js"),
    ),
    (
        "rdp.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/rdp.js"),
    ),
    (
        "api-explorer.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/api-explorer.js"),
    ),
    (
        "logo.svg",
        "image/svg+xml",
        include_bytes!("../assets/logo.svg"),
    ),
    (
        "logo-outline.svg",
        "image/svg+xml",
        include_bytes!("../assets/logo-outline.svg"),
    ),
    // Geist and Geist Mono (SIL Open Font License 1.1), the variable fonts of
    // release 1.9.2 as published, every weight in one file each.
    (
        "geist-1.9.2.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/geist-1.9.2.woff2"),
    ),
    (
        "geist-mono-1.9.2.woff2",
        "font/woff2",
        include_bytes!("../assets/fonts/geist-mono-1.9.2.woff2"),
    ),
    // xterm.js 6.0.0 and its fit addon 0.11.0 (MIT), as their npm tarballs
    // publish them: @xterm/xterm's lib/xterm.js and css/xterm.css, and
    // @xterm/addon-fit's lib/addon-fit.js, each with its license, which the
    // scripts themselves do not include.
    (
        "xterm-6.0.0.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/vendor/xterm-6.0.0/xterm.js"),
    ),
    (
        "xterm-6.0.0.css",
        "text/css; charset=utf-8",
        include_bytes!("../assets/vendor/xterm-6.0.0/xterm.css"),
    ),
    (
        "xterm-6.0.0-LICENSE.txt",
        "text/plain; charset=utf-8",
        include_bytes!("../assets/vendor/xterm-6.0.0/LICENSE"),
    ),
    (
        "addon-fit-0.11.0.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/vendor/addon-fit-0.11.0/addon-fit.js"),
    ),
    (
        "addon-fit-0.11.0-LICENSE.txt",
        "text/plain; charset=utf-8",
        include_bytes!("../assets/vendor/addon-fit-0.11.0/LICENSE"),
    ),
    // Swagger UI 5.36.0 (Apache-2.0), as swagger-ui-dist's npm tarball
    // publishes it: swagger-ui-bundle.js and swagger-ui.css, with the
    // package's license and notice, and the licenses of what the bundle
    // includes.
    (
        "swagger-ui-5.36.0.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/vendor/swagger-ui-5.36.0/swagger-ui-bundle.js"),
    ),
    (
        "swagger-ui-5.36.0.css",
        "text/css; charset=utf-8",
        include_bytes!("../assets/vendor/swagger-ui-5.36.0/swagger-ui.css"),
    ),
    (
        "swagger-ui-5.36.0-LICENSE.txt",
        "text/plain; charset=utf-8",
        include_bytes!("../assets/vendor/swagger-ui-5.36.0/LICENSE"),
    ),
    (
        "swagger-ui-5.36.0-NOTICE.txt",
        "text/plain; charset=utf-8",
        include_bytes!("../assets/vendor/swagger-ui-5.36.0/NOTICE"),
    ),
    (
        "swagger-ui-5.36.0-bundle-LICENSE.txt",
        "text/plain; charset=utf-8",
        include_bytes!("../assets/vendor/swagger-ui-5.36.0/swagger-ui-bundle.js.LICENSE.txt"),
    ),
];

macro_rules! flags {
    ($($code:literal),* $(,)?) => {
        &[$((
            concat!("flag-", $code, ".svg"),
            include_bytes!(concat!("../assets/flags/", $code, ".svg")) as &[u8],
        )),*]
    };
}

macro_rules! novnc {
    ($($path:literal),* $(,)?) => {
        &[$((
            concat!("novnc-1.7.0/", $path),
            include_bytes!(concat!("../assets/vendor/novnc-1.7.0/", $path)) as &[u8],
        )),*]
    };
}

/// The name the RDP page's script imports ocpanel's RDP client by, and the
/// client's WebAssembly, which the page fetches with its integrity.
pub const REMOTEAPP_ENTRY: &str = "remoteapp";
pub const REMOTEAPP_WASM: &str = "remoteapp/remoteapp_bg.wasm";

/// The name the RDP page's script imports noVNC's table of PS/2 scan codes
/// by, keyed by `KeyboardEvent.code`, which the RDP client's keys are sent as.
pub const SCANCODES_ENTRY: &str = "xt-scancodes";

/// The RDP client's ES module, as the import map names its file.
const REMOTEAPP_MODULE: &str = "remoteapp/remoteapp.js";

/// The user portal's RDP client, which build.rs builds from remoteapp/ for
/// the browser: wasm-bindgen's ES module and the WebAssembly it loads.
const REMOTEAPP: &[(&str, &[u8])] = &[
    (
        REMOTEAPP_MODULE,
        include_bytes!(concat!(env!("OUT_DIR"), "/remoteapp/remoteapp.js")),
    ),
    (
        REMOTEAPP_WASM,
        include_bytes!(concat!(env!("OUT_DIR"), "/remoteapp/remoteapp_bg.wasm")),
    ),
];

/// noVNC 1.7.0 (MPL-2.0, its pako files MIT), as its npm tarball publishes
/// it: every module its RFB client imports, at its path in the package, and
/// the license files.
const NOVNC: &[(&str, &[u8])] = novnc![
    "AUTHORS",
    "LICENSE.txt",
    "docs/LICENSE.MPL-2.0",
    "core/base64.js",
    "core/crypto/aes.js",
    "core/crypto/bigint.js",
    "core/crypto/crypto.js",
    "core/crypto/des.js",
    "core/crypto/dh.js",
    "core/crypto/md5.js",
    "core/crypto/rsa.js",
    "core/decoders/copyrect.js",
    "core/decoders/h264.js",
    "core/decoders/hextile.js",
    "core/decoders/jpeg.js",
    "core/decoders/raw.js",
    "core/decoders/rre.js",
    "core/decoders/tight.js",
    "core/decoders/tightpng.js",
    "core/decoders/zlib.js",
    "core/decoders/zrle.js",
    "core/deflator.js",
    "core/display.js",
    "core/encodings.js",
    "core/inflator.js",
    "core/input/domkeytable.js",
    "core/input/fixedkeys.js",
    "core/input/gesturehandler.js",
    "core/input/keyboard.js",
    "core/input/keysym.js",
    "core/input/keysymdef.js",
    "core/input/util.js",
    "core/input/vkeys.js",
    "core/input/xtscancodes.js",
    "core/ra2.js",
    "core/rfb.js",
    "core/util/browser.js",
    "core/util/cursor.js",
    "core/util/element.js",
    "core/util/events.js",
    "core/util/eventtarget.js",
    "core/util/int.js",
    "core/util/logging.js",
    "core/util/strings.js",
    "core/websock.js",
    "vendor/pako/LICENSE",
    "vendor/pako/lib/utils/common.js",
    "vendor/pako/lib/zlib/adler32.js",
    "vendor/pako/lib/zlib/crc32.js",
    "vendor/pako/lib/zlib/deflate.js",
    "vendor/pako/lib/zlib/inffast.js",
    "vendor/pako/lib/zlib/inflate.js",
    "vendor/pako/lib/zlib/inftrees.js",
    "vendor/pako/lib/zlib/messages.js",
    "vendor/pako/lib/zlib/trees.js",
    "vendor/pako/lib/zlib/zstream.js",
];

/// Country flags (flag-icons, MIT license), as flag-<code>.svg with the
/// lower-case ISO 3166 code; flag-xx.svg stands for an unknown country.
const FLAGS: &[(&str, &[u8])] = flags![
    "ad", "ae", "af", "ag", "ai", "al", "am", "ao", "aq", "ar", "as", "at", "au", "aw", "ax", "az",
    "ba", "bb", "bd", "be", "bf", "bg", "bh", "bi", "bj", "bl", "bm", "bn", "bo", "bq", "br", "bs",
    "bt", "bv", "bw", "by", "bz", "ca", "cc", "cd", "cf", "cg", "ch", "ci", "ck", "cl", "cm", "cn",
    "co", "cp", "cr", "cu", "cv", "cw", "cx", "cy", "cz", "de", "dg", "dj", "dk", "dm", "do", "dz",
    "ec", "ee", "eg", "eh", "er", "es", "et", "eu", "fi", "fj", "fk", "fm", "fo", "fr", "ga", "gb",
    "gd", "ge", "gf", "gg", "gh", "gi", "gl", "gm", "gn", "gp", "gq", "gr", "gs", "gt", "gu", "gw",
    "gy", "hk", "hm", "hn", "hr", "ht", "hu", "ic", "id", "ie", "il", "im", "in", "io", "iq", "ir",
    "is", "it", "je", "jm", "jo", "jp", "ke", "kg", "kh", "ki", "km", "kn", "kp", "kr", "kw", "ky",
    "kz", "la", "lb", "lc", "li", "lk", "lr", "ls", "lt", "lu", "lv", "ly", "ma", "mc", "md", "me",
    "mf", "mg", "mh", "mk", "ml", "mm", "mn", "mo", "mp", "mq", "mr", "ms", "mt", "mu", "mv", "mw",
    "mx", "my", "mz", "na", "nc", "ne", "nf", "ng", "ni", "nl", "no", "np", "nr", "nu", "nz", "om",
    "pa", "pc", "pe", "pf", "pg", "ph", "pk", "pl", "pm", "pn", "pr", "ps", "pt", "pw", "py", "qa",
    "re", "ro", "rs", "ru", "rw", "sa", "sb", "sc", "sd", "se", "sg", "sh", "si", "sj", "sk", "sl",
    "sm", "sn", "so", "sr", "ss", "st", "sv", "sx", "sy", "sz", "tc", "td", "tf", "tg", "th", "tj",
    "tk", "tl", "tm", "tn", "to", "tr", "tt", "tv", "tw", "tz", "ua", "ug", "um", "un", "us", "uy",
    "uz", "va", "vc", "ve", "vg", "vi", "vn", "vu", "wf", "ws", "xk", "xx", "ye", "yt", "za", "zm",
    "zw",
];

impl Assets {
    pub fn new() -> Assets {
        let flags = FLAGS
            .iter()
            .map(|&(name, bytes)| (name, "image/svg+xml", bytes));
        let novnc = NOVNC.iter().map(|&(name, bytes)| {
            let content_type = match name.ends_with(".js") {
                true => "text/javascript; charset=utf-8",
                false => "text/plain; charset=utf-8",
            };
            (name, content_type, bytes)
        });
        let remoteapp = REMOTEAPP.iter().map(|&(name, bytes)| {
            let content_type = match name.ends_with(".wasm") {
                true => "application/wasm",
                false => "text/javascript; charset=utf-8",
            };
            (name, content_type, bytes)
        });
        let files: Vec<Asset> = FILES
            .iter()
            .copied()
            .chain(novnc)
            .chain(remoteapp)
            .chain(flags)
            .map(|(name, content_type, bytes)| Asset {
                name,
                content_type,
                bytes,
                hash: Sha256::digest(bytes)
                    .iter()
                    .take(6)
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                integrity: format!("sha384-{}", BASE64.encode(&Sha384::digest(bytes))),
            })
            .collect();
        let import_map = module_import_map(&files);
        let import_map_source = format!(
            "'sha256-{}'",
            BASE64.encode(&Sha256::digest(import_map.as_bytes()))
        );
        Assets {
            files,
            import_map,
            import_map_source,
        }
    }

    /// The VNC and RDP pages' import map: noVNC's RFB client, the RDP client
    /// and noVNC's scan code table under their names, and the integrity of
    /// every module they load.
    pub fn import_map(&self) -> &str {
        &self.import_map
    }

    /// The import map's SHA-256 as a script-src source, which admits that
    /// map and no other inline script.
    pub fn import_map_source(&self) -> &str {
        &self.import_map_source
    }

    /// The embedded file with this name.
    pub fn get(&self, name: &str) -> Option<&Asset> {
        self.files.iter().find(|asset| asset.name == name)
    }

    /// The link to an embedded file, with its hash; a name that is not
    /// embedded links to itself, and the request for it gets 404.
    pub fn url(&self, name: &str) -> String {
        match self.get(name) {
            Some(asset) => format!("/assets/{}?v={}", asset.name, asset.hash),
            None => format!("/assets/{name}"),
        }
    }

    /// The link to an embedded script or stylesheet with its integrity; a
    /// name that is not embedded gets a link that returns 404 and an empty
    /// integrity, which checks nothing.
    pub fn linked(&self, name: &str) -> Linked {
        Linked {
            url: self.url(name),
            integrity: match self.get(name) {
                Some(asset) => asset.integrity.clone(),
                None => String::new(),
            },
        }
    }

    /// The link to the flag of the country with this ISO code, in either
    /// case; a code without a flag links the flag of an unknown country.
    pub fn flag(&self, code: &str) -> String {
        let name = format!("flag-{}.svg", code.to_ascii_lowercase());
        match self.get(&name) {
            Some(flag) => format!("/assets/{}?v={}", flag.name, flag.hash),
            None => self.url("flag-xx.svg"),
        }
    }
}

/// The import map of the modules among `files` that the VNC and RDP pages
/// load, as JSON with every `<` escaped, so that it cannot end the script
/// element that contains it.
fn module_import_map(files: &[Asset]) -> String {
    use serde_json::{Map, Value};
    let mapped = |name: &str| {
        (name.starts_with(NOVNC_DIR) && name.ends_with(".js")) || name == REMOTEAPP_MODULE
    };
    let integrity: Map<String, Value> = files
        .iter()
        .filter(|asset| mapped(asset.name))
        .map(|asset| {
            (
                format!("/assets/{}", asset.name),
                Value::String(asset.integrity.clone()),
            )
        })
        .collect();
    let mut imports = Map::new();
    imports.insert(
        NOVNC_ENTRY.to_owned(),
        Value::String(format!("/assets/{NOVNC_DIR}core/rfb.js")),
    );
    imports.insert(
        REMOTEAPP_ENTRY.to_owned(),
        Value::String(format!("/assets/{REMOTEAPP_MODULE}")),
    );
    imports.insert(
        SCANCODES_ENTRY.to_owned(),
        Value::String(format!("/assets/{NOVNC_DIR}core/input/xtscancodes.js")),
    );
    let mut map = Map::new();
    map.insert("imports".to_owned(), Value::Object(imports));
    map.insert("integrity".to_owned(), Value::Object(integrity));
    Value::Object(map).to_string().replace('<', "\\u003c")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_include_the_content_hash() {
        let assets = Assets::new();
        let link = assets.url("app.css");
        let hash = &assets.get("app.css").unwrap().hash;
        assert_eq!(hash.len(), 12);
        assert_eq!(link, format!("/assets/app.css?v={hash}"));
        assert!(assets.get("missing.css").is_none());
    }

    #[test]
    fn vendored_scripts_are_the_published_bytes_and_linked_with_their_integrity() {
        let assets = Assets::new();
        for (name, integrity) in [
            (
                "xterm-6.0.0.js",
                "sha384-f/1U6Z9wM4D71a5eRXEZnyOTMOvjqxr2XLwh+Go1OvIl3L3tOcvUrzudnhbECwl4",
            ),
            (
                "xterm-6.0.0.css",
                "sha384-n2n7twoohnW+d3myBKaUgl7DSiwidw6MkQy9oesGzkPpMjejKRR3XlnD+5yCdtBD",
            ),
            (
                "addon-fit-0.11.0.js",
                "sha384-txoiwu4RR2GD3qySbaj+BbzibkLbSJRcfqGYMu6z1EqHil4A2dyBiBW5dlacG6OR",
            ),
            (
                "swagger-ui-5.36.0.js",
                "sha384-fUpRgC19yPykTqzdrUbdAg8NTiu16NEKf9U12J+IJWCg8/1mEI8f2+PEIz60Wyd+",
            ),
            (
                "swagger-ui-5.36.0.css",
                "sha384-z/AtSaOHGn5MJ5auAHXUypohywlIWLBZo1jeGmhdpVIbCnFhxAH92cwdV41oyINc",
            ),
        ] {
            let linked = assets.linked(name);
            assert_eq!(linked.integrity, integrity, "{name}");
            assert!(
                linked.url.starts_with(&format!("/assets/{name}?v=")),
                "{name}"
            );
        }
        for license in ["xterm-6.0.0-LICENSE.txt", "addon-fit-0.11.0-LICENSE.txt"] {
            let text = String::from_utf8_lossy(assets.get(license).unwrap().bytes).into_owned();
            assert!(text.contains("Permission is hereby granted"), "{license}");
        }
        for (file, words) in [
            ("swagger-ui-5.36.0-LICENSE.txt", "Apache License"),
            ("swagger-ui-5.36.0-NOTICE.txt", "SmartBear Software"),
        ] {
            let text = String::from_utf8_lossy(assets.get(file).unwrap().bytes).into_owned();
            assert!(text.contains(words), "{file}");
        }
        let missing = assets.linked("missing.js");
        assert_eq!(missing.url, "/assets/missing.js");
        assert!(missing.integrity.is_empty());
    }

    /// The relative paths a module names in its imports and re-exports: each
    /// quoted path after `from` or a bare `import` that starts with `./` or
    /// `../`.
    fn relative_imports(text: &str) -> Vec<&str> {
        let mut found = Vec::new();
        for keyword in ["from", "import"] {
            let mut rest = text;
            while let Some(at) = rest.find(keyword) {
                rest = &rest[at + keyword.len()..];
                let after = rest.trim_start();
                let Some(quote) = after
                    .chars()
                    .next()
                    .filter(|first| *first == '"' || *first == '\'')
                else {
                    continue;
                };
                let body = &after[1..];
                let Some(end) = body.find(quote) else {
                    continue;
                };
                let path = &body[..end];
                if path.starts_with("./") || path.starts_with("../") {
                    found.push(path);
                }
            }
        }
        found
    }

    /// `path` from the folder of the module `module`, as an asset's name.
    fn resolve(module: &str, path: &str) -> String {
        let mut parts: Vec<&str> = module.split('/').collect();
        parts.pop();
        for part in path.split('/') {
            match part {
                "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        parts.join("/")
    }

    #[test]
    fn novnc_is_the_published_bytes_and_every_module_it_imports_is_embedded() {
        let assets = Assets::new();
        for (name, integrity) in [
            (
                "novnc-1.7.0/core/rfb.js",
                "sha384-V7gKNqsm1e9rl3OTz4WzglGogw8s16KnfgmTeSQM9VprnC7hGdee5gsLxgaL1iux",
            ),
            (
                "novnc-1.7.0/core/crypto/des.js",
                "sha384-iqinAFM4a4xnH5nHbAJgoKCkXnOxr/gfwvv2/MtNHjb2dNkWawPkyGuYxlpErP3c",
            ),
            (
                "novnc-1.7.0/vendor/pako/lib/zlib/inflate.js",
                "sha384-b4OC1pwVOJUIvyWLN3qIXpKj5kVZs1lQvquQ35OAO7yqJfLetZlDShnsbKcbaSSk",
            ),
        ] {
            assert_eq!(assets.get(name).unwrap().integrity, integrity, "{name}");
        }
        let modules: Vec<&Asset> = assets
            .files
            .iter()
            .filter(|asset| asset.name.starts_with(NOVNC_DIR) && asset.name.ends_with(".js"))
            .collect();
        assert_eq!(modules.len(), 52);
        for module in &modules {
            assert_eq!(module.content_type, "text/javascript; charset=utf-8");
            let text = String::from_utf8_lossy(module.bytes);
            for path in relative_imports(&text) {
                let name = resolve(module.name, path);
                assert!(
                    assets.get(&name).is_some(),
                    "{} imports {path}, which is not embedded",
                    module.name
                );
            }
        }
        let map: serde_json::Value = serde_json::from_str(assets.import_map()).unwrap();
        assert_eq!(
            map["imports"][NOVNC_ENTRY],
            "/assets/novnc-1.7.0/core/rfb.js"
        );
        let integrity = map["integrity"].as_object().unwrap();
        assert_eq!(integrity.len(), modules.len() + 1);
        assert_eq!(map["imports"].as_object().unwrap().len(), 3);
        let remoteapp = assets.get(REMOTEAPP_MODULE).unwrap();
        assert_eq!(
            map["imports"][REMOTEAPP_ENTRY],
            format!("/assets/{REMOTEAPP_MODULE}")
        );
        assert_eq!(
            integrity[&format!("/assets/{REMOTEAPP_MODULE}")],
            remoteapp.integrity.as_str()
        );
        assert_eq!(
            assets.get(REMOTEAPP_WASM).unwrap().content_type,
            "application/wasm"
        );
        let scancodes = map["imports"][SCANCODES_ENTRY].as_str().unwrap();
        assert!(
            assets
                .get(scancodes.trim_start_matches("/assets/"))
                .is_some(),
            "{scancodes}"
        );
        for module in &modules {
            assert_eq!(
                integrity[&format!("/assets/{}", module.name)],
                module.integrity.as_str()
            );
        }
        assert!(!assets.import_map().contains('<'));
        assert_eq!(
            assets.import_map_source(),
            format!(
                "'sha256-{}'",
                BASE64.encode(&Sha256::digest(assets.import_map().as_bytes()))
            )
        );
        for license in [
            "novnc-1.7.0/AUTHORS",
            "novnc-1.7.0/LICENSE.txt",
            "novnc-1.7.0/docs/LICENSE.MPL-2.0",
            "novnc-1.7.0/vendor/pako/LICENSE",
        ] {
            assert_eq!(
                assets.get(license).unwrap().content_type,
                "text/plain; charset=utf-8",
                "{license}"
            );
        }
        let mpl = assets.get("novnc-1.7.0/docs/LICENSE.MPL-2.0").unwrap();
        assert!(
            String::from_utf8_lossy(mpl.bytes).starts_with("Mozilla Public License Version 2.0")
        );
    }

    #[test]
    fn every_file_the_stylesheet_links_is_embedded() {
        let assets = Assets::new();
        let css = String::from_utf8_lossy(assets.get("app.css").unwrap().bytes).into_owned();
        let linked: Vec<&str> = css
            .split("url(\"/assets/")
            .skip(1)
            .map(|rest| &rest[..rest.find('"').unwrap()])
            .collect();
        assert_eq!(linked, ["geist-1.9.2.woff2", "geist-mono-1.9.2.woff2"]);
        for name in linked {
            assert_eq!(assets.get(name).unwrap().content_type, "font/woff2");
        }
    }

    #[test]
    fn every_country_has_a_flag_and_an_unknown_code_the_blank_one() {
        let assets = Assets::new();
        assert!(assets.flag("CN").starts_with("/assets/flag-cn.svg?v="));
        assert_eq!(assets.flag("zz"), assets.url("flag-xx.svg"));
        assert_eq!(
            assets.get("flag-us.svg").unwrap().content_type,
            "image/svg+xml"
        );
    }
}
