//! The view each admin chose for the panel's Apps page, kept in a file of
//! its own in the data directory. It stays out of replication: each server
//! has its own.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::applook::View;
use crate::files;

/// The file's name in the data directory.
pub const FILE: &str = "admin-views.json";

/// The view the Apps page opens in for an admin who has not chosen one.
pub const FIRST: View = View::Details;

/// The view each admin chose, by admin name.
#[derive(Debug)]
pub struct AdminViews {
    path: PathBuf,
    chosen: BTreeMap<String, View>,
}

impl AdminViews {
    /// Reads the file at `path`; a missing file means no admin has chosen.
    pub fn open(path: &Path) -> Result<AdminViews, String> {
        let chosen = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(AdminViews {
            path: path.to_owned(),
            chosen,
        })
    }

    /// The view the Apps page opens in for `admin`.
    pub fn of(&self, admin: &str) -> View {
        match self.chosen.get(admin) {
            Some(view) => *view,
            None => FIRST,
        }
    }

    /// Keeps `view` as the one `admin` chose; whether it changed.
    pub fn choose(&mut self, admin: &str, view: View) -> Result<bool, String> {
        if self.chosen.get(admin) == Some(&view) {
            return Ok(false);
        }
        self.chosen.insert(admin.to_owned(), view);
        let text = serde_json::to_vec_pretty(&self.chosen)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        files::write_private(&self.path, &text)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn each_admin_keeps_the_view_they_chose_and_others_open_in_details() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut views = AdminViews::open(&path).unwrap();
        assert_eq!(views.of("alex"), View::Details);
        assert!(views.choose("alex", View::Icons).unwrap());
        assert!(!views.choose("alex", View::Icons).unwrap());
        let read = AdminViews::open(&path).unwrap();
        assert_eq!(read.of("alex"), View::Icons);
        assert_eq!(read.of("sam"), View::Details);
    }

    #[test]
    fn a_file_naming_no_view_the_page_has_is_refused() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        fs::write(&path, br#"{"alex":"tiles"}"#).unwrap();
        let error = AdminViews::open(&path).unwrap_err();
        assert!(error.contains(FILE), "{error}");
    }
}
