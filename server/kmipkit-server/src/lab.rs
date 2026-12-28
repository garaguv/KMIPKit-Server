//! What `kmipkit-server lab` makes, so that a person can try the server
//! with nothing but a PostgreSQL: test certificates and a test master key,
//! in a folder of their own. `docs/installation.md` has the guide.
//!
//! None of it may be taken for the real thing. Every name says `test`, the
//! files' and the certificates' own; the key of the authority is written
//! nowhere, so nothing else is ever signed with it; the certificates end
//! in a few weeks.

use std::fs::{DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use kmipkit_server_core::door::certificates::{Identity, is_valid_in};
use openssl::pkcs12::Pkcs12;
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use openssl::stack::Stack;
use openssl::x509::X509;

/// What the lab says each time it starts, after what every server says.
pub const NOTICE: &str = "THIS IS A LAB. Its certificates and its master key are TEST ONES, made by \
                          this program: whoever can read its folder has every key of this server. \
                          NEVER GIVE IT A REAL KEY.";

/// Where the lab listens unless its file says where: on this machine, and
/// for nobody else.
pub const ADDRESS: &str = "127.0.0.1:5696";

/// Where its web console is, in a program that has one, unless its file says
/// where.
pub const CONSOLE: &str = "127.0.0.1:9443";

/// The user of [`ADMINISTRATOR`] that is for the console. Its password is made
/// with the lab, unlike the other.
pub const OPERATOR: &str = "operator";

/// The clients of the lab. Several, to see that one does not see the
/// objects of another; and because the OASIS cases of each version of KMIP
/// want a server with no other's objects (`cargo xtask conformance`).
pub const CLIENTS: [&str; 5] = [
    "client-1",
    "client-2",
    "client-3",
    "client-4",
    ADMINISTRATOR,
];

/// The client of the lab that is asked for a password and may make users, and
/// its one user: those of the OASIS cases (BL-M-15-30). Everybody knows the
/// password, which is why no other server has it unless its file does.
pub const ADMINISTRATOR: &str = "administrator";
pub const PASSWORD: &str = "password";

/// For how many days the certificates are valid.
const DAYS: i64 = 60;

/// The folder of a lab, with everything made.
pub struct Lab(PathBuf);

impl Lab {
    /// Makes in `folder` what is not there yet. Certificates that end
    /// today are made again, all of them. A master key is never made
    /// again: the catalogue of the lab opens with that one alone.
    pub fn make(folder: &Path) -> Result<Lab, String> {
        let wrong = |error: std::io::Error| format!("{}: {error}", folder.display());
        let mut owner_only = DirBuilder::new();
        owner_only.recursive(true).mode(0o700);
        owner_only.create(folder.join("clients")).map_err(wrong)?;
        let lab = Lab(folder.canonicalize().map_err(wrong)?);
        if !lab.master_key().try_exists().map_err(wrong)? {
            kmipkit_plugin_software::create_master_key_file(&lab.master_key()).map_err(wrong)?;
        }
        // Written the last: with it, the rest is there, but for a client that a
        // lab made by an older version does not have.
        let every_client = CLIENTS.iter().all(|name| lab.client(name).exists());
        let made = match std::fs::read(lab.authority()) {
            Ok(pem) => every_client && is_valid_in(&pem, 1).unwrap_or(false),
            Err(_) => false,
        };
        if !made {
            lab.make_certificates().map_err(wrong)?;
        }
        Ok(lab)
    }

    fn make_certificates(&self) -> std::io::Result<()> {
        let days = (-1, DAYS);
        let authority = Identity::authority("TEST authority of a KMIPKit-Server lab", days)?;
        let issue =
            |name: &str| authority.issue(&format!("TEST {name} of a KMIPKit-Server lab"), days);
        issue("server")?.write(&self.0, "test-server")?;
        for client in CLIENTS {
            issue(client)?.write(&self.0.join("clients"), &format!("test-{client}"))?;
        }
        std::fs::write(self.authority(), authority.certificate_pem()?)
    }

    /// The certificate of the server.
    pub fn certificate(&self) -> PathBuf {
        self.0.join("test-server.pem")
    }

    /// Its private key.
    pub fn key(&self) -> PathBuf {
        self.0.join("test-server.key")
    }

    /// The master key of the software plugin.
    pub fn master_key(&self) -> PathBuf {
        self.0.join("test-master.key")
    }

    /// The authority that signed every certificate. It is among the files
    /// of the clients, which are all a client needs.
    pub fn authority(&self) -> PathBuf {
        self.0.join("clients/test-ca.pem")
    }

    /// What a browser needs for the console: the certificate and the key of
    /// [`ADMINISTRATOR`] in PKCS#12, with the password of [`OPERATOR`]. Made
    /// if it is not there, or is of certificates that were made again.
    pub fn for_a_browser(&self) -> Result<String, String> {
        let (archive, password) = (self.archive(), self.password_file());
        let wrong = |file: &Path, why: String| format!("{}: {why}", file.display());
        let made = |file: &Path| file.metadata().and_then(|file| file.modified());
        let is_new = |file: &Path| {
            made(file).is_ok_and(|at| made(&self.authority()).is_ok_and(|ca| at >= ca))
        };
        if !is_new(&archive) || !is_new(&password) {
            let mut secret = [0; 16];
            rand_bytes(&mut secret).map_err(|error| wrong(&password, error.to_string()))?;
            let secret: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
            let packed = self.packed(&secret).map_err(|why| wrong(&archive, why))?;
            for (file, bytes) in [(&password, secret.as_bytes()), (&archive, &*packed)] {
                owner_only(file, bytes).map_err(|error| wrong(file, error.to_string()))?;
            }
        }
        let read = std::fs::read_to_string(&password);
        read.map_err(|error| wrong(&password, error.to_string()))
    }

    fn packed(&self, password: &str) -> Result<Vec<u8>, String> {
        let read = |file: &Path| std::fs::read(file).map_err(|error| error.to_string());
        let certificate = self.client(ADMINISTRATOR);
        let key = kmipkit::Secret::new(read(&certificate.with_extension("key"))?);
        let made = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
            let mut authority = Stack::new()?;
            authority.push(X509::from_pem(
                &std::fs::read(self.authority()).unwrap_or_default(),
            )?)?;
            Pkcs12::builder()
                .name("TEST administrator of a KMIPKit-Server lab")
                .pkey(&*PKey::private_key_from_pem(&key)?)
                .cert(&*X509::from_pem(
                    &std::fs::read(&certificate).unwrap_or_default(),
                )?)
                .ca(authority)
                .build2(password)?
                .to_der()
        };
        made().map_err(|error| error.to_string())
    }

    /// The certificate a browser imports.
    fn archive(&self) -> PathBuf {
        self.0.join("clients/test-administrator.p12")
    }

    fn password_file(&self) -> PathBuf {
        self.0.join("clients/test-console-password")
    }

    /// What the lab says of its console.
    pub fn how_to_open_the_console(&self) -> String {
        format!(
            "To open the console of this lab, a browser imports {} and trusts {}. The password of \
             the first is in {}, and is also that of the user {OPERATOR:?}, who signs in.",
            self.archive().display(),
            self.authority().display(),
            self.password_file().display()
        )
    }

    /// The certificate of a client.
    pub fn client(&self, name: &str) -> PathBuf {
        self.0.join(format!("clients/test-{name}.pem"))
    }
}

/// Writes a file for its owner alone, in the place of the one that was there.
fn owner_only(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut options = OpenOptions::new();
    let made = options.write(true).create_new(true).mode(0o600).open(file);
    made?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificates_that_end_are_made_again_and_the_master_key_is_not() {
        let folder = std::env::temp_dir().join(format!("kmipkit-lab-{}", std::process::id()));
        let read = |file: PathBuf| std::fs::read(file).unwrap();
        let lab = Lab::make(&folder).unwrap();
        let (client, master) = (read(lab.client("client-1")), read(lab.master_key()));

        // Nothing to do: nothing is touched.
        let lab = Lab::make(&folder).unwrap();
        assert_eq!(read(lab.client("client-1")), client);

        // A lab with a client less.
        std::fs::remove_file(lab.client(ADMINISTRATOR)).unwrap();
        let lab = Lab::make(&folder).unwrap();
        assert!(lab.client(ADMINISTRATOR).exists());

        // An authority that ended, and one that is cut short.
        let ended = Identity::authority("TEST", (-3, -2)).unwrap();
        for authority in [ended.certificate_pem().unwrap(), b"-----BEGIN".to_vec()] {
            let before = read(lab.client("client-1"));
            std::fs::write(lab.authority(), authority).unwrap();
            let lab = Lab::make(&folder).unwrap();
            assert_ne!(read(lab.client("client-1")), before);
            assert!(is_valid_in(&read(lab.authority()), 30).unwrap());
        }
        assert_eq!(read(lab.master_key()), master);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
