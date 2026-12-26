//! Whose server a program is, and what it says of itself.

use kmipkit::protocol::operations::ServerInformation;

use crate::BuiltIn;

/// The core of every program, with its licence and where its source is. A
/// vendor cannot take it away: the AGPL keeps the legal notices of a work.
const CORE: &str = concat!(
    "KMIPKit-Server ",
    env!("CARGO_PKG_VERSION"),
    " (AGPL-3.0-only). Its source: ",
    env!("CARGO_PKG_REPOSITORY")
);

/// A server under a name of its own: what the `main` of a vendor gives to
/// [`main`](crate::main).
///
/// `--version` says it, and so do the first lines of each start, `status`,
/// and *Query* to a client. All of them say the version of KMIPKit-Server
/// under it too, and all but `status` its licence and where its source is.
pub struct Product {
    /// Who makes it: the *Vendor Identification* of *Query*.
    pub vendor: &'static str,
    /// What it is called: the *Product Name* of *Query*.
    pub name: &'static str,
    /// Its version: the *Server Version* of *Query*.
    pub version: &'static str,
    /// Where the source of this program is, the plugin compiled in too. The
    /// AGPL, in its section 13, asks to offer it to whoever uses the server
    /// over a network. `None` is for who has a commercial licence.
    pub source: Option<&'static str>,
    /// Whether it says at each start what KMIPKit-Server is not fit for and
    /// what it does not cover. Who makes a product may say it elsewhere. A lab
    /// says that it is one all the same.
    pub notice: bool,
    /// The plugins compiled in: `plugin.name`, in the configuration file, says
    /// which one a server uses. That of a vendor has its own, and no other.
    pub plugins: &'static [BuiltIn],
}

impl Product {
    /// What it is, and what it is built on.
    pub(crate) fn about(&self) -> [String; 2] {
        let source = self.source.map(|source| format!(". Its source: {source}"));
        let source = source.unwrap_or_default();
        [
            format!("{} {}, of {}{source}", self.name, self.version, self.vendor),
            format!("It is built on {CORE}"),
        ]
    }

    /// The line of `status`.
    pub(crate) fn status(&self) -> String {
        let core = env!("CARGO_PKG_VERSION");
        let (name, version) = (self.name, self.version);
        format!("server: {name} {version}, on KMIPKit-Server {core}\n")
    }

    /// What *Query* answers.
    pub(crate) fn information(&self) -> ServerInformation {
        ServerInformation {
            product_name: Some(self.name.to_owned()),
            server_version: Some(self.version.to_owned()),
            // The one text of the standard for how it was built. Whoever
            // uses the server reads here where the source is.
            build_level: Some(self.about().join(". ")),
            ..ServerInformation::default()
        }
    }
}
