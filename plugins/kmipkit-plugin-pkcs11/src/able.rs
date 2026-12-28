//! What a token can do, as the token says it: its mechanisms, with their
//! sizes and what each is for. Nothing here is a list of what tokens do; it
//! is a list of what the plugin knows how to ask for.

use cryptoki::context::Pkcs11;
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::{MechanismInfo, MechanismType as M};
use cryptoki::slot::Slot;
use kmipkit_plugin::kmipkit::spec::{CryptographicAlgorithm as A, HashingAlgorithm as H};
use kmipkit_plugin::{BackendError, Call, KeyClass, KeySpec, Support};
use kmipkit_plugin_common::signature::CURVES;

use crate::failure::read;

/// The RSA keys the plugin makes, if the token does.
const RSA_MADE: [u32; 3] = [2048, 3072, 4096];
/// The RSA keys that are taken from outside: those that sign.
pub(crate) const RSA_TAKEN: std::ops::RangeInclusive<u32> = 2048..=8192;

/// The MACs KMIP has a name for and the plugin asks for, with the bytes of
/// each one's hash.
pub(crate) const MACS: [(A, M, u32); 4] = [
    (A::HmacSha224, M::SHA224_HMAC, 28),
    (A::HmacSha256, M::SHA256_HMAC, 32),
    (A::HmacSha384, M::SHA384_HMAC, 48),
    (A::HmacSha512, M::SHA512_HMAC, 64),
];
/// PSS joined to the hash of the data, for a token that has it no other way.
/// The crate has no name for that of SHA-224.
const PSS_OF_DATA: [(H, M); 3] = [
    (H::Sha256, M::SHA256_RSA_PKCS_PSS),
    (H::Sha384, M::SHA384_RSA_PKCS_PSS),
    (H::Sha512, M::SHA512_RSA_PKCS_PSS),
];
/// Every mechanism the plugin uses. The token is asked for each: the list
/// it gives comes through `cryptoki`, whose release 0.12.1 leaves out of it
/// the ones it cannot name, 3DES in CBC among them.
const USED: [M; 23] = [
    M::AES_KEY_GEN,
    M::AES_ECB,
    M::AES_CBC,
    M::AES_CBC_PAD,
    M::AES_GCM,
    M::DES3_KEY_GEN,
    M::DES3_ECB,
    M::DES3_CBC,
    M::DES3_CBC_PAD,
    M::GENERIC_SECRET_KEY_GEN,
    M::SHA224_HMAC,
    M::SHA256_HMAC,
    M::SHA384_HMAC,
    M::SHA512_HMAC,
    M::RSA_PKCS_KEY_PAIR_GEN,
    M::RSA_PKCS,
    M::RSA_PKCS_PSS,
    M::SHA256_RSA_PKCS_PSS,
    M::SHA384_RSA_PKCS_PSS,
    M::SHA512_RSA_PKCS_PSS,
    M::RSA_PKCS_OAEP,
    M::ECC_KEY_PAIR_GEN,
    M::ECDSA,
];
/// The longest key of a MAC, in bits.
const MOST_MAC_KEY: u32 = 4096;

/// The modes of a block cipher a token has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Modes {
    pub(crate) ecb: bool,
    pub(crate) cbc: bool,
    pub(crate) cbc_pad: bool,
    pub(crate) gcm: bool,
}

impl Modes {
    fn any(self) -> bool {
        self != Modes::default()
    }
}

/// What the token can do, of what the plugin knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Able {
    /// The sizes of AES keys, in bits, and the modes.
    pub(crate) aes: Vec<u32>,
    pub(crate) aes_modes: Modes,
    pub(crate) des3_modes: Modes,
    /// The token makes AES keys, and 3DES keys.
    makes_aes: bool,
    makes_des3: bool,
    makes_secrets: bool,
    /// The MACs it makes, and whether it verifies each.
    macs: Vec<(A, bool)>,
    /// The sizes of the RSA pairs it makes.
    rsa_made: Vec<u32>,
    pub(crate) rsa_pkcs1: bool,
    pub(crate) rsa_pss: bool,
    /// The hashes it signs data with in PSS, if it has no PSS of a digest.
    pub(crate) rsa_pss_of_data: Vec<H>,
    pub(crate) rsa_oaep: bool,
    /// The sizes of the curves it makes pairs on, and signs with.
    curves_made: Vec<u32>,
    pub(crate) curves: Vec<u32>,
    /// It gives random bytes.
    pub(crate) random: bool,
}

/// What a mechanism says of itself, of what is read here.
#[derive(Debug, Clone, Copy, Default)]
struct Says {
    sizes: (usize, usize),
    crypts: bool,
    decrypts: bool,
    signs: bool,
    verifies: bool,
    makes: bool,
    makes_pairs: bool,
}

impl From<MechanismInfo> for Says {
    fn from(info: MechanismInfo) -> Says {
        Says {
            sizes: (info.min_key_size(), info.max_key_size()),
            crypts: info.encrypt() && info.decrypt(),
            decrypts: info.decrypt(),
            signs: info.sign(),
            verifies: info.verify(),
            makes: info.generate(),
            makes_pairs: info.generate_key_pair(),
        }
    }
}

impl Able {
    /// Asks the token.
    pub(crate) fn ask(library: &Pkcs11, slot: Slot, random: bool) -> Result<Able, BackendError> {
        let mut says = Vec::new();
        for mechanism in USED {
            match library.get_mechanism_info(slot, mechanism) {
                Ok(info) => says.push((mechanism, Says::from(info))),
                Err(Error::Pkcs11(RvError::MechanismInvalid, _)) => {}
                Err(failed) => return Err(read(failed)),
            }
        }
        Ok(Able::of(&says, random))
    }

    fn of(says: &[(M, Says)], random: bool) -> Able {
        // One the token does not have says that it does nothing.
        let of = |wanted: M| {
            let found = says.iter().find(|(mechanism, _)| *mechanism == wanted);
            found.map(|(_, says)| *says).unwrap_or_default()
        };
        let within =
            |says: Says, bits: u32| (says.sizes.0..=says.sizes.1).contains(&(bits as usize));
        let modes = |ecb, cbc, cbc_pad, gcm: Option<M>| Modes {
            ecb: of(ecb).crypts,
            cbc: of(cbc).crypts,
            cbc_pad: of(cbc_pad).crypts,
            gcm: gcm.is_some_and(|gcm| of(gcm).crypts),
        };
        let aes_modes = modes(M::AES_ECB, M::AES_CBC, M::AES_CBC_PAD, Some(M::AES_GCM));
        let aes_key = of(M::AES_KEY_GEN);
        // The sizes of AES are in bytes in PKCS#11 (2.40, "AES mechanisms"),
        // and there are libraries that say them in bits.
        let of_aes = |bits: &u32| {
            within(aes_key, *bits / 8) || (aes_key.sizes.0 > 32 && within(aes_key, *bits))
        };
        // A token that takes AES keys and makes none does not say of which
        // sizes: it says no to one it does not want.
        let aes = [128, 192, 256];
        let aes = match aes_key.makes {
            true => aes.into_iter().filter(of_aes).collect(),
            false => aes.to_vec(),
        };
        let macs = MACS.into_iter().filter(|(_, mac, _)| of(*mac).signs);
        let rsa_pkcs1 = of(M::RSA_PKCS).signs;
        let rsa_pss = of(M::RSA_PKCS_PSS).signs;
        let joined = PSS_OF_DATA.iter().filter(|(_, pss)| of(*pss).signs);
        let rsa_pss_of_data: Vec<H> = match rsa_pss {
            true => Vec::new(),
            false => joined.map(|(hash, _)| *hash).collect(),
        };
        let rsa_signs = rsa_pkcs1 || rsa_pss || !rsa_pss_of_data.is_empty();
        let rsa = of(M::RSA_PKCS_KEY_PAIR_GEN);
        let rsa_made = RSA_MADE
            .into_iter()
            .filter(|bits| rsa.makes_pairs && rsa_signs && within(rsa, *bits))
            .collect();
        let on_curves = |says: Says, does: bool| -> Vec<u32> {
            let curves = CURVES.iter().map(|(_, _, bits)| *bits);
            curves.filter(|bits| does && within(says, *bits)).collect()
        };
        let ecdsa = of(M::ECDSA);
        let curves = on_curves(ecdsa, ecdsa.signs);
        let pairs = of(M::ECC_KEY_PAIR_GEN);
        let mut curves_made = on_curves(pairs, pairs.makes_pairs);
        curves_made.retain(|bits| curves.contains(bits));
        Able {
            aes,
            aes_modes,
            des3_modes: modes(M::DES3_ECB, M::DES3_CBC, M::DES3_CBC_PAD, None),
            makes_aes: aes_key.makes,
            makes_des3: of(M::DES3_KEY_GEN).makes,
            makes_secrets: of(M::GENERIC_SECRET_KEY_GEN).makes,
            macs: macs
                .map(|(name, mac, _)| (name, of(mac).verifies))
                .collect(),
            rsa_made,
            rsa_pkcs1,
            rsa_pss,
            rsa_pss_of_data,
            rsa_oaep: of(M::RSA_PKCS_OAEP).decrypts,
            curves_made,
            curves,
            random,
        }
    }

    /// The calls of the contract, for what the token can do. `import`: the
    /// settings let a key come from outside.
    pub(crate) fn supports(&self, import: bool) -> Vec<Support> {
        let mut supports = Vec::new();
        let mut add = |does: bool, call, class, algorithm: A, sizes: &[u32]| {
            if does {
                let keys = Support::keys(call, class, Some(algorithm.into()), sizes);
                supports.push(keys);
            }
        };
        let symmetric = KeyClass::Symmetric;
        for (algorithm, modes, sizes, makes) in [
            (A::Aes, self.aes_modes, &*self.aes, self.makes_aes),
            (A::TripleDes, self.des3_modes, &[168], self.makes_des3),
        ] {
            let does = modes.any() && !sizes.is_empty();
            add(does && makes, Call::CreateKey, symmetric, algorithm, sizes);
            add(does && import, Call::ImportKey, symmetric, algorithm, sizes);
            add(does, Call::Crypt, symmetric, algorithm, sizes);
        }
        for (algorithm, verifies) in &self.macs {
            let algorithm = *algorithm;
            add(
                self.makes_secrets,
                Call::CreateKey,
                symmetric,
                algorithm,
                &[],
            );
            add(import, Call::ImportKey, symmetric, algorithm, &[]);
            add(true, Call::Mac, symmetric, algorithm, &[]);
            add(*verifies, Call::VerifyMac, symmetric, algorithm, &[]);
        }
        let private = KeyClass::Private;
        let every_curve: Vec<u32> = CURVES.iter().map(|(_, _, bits)| *bits).collect();
        let rsa_signs = self.rsa_pkcs1 || self.rsa_pss || !self.rsa_pss_of_data.is_empty();
        for (algorithm, made, signs) in [
            (A::Rsa, &self.rsa_made, rsa_signs),
            (A::Ec, &self.curves_made, !self.curves.is_empty()),
        ] {
            let sizes: &[u32] = match algorithm {
                A::Ec => &self.curves,
                _ => &[],
            };
            add(
                !made.is_empty(),
                Call::CreateKeyPair,
                private,
                algorithm,
                made,
            );
            add(signs && import, Call::ImportKey, private, algorithm, sizes);
            add(signs, Call::Sign, private, algorithm, sizes);
            // The plugin does it, with OpenSSL: a public key is no secret,
            // and the token has nothing to add. So it is there whatever the
            // token signs with, and with nothing.
            let verified: &[u32] = match algorithm {
                A::Ec => &every_curve,
                _ => &[],
            };
            add(true, Call::Verify, private, algorithm, verified);
        }
        add(self.rsa_oaep, Call::Crypt, private, A::Rsa, &[]);
        if self.random {
            supports.push(Support::new(Call::Random));
        }
        supports.push(Support::new(Call::ListKeys));
        supports.push(Support::new(Call::FindKey));
        supports
    }
}

/// Whether the plugin declared this call for a key like this one.
///
/// `supports` is a coarse filter for the server, which looks only at whether
/// the call is there. The last word is the plugin's: it makes and takes the
/// keys it said, and no other, which the token might not be able to use.
pub(crate) fn declared(supports: &[Support], call: Call, spec: &KeySpec) -> bool {
    supports.iter().any(|support| {
        support.call == call
            && support.class == Some(spec.class)
            && support.algorithm == spec.algorithm
            && (support.lengths.is_empty() || support.lengths.contains(&spec.length_bits))
    })
}

/// The bytes of a key of a MAC of these bits, if it is one the plugin asks
/// for: from the bytes of its hash, below which RFC 2104 (section 3)
/// "strongly" discourages it, to more than any takes without hashing it.
pub(crate) fn mac_key_bytes(mac: A, bits: u32) -> Option<u32> {
    let (_, _, hash) = MACS.iter().find(|(known, ..)| *known == mac)?;
    let fits = (hash * 8..=MOST_MAC_KEY).contains(&bits) && bits.is_multiple_of(8);
    fits.then_some(bits / 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn says(sizes: (usize, usize), what: &str) -> Says {
        Says {
            sizes,
            crypts: what.contains('c'),
            decrypts: what.contains('c') || what.contains('d'),
            signs: what.contains('s'),
            verifies: what.contains('v'),
            makes: what.contains('m'),
            makes_pairs: what.contains('p'),
        }
    }

    fn calls(able: &Able, import: bool) -> Vec<(Call, Option<A>, Vec<u32>)> {
        let known = |support: Support| {
            let algorithm = support.algorithm.and_then(|algorithm| algorithm.known());
            (support.call, algorithm, support.lengths)
        };
        able.supports(import).into_iter().map(known).collect()
    }

    #[test]
    fn a_token_with_nothing_declares_what_needs_no_mechanism() {
        let able = Able::of(&[], false);
        assert_eq!(
            calls(&able, true),
            [
                (Call::Verify, Some(A::Rsa), vec![]),
                (Call::Verify, Some(A::Ec), vec![256, 384, 521]),
                (Call::ListKeys, None, vec![]),
                (Call::FindKey, None, vec![])
            ]
        );
    }

    #[test]
    fn only_what_the_token_says_is_declared() {
        // AES-GCM and no other mode; it makes no key of 192 bits or less.
        let able = Able::of(
            &[
                (M::AES_KEY_GEN, says((32, 32), "m")),
                (M::AES_GCM, says((16, 32), "c")),
                // To encrypt and not to decrypt is not a cipher of ours.
                (M::AES_CBC, says((16, 32), "")),
                (M::SHA256_HMAC, says((32, 512), "s")),
                (M::RSA_PKCS_KEY_PAIR_GEN, says((1024, 3072), "p")),
                (M::RSA_PKCS_PSS, says((1024, 3072), "s")),
                (M::ECC_KEY_PAIR_GEN, says((256, 521), "p")),
                (M::ECDSA, says((256, 384), "sv")),
            ],
            true,
        );
        assert!(able.aes_modes.gcm && !able.aes_modes.cbc && !able.aes_modes.ecb);
        assert!(!able.rsa_pkcs1 && able.rsa_pss && !able.rsa_oaep);
        let calls = calls(&able, false);
        let has = |call, algorithm, sizes: &[u32]| {
            calls.contains(&(call, Some(algorithm), sizes.to_vec()))
        };
        assert!(has(Call::CreateKey, A::Aes, &[256]));
        assert!(has(Call::Mac, A::HmacSha256, &[]));
        assert!(has(Call::CreateKeyPair, A::Rsa, &[2048, 3072]));
        assert!(has(Call::CreateKeyPair, A::Ec, &[256, 384]));
        let named = |wanted| calls.iter().filter(|(call, ..)| *call == wanted).count();
        // No key of a MAC is made without its mechanism, none is verified
        // without its flag, and none is imported unless the settings say so.
        assert_eq!(named(Call::CreateKey), 1);
        assert_eq!(named(Call::VerifyMac), 0);
        assert_eq!(named(Call::ImportKey), 0);
        assert_eq!(named(Call::ExportKey), 0);
        assert_eq!(named(Call::Random), 1);

        // And only that is made, or taken.
        let supports = able.supports(true);
        let key = |class, algorithm: A, bits| KeySpec::new(class, Some(algorithm.into()), bits);
        let (symmetric, private) = (KeyClass::Symmetric, KeyClass::Private);
        for (call, spec, is) in [
            (Call::CreateKey, key(symmetric, A::Aes, 256), true),
            (Call::CreateKey, key(symmetric, A::Aes, 128), false),
            (Call::ImportKey, key(symmetric, A::Aes, 256), true),
            (Call::ImportKey, key(symmetric, A::Aes, 128), false),
            // No mechanism makes the key of a MAC, and the token has one MAC.
            (Call::CreateKey, key(symmetric, A::HmacSha256, 256), false),
            (Call::ImportKey, key(symmetric, A::HmacSha256, 256), true),
            (Call::ImportKey, key(symmetric, A::HmacSha512, 512), false),
            (Call::CreateKey, key(symmetric, A::TripleDes, 168), false),
            (Call::CreateKeyPair, key(private, A::Rsa, 2048), true),
            (Call::CreateKeyPair, key(private, A::Rsa, 2560), false),
            (Call::CreateKeyPair, key(private, A::Rsa, 4096), false),
            (Call::ImportKey, key(private, A::Rsa, 2560), true),
            (Call::CreateKeyPair, key(private, A::Ec, 384), true),
            // The token makes the pair and does not sign with it.
            (Call::CreateKeyPair, key(private, A::Ec, 521), false),
            (Call::ImportKey, key(private, A::Ec, 521), false),
        ] {
            assert_eq!(declared(&supports, call, &spec), is, "{call:?} {spec:?}");
        }
    }

    #[test]
    fn pss_joined_to_its_hash_counts_only_if_there_is_no_other() {
        let rsa = says((2048, 4096), "s");
        let pairs = (M::RSA_PKCS_KEY_PAIR_GEN, says((2048, 4096), "p"));
        let joined = (M::SHA384_RSA_PKCS_PSS, rsa);
        // One that it verifies with and does not sign with is not of ours.
        let verifies = (M::SHA256_RSA_PKCS_PSS, says((2048, 4096), "v"));
        let able = Able::of(&[pairs, joined, verifies], false);
        assert!(!able.rsa_pss);
        assert_eq!(able.rsa_pss_of_data, [H::Sha384]);
        let calls = calls(&able, false);
        for (call, sizes) in [
            (Call::CreateKeyPair, vec![2048, 3072, 4096]),
            (Call::Sign, vec![]),
        ] {
            assert!(calls.contains(&(call, Some(A::Rsa), sizes)), "{call:?}");
        }
        let able = Able::of(&[pairs, joined, (M::RSA_PKCS_PSS, rsa)], false);
        assert!(able.rsa_pss && able.rsa_pss_of_data.is_empty());
    }

    #[test]
    fn the_sizes_of_aes_are_read_in_bytes_and_in_bits() {
        for sizes in [(16, 32), (128, 256)] {
            let able = Able::of(&[(M::AES_KEY_GEN, says(sizes, "m"))], false);
            assert_eq!(able.aes, [128, 192, 256], "{sizes:?}");
        }
        let able = Able::of(&[(M::AES_KEY_GEN, says((256, 256), "m"))], false);
        assert_eq!(able.aes, [256]);
    }

    #[test]
    fn the_key_of_a_mac_has_at_least_the_bytes_of_its_hash() {
        assert_eq!(mac_key_bytes(A::HmacSha256, 256), Some(32));
        assert_eq!(mac_key_bytes(A::HmacSha512, 4096), Some(512));
        for (mac, bits) in [
            (A::HmacSha256, 248),
            (A::HmacSha512, 256),
            (A::HmacSha256, 4104),
            (A::HmacSha256, 257),
            (A::Aes, 256),
        ] {
            assert_eq!(mac_key_bytes(mac, bits), None, "{mac:?} {bits}");
        }
    }
}
